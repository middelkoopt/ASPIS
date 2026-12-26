// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients call: `aspis.authz/1`, `aspis.tree/1` and `aspis.audit/1`,
//! over [`Authz`]. And what the root server calls, on a session that the
//! program offers it: `aspis.lifecycle/1`.
//!
//! **A client is what its grant says:** its role, its number, by which it has
//! its rate, and its label, which goes into the audit log. A client chooses
//! the label of a session itself, so that one is never used. [`Binds`] makes
//! each session one of the grant's number, and remembers the grant's label.
//!
//! **Who may do what is decided in the library,** by the role. Only the audit
//! log is opened by its group `read`, which the grant allows or doesn't.
//!
//! **The answers of the methods that write are kept for a repeat,** with
//! nothing that is longer than a message. All others only read, and run
//! again.

use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};

use aspis_authz::{
    Authz, Caller, ReadError, Scheme, SetError,
    log::{Link, Salt},
    service::{Answer, Info, Next, Phase},
    state::Point,
    world::World,
};
use aspis_call::{
    MAX_INLINE,
    authorize::{Authorizer, Bootstrap, Decision, Denied, Objects},
    grants::Grant,
    header::ResponseHead,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::{Label, Object},
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    audit::v1 as audit, authz::v1 as authz, bind::v1::methods::bind, lifecycle::v1 as lifecycle,
    tree::v1 as tree,
};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_tree::Path;
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Array, Bytes, Seq, Unknown},
};

/// The interfaces, by their places in [`SERVED`].
const AUTHZ: u8 = 0;
const TREE: u8 = 1;
const AUDIT: u8 = 2;
/// The place of `aspis.lifecycle/1`, which the program offers.
pub const LIFECYCLE: u8 = 3;

/// What the authorization service serves.
pub static SERVED: [Served; 4] = [
    Served {
        meta: &authz::META,
        highest_minor: authz::MINOR,
    },
    Served {
        meta: &tree::META,
        highest_minor: tree::MINOR,
    },
    Served {
        meta: &audit::META,
        highest_minor: audit::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// Grants, and so clients. It is a number of [`Sessions`] too.
const GRANTS: usize = 6;

/// Its limits, for six grants and the session that it offers.
pub const LIMITS: Limits = Limits {
    slots: 112,
    runtime_slots: 48,
    grants: GRANTS as u8,
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    // A set's answer is kept until its caller can't ask again, for a minute
    // at most.
    cells: Table {
        total: 64,
        floor: 4,
        max: 32,
    },
    // No method is one-way.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 16,
    marks_per_badge: 0,
    streams_per_session: 0,
    // No answer that is kept is longer than a message.
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The call runtime's server, with the tables that [`LIMITS`] needs.
pub type Sessions<'s, U, K = aspis_session::Rt> =
    aspis_session::Server<'s, K, U, GRANTS, 8, 53, 1, 64, 0>;

/// The buffers for long answers: how many there are, how many each client
/// keeps, and the most that one may have.
pub const SHARES: Table = Table {
    total: 14,
    floor: 2,
    max: 4,
};
/// The octets of each buffer. The longest answer is a proof with its record.
pub const BUFFER: usize = 12_288;

/// The octets of the longest answer, or of the longest request, without the
/// header.
const fn longest(served: &[Served], answers: bool) -> u64 {
    let mut most = 0;
    let mut i = 0;
    while i < served.len() {
        let methods = served[i].meta.methods;
        let mut m = 0;
        while m < methods.len() {
            let body = if answers {
                methods[m].reply
            } else {
                Some(methods[m].request)
            };
            if let Some(body) = body
                && body.max > most
            {
                most = body.max;
            }
            m += 1;
        }
        i += 1;
    }
    most
}

/// The octets of the room for a request that is too long for a message:
/// those of the longest, which is `found`'s, in whole pages.
pub const REQUEST: usize = (longest(&SERVED, false) as usize).next_multiple_of(4_096);

// Every method's longest answer has room in a buffer, whatever is added to
// the interfaces later.
const _: () = assert!(longest(&SERVED, true) <= BUFFER as u64);
// About what the program's memory was planned with: nobody makes the room
// much larger without noticing.
const _: () = assert!(REQUEST <= 180 * 1024);

/// The octets in which the server's thread writes an answer.
pub const ANSWER: usize = BUFFER + ResponseHead::OCTETS;
const _: () = assert!(ANSWER >= MAX_INLINE);

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(rpc::Internal { unknown_: u() })
}

/// Octets as the bindings' `array<u8, N>`.
fn array<const N: u32>(octets: &[u8]) -> Array<'_, u8, N> {
    Array(Seq::Slice(octets))
}

/// The octets of a path.
fn octets(path: &Array<'_, u8, { Path::LEN as u32 }>) -> [u8; Path::LEN] {
    let mut out = [0; Path::LEN];
    for (to, from) in out.iter_mut().zip(path.iter()) {
        *to = from;
    }
    out
}

fn malformed() -> RpcError<'static> {
    RpcError::Malformed(rpc::Malformed { unknown_: u() })
}

// ---- Binding --------------------------------------------------------------

/// The labels of the grants that a session was bound on, by the grants'
/// numbers. A grant lasts as long as the server.
#[derive(Debug, Default)]
pub struct Clients(RefCell<[Option<(u32, Label)>; GRANTS]>);

impl Clients {
    /// None yet.
    pub const fn new() -> Self {
        Self(RefCell::new([None; GRANTS]))
    }

    /// Remembers a grant's label. False if there is no room.
    fn note(&self, number: u32, label: Label) -> bool {
        let mut all = self.0.borrow_mut();
        let known = |c: &&mut Option<(u32, Label)>| c.is_none_or(|(n, _)| n == number);
        let place = all.iter_mut().find(known);
        place.map(|p| *p = Some((number, label))).is_some()
    }

    fn label(&self, number: u32) -> Option<Label> {
        let all = self.0.borrow();
        let mut found = all.iter().flatten().filter(|(n, _)| *n == number);
        found.next().map(|(_, label)| *label)
    }
}

/// Who decides a bind (module docs).
#[derive(Clone, Copy, Debug)]
pub struct Binds<'c>(pub &'c Clients);

impl Authorizer for Binds<'_> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let mut decision = Bootstrap.authorize(grant, req, served, objects)?;
        if !self.0.note(grant.number, grant.label) {
            return Err(Denied::Error(internal()));
        }
        decision.object = Object::Local(grant.number.into());
        Ok(decision)
    }
}

// ---- Errors ---------------------------------------------------------------

fn set_says(e: SetError) -> authz::errors::Error<'static> {
    use authz::errors::{Error, detail as own};
    match e {
        SetError::NotYours => Error::NotYours(own::NotYours { unknown_: u() }),
        SetError::Invalid { why, index } => Error::Invalid(own::Invalid {
            why,
            index,
            unknown_: u(),
        }),
        SetError::Conflict(index) => Error::Conflict(own::Conflict {
            index,
            unknown_: u(),
        }),
        SetError::Covered(index) => Error::Covered(own::Covered {
            index,
            unknown_: u(),
        }),
        SetError::Moved(epoch) => Error::Moved(own::Moved {
            epoch,
            unknown_: u(),
        }),
        SetError::NoSpace => Error::NoSpace(own::NoSpace { unknown_: u() }),
        SetError::Spread => Error::Spread(own::Spread { unknown_: u() }),
        SetError::LogFull => Error::LogFull(own::LogFull { unknown_: u() }),
        SetError::Sealed => Error::Sealed(own::Sealed { unknown_: u() }),
        SetError::NoState => Error::NoState(own::NoState { unknown_: u() }),
        SetError::NotNow(waits_for) => Error::NotNow(own::NotNow {
            waits_for,
            unknown_: u(),
        }),
        SetError::Unsigned(epoch) => Error::Unsigned(own::Unsigned {
            epoch,
            unknown_: u(),
        }),
        SetError::Unfinished => Error::Unfinished(own::Unfinished { unknown_: u() }),
    }
}

fn read_says(e: ReadError) -> Option<tree::errors::Error<'static>> {
    use tree::errors::{Error, detail as own};
    Some(match e {
        ReadError::NotYours => Error::NotYours(own::NotYours { unknown_: u() }),
        ReadError::NotNow => Error::NotNow(own::NotNow { unknown_: u() }),
        ReadError::Moved(epoch) => Error::Moved(own::Moved {
            epoch,
            unknown_: u(),
        }),
        ReadError::Gone => Error::Gone(own::Gone { unknown_: u() }),
        ReadError::NoRecord => Error::NoRecord(own::NoRecord { unknown_: u() }),
        ReadError::NoFile => Error::NoFile(own::NoFile { unknown_: u() }),
        // Only the audit log has entries.
        ReadError::NoEntry => return None,
    })
}

fn audit_says(e: ReadError) -> Option<audit::errors::Error<'static>> {
    use audit::errors::{Error, detail as own};
    Some(match e {
        ReadError::NotNow => Error::NotNow(own::NotNow { unknown_: u() }),
        ReadError::Gone => Error::Gone(own::Gone { unknown_: u() }),
        ReadError::NoEntry => Error::NoEntry(own::NoEntry { unknown_: u() }),
        ReadError::NotYours | ReadError::Moved(_) | ReadError::NoRecord | ReadError::NoFile => {
            return None;
        }
    })
}

type Set<'a, R> = Result<R, Fail<'a, authz::errors::Error<'a>>>;
type Read<'a, R> = Result<R, Fail<'a, tree::errors::Error<'a>>>;
type Audit<'a, R> = Result<R, Fail<'a, audit::errors::Error<'a>>>;

fn set_error<'a>(e: SetError) -> Fail<'a, authz::errors::Error<'a>> {
    Fail::app(set_says(e))
}

fn read_error<'a>(e: ReadError) -> Fail<'a, tree::errors::Error<'a>> {
    read_says(e).map_or_else(|| Fail::rpc(internal()), Fail::app)
}

fn audit_error<'a>(e: ReadError) -> Fail<'a, audit::errors::Error<'a>> {
    audit_says(e).map_or_else(|| Fail::rpc(internal()), Fail::app)
}

fn phase(of: Phase) -> authz::types::Phase {
    use authz::types::Phase as P;
    match of {
        Phase::Starting => P::STARTING,
        Phase::NoRealm => P::NO_REALM,
        Phase::Serving => P::SERVING,
        Phase::Unsigned => P::UNSIGNED,
        Phase::Restored => P::RESTORED,
        Phase::Unknown => P::UNKNOWN,
        Phase::Damaged => P::DAMAGED,
    }
}

// ---- The service ----------------------------------------------------------

/// The service, as the call runtime calls it.
pub struct Serve<'c, W: World, S: Scheme> {
    authz: Authz<W, S>,
    clients: &'c Clients,
    /// The eventcount that advances whenever the service's status changes.
    changed: CSlot,
}

impl<'c, W: World, S: Scheme> Serve<'c, W, S> {
    /// `clients` is what [`Binds`] has.
    pub const fn new(authz: Authz<W, S>, clients: &'c Clients, changed: CSlot) -> Self {
        Self {
            authz,
            clients,
            changed,
        }
    }

    /// One piece of the service's own work ([`Authz::background`]), which
    /// the program has it do when no message waits.
    pub fn work(&mut self) -> Next {
        self.authz.background()
    }

    /// The service, for what the program says of it.
    pub const fn authz(&self) -> &Authz<W, S> {
        &self.authz
    }
}

/// The service is the one object that a bind can name, by naming none.
impl<W: World, S: Scheme> Objects for Serve<'_, W, S> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// No interface here has a stream.
impl<W: World, S: Scheme> Source for Serve<'_, W, S> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::End(EndReason::CLOSED)
    }

    fn ended(&mut self, _: u64) {}
}

impl<W: World, S: Scheme> Service<CSlot> for Serve<'_, W, S> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == LIFECYCLE {
            return lifecycle::dispatch(&mut Ending, req, resp);
        }
        let session = host.session();
        // [`Binds`] makes no other session of these interfaces, and a grant
        // without a role has none of the bits.
        let number = match session.object {
            Object::Local(n) => u32::try_from(n).ok(),
            Object::Id(_) | Object::Unnamed => None,
        };
        let label = number.and_then(|n| self.clients.label(n));
        let links = OnceCell::new();
        let mut on = On {
            authz: &mut self.authz,
            changed: &self.changed,
            number: number.unwrap_or(0),
            role: authz::types::Role(session.role.filter(|_| label.is_some()).unwrap_or(0)),
            label: label.unwrap_or(Label::new("")),
            part: Vec::new(),
            more: None,
            salt: None,
            info: None,
            rows: Vec::new(),
            links: &links,
        };
        match served {
            AUTHZ => authz::dispatch(&mut on, req, resp),
            TREE => tree::dispatch(&mut on, req, resp),
            AUDIT => audit::dispatch(&mut on, req, resp),
            // [`SERVED`] has no other.
            _ => {}
        }
    }
}

/// One request on a client's session.
struct On<'v, W: World, S: Scheme> {
    authz: &'v mut Authz<W, S>,
    changed: &'v CSlot,
    /// The client's: its grant's number, role and label.
    number: u32,
    role: authz::types::Role,
    label: Label,
    // What an answer gives, while it is sent.
    part: Vec<u8>,
    more: Option<Vec<u8>>,
    salt: Option<Salt>,
    info: Option<Info>,
    rows: Vec<audit::types::Link<'v>>,
    /// What the rows are of.
    links: &'v OnceCell<Vec<Link>>,
}

impl<W: World, S: Scheme> On<'_, W, S> {
    /// The service, and who calls it.
    fn ask(&mut self) -> (&mut Authz<W, S>, Caller<'_>) {
        let caller = Caller {
            client: self.number,
            role: self.role,
            label: self.label.as_str(),
        };
        (self.authz, caller)
    }

    /// Whether the client has a role at all, which `wait_points` asks for.
    const fn has_role(&self) -> bool {
        self.role.0 != 0
    }

    fn part<'a>(&'a mut self, answer: Answer) -> (Bytes<'a>, u32) {
        self.part = answer.part;
        (Bytes::Borrowed(&self.part), answer.length)
    }
}

impl<W: World, S: Scheme> authz::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: authz::methods::status::Request<'a>,
    ) -> Set<'a, authz::methods::status::Reply<'a>> {
        use authz::types::Attention as A;
        let s = self.authz.status();
        let flags = [
            (s.ends_soon, A::ENDS_SOON),
            (s.expired, A::EXPIRED),
            (s.undated, A::UNDATED),
            (s.log_filling, A::LOG_FILLING),
            (s.tree_filling, A::TREE_FILLING),
        ];
        let set = flags.iter().filter(|(on, _)| *on);
        Ok(authz::methods::status::Reply {
            phase: phase(s.phase),
            attention: A(set.fold(0, |all, (_, flag)| all | flag.0)),
            realm: s.realm.map(|r| r.octets()),
            epoch: s.epoch,
            signed_epoch: s.signed_epoch,
            generation: s.generation,
            crl_number: s.crl_number,
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: authz::methods::wait_points::Request<'a>,
    ) -> Set<'a, authz::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        if !self.has_role() {
            return Err(set_error(SetError::NotYours));
        }
        Ok(authz::methods::wait_points::Reply {
            changed: CapArg::Share(self.changed),
            unknown_: u(),
        })
    }

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: authz::methods::submit::Request<'a>,
    ) -> Set<'a, authz::methods::submit::Reply<'a>> {
        let (authz, caller) = self.ask();
        let (epoch, changed) = authz.submit(&caller, &req).map_err(set_error)?;
        Ok(authz::methods::submit::Reply {
            epoch,
            changed,
            unknown_: u(),
        })
    }

    fn found<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: authz::methods::found::Request<'a>,
    ) -> Set<'a, authz::methods::found::Reply<'a>> {
        let (authz, caller) = self.ask();
        let epoch = authz.found(&caller, &req).map_err(set_error)?;
        Ok(authz::methods::found::Reply {
            epoch,
            unknown_: u(),
        })
    }

    fn replace_key<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: authz::methods::replace_key::Request<'a>,
    ) -> Set<'a, authz::methods::replace_key::Reply<'a>> {
        let (authz, caller) = self.ask();
        let epoch = authz.replace_key(&caller, &req).map_err(set_error)?;
        Ok(authz::methods::replace_key::Reply {
            epoch,
            unknown_: u(),
        })
    }

    fn set_crl<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: authz::methods::set_crl::Request<'a>,
    ) -> Set<'a, authz::methods::set_crl::Reply<'a>> {
        let (authz, caller) = self.ask();
        let epoch = authz.set_crl(&caller, &req).map_err(set_error)?;
        Ok(authz::methods::set_crl::Reply {
            epoch,
            unknown_: u(),
        })
    }

    fn settle<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: authz::methods::settle::Request<'a>,
    ) -> Set<'a, authz::methods::settle::Reply<'a>> {
        let (authz, caller) = self.ask();
        let node = Uuid::from_octets(req.node);
        let was = req.was.map(Uuid::from_octets);
        authz.settle(&caller, node, was).map_err(set_error)?;
        Ok(authz::methods::settle::Reply { unknown_: u() })
    }
}

impl<W: World, S: Scheme> tree::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tree::methods::newest::Request<'a>,
    ) -> Read<'a, tree::methods::newest::Reply<'a>> {
        let (authz, caller) = self.ask();
        let newest = authz.newest(&caller).map_err(read_error)?;
        Ok(tree::methods::newest::Reply {
            root: newest.root.map(Bytes::Borrowed),
            current: newest.current,
            crl_number: newest.crl_number,
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tree::methods::wait_points::Request<'a>,
    ) -> Read<'a, tree::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        if !self.has_role() {
            return Err(read_error(ReadError::NotYours));
        }
        Ok(tree::methods::wait_points::Reply {
            changed: CapArg::Share(self.changed),
            unknown_: u(),
        })
    }

    fn changes<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: tree::methods::changes::Request<'a>,
    ) -> Read<'a, tree::methods::changes::Reply<'a>> {
        let (authz, caller) = self.ask();
        let answer = authz.changes(&caller, req.epoch, req.from);
        let (part, length) = self.part(answer.map_err(read_error)?);
        Ok(tree::methods::changes::Reply {
            part,
            length,
            unknown_: u(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: tree::methods::list::Request<'a>,
    ) -> Read<'a, tree::methods::list::Reply<'a>> {
        let (authz, caller) = self.ask();
        let listed = authz.list(
            &caller,
            req.epoch,
            &req.under,
            req.after.as_ref().map(octets),
        );
        let (items, more) = listed.map_err(read_error)?;
        self.part = items;
        Ok(tree::methods::list::Reply {
            items: Bytes::Borrowed(&self.part),
            more,
            unknown_: u(),
        })
    }

    fn record<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: tree::methods::record::Request<'a>,
    ) -> Read<'a, tree::methods::record::Reply<'a>> {
        let (authz, caller) = self.ask();
        let answer = authz.record(&caller, req.epoch, octets(&req.path), req.from);
        let (part, length) = self.part(answer.map_err(read_error)?);
        Ok(tree::methods::record::Reply {
            part,
            length,
            unknown_: u(),
        })
    }

    fn prove<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: tree::methods::prove::Request<'a>,
    ) -> Read<'a, tree::methods::prove::Reply<'a>> {
        let (authz, caller) = self.ask();
        let proved = authz
            .prove(&caller, octets(&req.path))
            .map_err(read_error)?;
        (self.part, self.more) = (proved.proof, proved.record);
        Ok(tree::methods::prove::Reply {
            epoch: proved.epoch,
            record: self.more.as_deref().map(Bytes::Borrowed),
            proof: Bytes::Borrowed(&self.part),
            unknown_: u(),
        })
    }

    fn trust<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tree::methods::trust::Request<'a>,
    ) -> Read<'a, tree::methods::trust::Reply<'a>> {
        let (authz, caller) = self.ask();
        let trust = authz.trust(&caller).map_err(read_error)?;
        self.part = trust.certificate;
        Ok(tree::methods::trust::Reply {
            certificate: Bytes::Borrowed(&self.part),
            crl_number: trust.crl_number,
            crl_length: trust.crl_length,
            unknown_: u(),
        })
    }

    fn file<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: tree::methods::file::Request<'a>,
    ) -> Read<'a, tree::methods::file::Reply<'a>> {
        let (authz, caller) = self.ask();
        let answer = authz.file(&caller, req.which, req.from);
        let (part, length) = self.part(answer.map_err(read_error)?);
        Ok(tree::methods::file::Reply {
            part,
            length,
            unknown_: u(),
        })
    }
}

impl<W: World, S: Scheme> audit::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: audit::methods::info::Request<'a>,
    ) -> Audit<'a, audit::methods::info::Reply<'a>> {
        let info = self.authz.log_info().map_err(audit_error)?;
        let info = &*self.info.insert(info);
        let point = |p: &'a Point| audit::types::Point {
            number: p.number,
            hash: array(p.hash.as_octets()),
        };
        Ok(audit::methods::info::Reply {
            newest: point(&info.newest),
            folded: point(&info.folded),
            oldest: info.oldest,
            octets: info.octets,
            unknown_: u(),
        })
    }

    fn links<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: audit::methods::links::Request<'a>,
    ) -> Audit<'a, audit::methods::links::Reply<'a>> {
        let links = self.authz.links(req.from).map_err(audit_error)?;
        self.rows = self.links.get_or_init(|| links).iter().map(link).collect();
        Ok(audit::methods::links::Reply {
            links: Seq::Slice(&self.rows),
            unknown_: u(),
        })
    }

    fn entry<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: audit::methods::entry::Request<'a>,
    ) -> Audit<'a, audit::methods::entry::Reply<'a>> {
        use audit::types::Part;
        let what = match req.part {
            Part::WHAT => true,
            Part::WHO => false,
            _ => return Err(Fail::rpc(malformed())),
        };
        let entry = self.authz.entry(req.number, what, req.from);
        let (salt, answer) = entry.map_err(audit_error)?;
        self.part = answer.part;
        let (salt, length) = (&*self.salt.insert(salt), answer.length);
        let octets = Bytes::Borrowed(&self.part[..]);
        Ok(audit::methods::entry::Reply {
            salt: array(salt),
            octets,
            length,
            unknown_: u(),
        })
    }
}

/// A link as clients get it. Where its entry is stored is nobody's business.
fn link(of: &Link) -> audit::types::Link<'_> {
    audit::types::Link {
        kind: audit::types::Kind(of.kind),
        what: array(of.what.as_octets()),
        who: array(of.who.as_octets()),
        link: array(of.link.as_octets()),
    }
}

/// The root server's session.
struct Ending;

impl lifecycle::Server for Ending {
    type Cap = CSlot;

    /// There is nothing to finish. Each set was stored before it was
    /// answered, and an epoch that has no signature yet gets it at the next
    /// start.
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        aspis_session::lifecycle::stop()
    }

    /// The one thread answers, between two turns.
    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        aspis_session::lifecycle::alive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String, vec};
    use aspis_authz::error::{WaitsFor, Why};
    use core::fmt::Debug;

    /// The name of an enum's value, without what it holds.
    fn name(of: impl Debug) -> String {
        let text = format!("{of:?}");
        text.split(['(', ' ']).next().unwrap().into()
    }

    /// Each error goes by its own name on the wire. That none is missing is
    /// the compiler's to check.
    #[test]
    fn errors_keep_their_names() {
        use SetError as E;
        for e in vec![
            E::NotYours,
            E::Invalid {
                why: Why::ORDER,
                index: Some(3),
            },
            E::Conflict(4),
            E::Covered(5),
            E::Moved(6),
            E::NoSpace,
            E::Spread,
            E::LogFull,
            E::Sealed,
            E::NoState,
            E::NotNow(WaitsFor::RATE),
            E::Unsigned(7),
            E::Unfinished,
        ] {
            assert_eq!(name(set_says(e)), name(e));
        }
        use ReadError as R;
        let all = [
            R::NotYours,
            R::NotNow,
            R::Moved(8),
            R::Gone,
            R::NoRecord,
            R::NoFile,
            R::NoEntry,
        ];
        let of_tree = all
            .iter()
            .filter_map(|e| Some((name(read_says(*e)?), name(e))));
        let of_log = all
            .iter()
            .filter_map(|e| Some((name(audit_says(*e)?), name(e))));
        let (of_tree, of_log): (vec::Vec<_>, vec::Vec<_>) = (of_tree.collect(), of_log.collect());
        assert_eq!((of_tree.len(), of_log.len()), (6, 3));
        assert!(of_tree.iter().chain(&of_log).all(|(on, e)| on == e));
    }

    /// Nothing that is kept for a repeat is longer than a message, or gives
    /// a capability.
    #[test]
    fn kept_answers_are_short() {
        let methods = || SERVED.iter().flat_map(|s| s.meta.methods);
        let kept = methods().filter(|m| !m.readonly && !m.idempotent);
        let kept: vec::Vec<_> = kept.map(|m| m.reply.unwrap()).collect();
        assert_eq!(kept.len(), 5);
        assert!(kept.iter().all(|r| r.max <= 960 && r.caps == 0));
    }

    /// Labels are kept by the grant's number, for as many grants as there
    /// can be.
    #[test]
    fn a_grant_keeps_its_label() {
        let clients = Clients::new();
        for n in 1..=GRANTS as u32 {
            assert!(clients.note(n * 7, Label::new(&format!("grant {n}"))));
        }
        assert!(clients.note(14, Label::new("again")));
        assert!(!clients.note(1, Label::new("too many")));
        assert_eq!(clients.label(14).unwrap().as_str(), "again");
        assert_eq!(clients.label(21).unwrap().as_str(), "grant 3");
        assert!(clients.label(1).is_none());
    }
}
