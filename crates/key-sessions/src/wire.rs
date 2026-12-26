// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients call: `aspis.keys/1`, `aspis.keys.manage/1` and
//! `aspis.keys.root/1`, over [`Keys`]. And what the root server calls, on a
//! session that the program offers it: `aspis.lifecycle/1`.
//!
//! **A session of `aspis.keys/1` is one key's.** The role of the grant that
//! made it is the number of a purpose, and [`Binds`] looks up which key has
//! that purpose now. It refuses the bind while there is none, and while the
//! service doesn't know yet whether the disk is this machine's. A session
//! stays with its key: once that is destroyed, it says so, and the client
//! binds again for the next one.
//!
//! **The realm's root key belongs to a grant's account,** and lasts no longer
//! than that account's sessions of `aspis.keys.root/1`. Nothing tells a
//! service that a session has ended, so the program calls [`Serve::end_turn`]
//! after each turn, which looks. It also clears where a message was, since it
//! may have had a recovery key: such a key comes with `open` and `check`, and
//! goes with `recovery`.
//!
//! **No answer is kept for a repeat.** Those with a signature, a key or a
//! certificate are of methods that may run twice (ADR 0071, rule 2). So none
//! of them stays in the reply cache, and none needs room there.

use alloc::{boxed::Box, vec::Vec};
use core::cell::{RefCell, RefMut};
use core::hint::black_box;
use core::num::NonZeroU32;

use aspis_call::{
    MAX_INLINE,
    accounts::Payer,
    authorize::{Authorizer, Bootstrap, Decision, Denied, Objects},
    grants::Grant,
    header::ResponseHead,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::{Object, Registry},
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_crypto::Zeroizing;
use aspis_interfaces::aspis::{
    bind::v1::methods::bind,
    keys::{manage::v1 as manage, record::v1::types as record, root::v1 as root, v1 as keys},
    lifecycle::v1 as lifecycle,
};
use aspis_keys::{
    AboutRoot, Keys, Purpose, Scheme,
    asking::Asked,
    scheme::Signature,
    service::{Client, ManageError, RootError, RootPublic, SignError, Status, WaitsFor, Which},
    succession::EarlierKey,
    world::{Time, World},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::Turn;
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Array, Bytes, Seq, Str, Unknown},
};
// Each interface has its own copy of a type that it takes from another one,
// with the same numbers. These are the management's.
use manage::types::{u1 as of_keys, u2 as of_record};
use root::types::u1 as of_root;

use crate::stored::Clear;

/// The interfaces, by their places in [`SERVED`].
const KEYS: u8 = 0;
const MANAGE: u8 = 1;
/// The place of `aspis.lifecycle/1`, which the program offers.
pub const LIFECYCLE: u8 = 2;
/// At the end, so that the others keep their places.
const ROOT: u8 = 3;

/// What the key service serves.
pub static SERVED: [Served; 4] = [
    Served {
        meta: &keys::META,
        highest_minor: keys::MINOR,
    },
    Served {
        meta: &manage::META,
        highest_minor: manage::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
    Served {
        meta: &root::META,
        highest_minor: root::MINOR,
    },
];

/// Its limits, for eight grants and the session that it offers: a client for
/// each of the six purposes, one for the management, and one to spare. One
/// grant may be for the management and the root key together. **A node
/// whose programs hold more grants on this service needs more here,** or the
/// grant minter refuses the last ones.
pub const LIMITS: Limits = Limits {
    slots: 96,
    runtime_slots: 32,
    grants: 8,
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 40,
        floor: 2,
        max: 16,
    },
    // No method is one-way.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The call runtime's server, with the tables that [`LIMITS`] needs.
pub type Sessions<'s, U, K = aspis_session::Rt> =
    aspis_session::Server<'s, K, U, 8, 10, 49, 1, 40, 0>;

/// The buffers for long answers: how many there are, how many each client
/// keeps, and the most that one may have. The clients keep two each, and share
/// two more. So one that uses four sessions at once has a buffer for each.
pub const SHARES: Table = Table {
    total: 20,
    floor: 2,
    max: 4,
};
// More clients take more buffers. Otherwise they keep the shared ones too, and
// nobody ever has `max`.
const _: () = {
    let clients = LIMITS.grants as usize + LIMITS.issued as usize;
    let (floor, max) = (SHARES.floor as usize, SHARES.max as usize);
    assert!(SHARES.total as usize >= clients * floor + (max - floor));
};
/// The octets of each buffer: a signing request with the key's signature
/// beside it is the longest answer.
pub const BUFFER: usize = 12_288;
/// The octets of the room for a request that is too long for a message: the
/// realm's emergency public key, with the realm. No request with a secret goes
/// there.
pub const REQUEST: usize = 2_048;

/// The octets of the longest answer, without its header.
const fn longest(served: &[Served]) -> u64 {
    let mut most = 0;
    let mut i = 0;
    while i < served.len() {
        let methods = served[i].meta.methods;
        let mut m = 0;
        while m < methods.len() {
            if let Some(reply) = methods[m].reply
                && reply.max > most
            {
                most = reply.max;
            }
            m += 1;
        }
        i += 1;
    }
    most
}

/// The octets of the longest request, without its header.
const fn longest_request(served: &[Served]) -> u64 {
    let mut most = 0;
    let mut i = 0;
    while i < served.len() {
        let methods = served[i].meta.methods;
        let mut m = 0;
        while m < methods.len() {
            if methods[m].request.max > most {
                most = methods[m].request.max;
            }
            m += 1;
        }
        i += 1;
    }
    most
}

// Every method's longest answer has room in a buffer, whatever is added to
// the interfaces later.
const _: () = assert!(longest(&SERVED) <= BUFFER as u64);
// And so has every request in the room for one.
const _: () = assert!(longest_request(&SERVED) <= REQUEST as u64);
// Nobody clears that room. Of the interface whose requests have secrets, one
// method alone may use it: a piece of a root key's file, which is encrypted.
const _: () = {
    let methods = root::META.methods;
    let mut m = 0;
    while m < methods.len() {
        let fill = methods[m].number == root::methods::fill::NUMBER;
        assert!(fill || !methods[m].request.may_spill);
        m += 1;
    }
};

/// The octets in which the server's thread writes an answer.
pub const ANSWER: usize = BUFFER + ResponseHead::OCTETS;
const _: () = assert!(ANSWER >= MAX_INLINE);

/// The kind of every key.
const ALGORITHM: record::Algorithm = record::Algorithm::MLDSA65_RSA3072_PSS_SHA512;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(rpc::Internal { unknown_: u() })
}

fn malformed() -> RpcError<'static> {
    RpcError::Malformed(rpc::Malformed { unknown_: u() })
}

// ---- Binding --------------------------------------------------------------

/// Who decides a bind (module docs). It has the service only while it looks
/// up a key.
pub struct Binds<'k, W: World, S: Scheme>(pub &'k RefCell<Keys<W, S>>);

impl<W: World, S: Scheme> Binds<'_, W, S> {
    /// The key that a grant with this role is for now.
    fn key(&self, role: Option<u32>) -> Option<ObjectId> {
        self.0.borrow().bind(of_role(role?)?).ok()
    }
}

/// The purpose that a grant with this role is for.
fn of_role(role: u32) -> Option<Purpose> {
    Purpose::from_number(record::Purpose(u8::try_from(role).ok()?))
}

impl<W: World, S: Scheme> Authorizer for Binds<'_, W, S> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let mut decision = Bootstrap.authorize(grant, req, served, objects)?;
        if decision.served == KEYS {
            // The client learns why from `status`, if it may.
            let none = Denied::Error(RpcError::NoSuchObject(rpc::NoSuchObject { unknown_: u() }));
            decision.object = Object::Id(self.key(grant.role).ok_or(none)?.octets());
        }
        Ok(decision)
    }
}

// ---- Errors ---------------------------------------------------------------

type Answer<'a, R> = Result<R, Fail<'a, keys::errors::Error<'a>>>;
type Managed<'a, R> = Result<R, Fail<'a, manage::errors::Error<'a>>>;

fn sign_error<'a>(e: SignError) -> Fail<'a, keys::errors::Error<'a>> {
    Fail::app(sign_says(e))
}

fn sign_says(e: SignError) -> keys::errors::Error<'static> {
    use keys::errors::{Error, detail as own};
    match e {
        SignError::NotNow(what) => Error::NotNow(own::NotNow {
            waits_for: what.number(),
            unknown_: u(),
        }),
        SignError::Locked => Error::Locked(own::Locked { unknown_: u() }),
        SignError::NoKey => Error::NoKey(own::NoKey { unknown_: u() }),
        SignError::Stopped => Error::Stopped(own::Stopped { unknown_: u() }),
    }
}

fn waits_for(what: WaitsFor) -> of_keys::WaitsFor {
    of_keys::WaitsFor(what.number().0)
}

/// One of the two operational keys, by its number on the wire.
fn which<'a>(which: manage::types::Which) -> Managed<'a, Which> {
    let both = [Which::Operational, Which::Next];
    let mut both = both.into_iter();
    both.find(|w| w.number() == which)
        .ok_or_else(|| Fail::rpc(malformed()))
}

fn manage_error<'a>(e: ManageError) -> Fail<'a, manage::errors::Error<'a>> {
    Fail::app(manage_says(e))
}

fn manage_says(e: ManageError) -> manage::errors::Error<'static> {
    use manage::errors::{Error, detail as own};
    match e {
        ManageError::NotNow(what) => Error::NotNow(own::NotNow {
            waits_for: waits_for(what),
            unknown_: u(),
        }),
        ManageError::Stopped => Error::Stopped(own::Stopped { unknown_: u() }),
        ManageError::Exists(key) => Error::Exists(own::Exists {
            key: key.octets(),
            unknown_: u(),
        }),
        ManageError::NoSpare => Error::NoSpare(own::NoSpare { unknown_: u() }),
        ManageError::NoRoom => Error::NoRoom(own::NoRoom { unknown_: u() }),
        ManageError::NoSuchKey => Error::NoSuchKey(own::NoSuchKey { unknown_: u() }),
        ManageError::Damaged => Error::Damaged(own::Damaged { unknown_: u() }),
        ManageError::StorageOffline => Error::StorageOffline(own::StorageOffline { unknown_: u() }),
        ManageError::OtherRealm => Error::OtherRealm(own::OtherRealm { unknown_: u() }),
        ManageError::BadRealm => Error::BadRealm(own::BadRealm { unknown_: u() }),
        ManageError::Unfinished => Error::Unfinished(own::Unfinished { unknown_: u() }),
        ManageError::BadDate => Error::BadDate(own::BadDate { unknown_: u() }),
        ManageError::NoEmergency => Error::NoEmergency(own::NoEmergency { unknown_: u() }),
        ManageError::BadKey => Error::BadKey(own::BadKey { unknown_: u() }),
        ManageError::OtherNode => Error::OtherNode(own::OtherNode { unknown_: u() }),
        ManageError::HasRealmKey => Error::HasRealmKey(own::HasRealmKey { unknown_: u() }),
        ManageError::UnreadableKey => Error::UnreadableKey(own::UnreadableKey { unknown_: u() }),
    }
}

type Rooted<'a, R> = Result<R, Fail<'a, root::errors::Error<'a>>>;

fn root_error<'a>(e: RootError) -> Fail<'a, root::errors::Error<'a>> {
    Fail::app(root_says(e))
}

fn root_says(e: RootError) -> root::errors::Error<'static> {
    use root::errors::{Error, detail as own};
    match e {
        RootError::NotNow(what) => Error::NotNow(own::NotNow {
            waits_for: of_root::WaitsFor(what.number().0),
            unknown_: u(),
        }),
        RootError::Stopped => Error::Stopped(own::Stopped { unknown_: u() }),
        RootError::NoSpare => Error::NoSpare(own::NoSpare { unknown_: u() }),
        RootError::Busy => Error::Busy(own::Busy { unknown_: u() }),
        RootError::NoRoot => Error::NoRoot(own::NoRoot { unknown_: u() }),
        RootError::NotSealed => Error::NotSealed(own::NotSealed { unknown_: u() }),
        RootError::AlreadySaved => Error::AlreadySaved(own::AlreadySaved { unknown_: u() }),
        RootError::OutOfOrder { filled } => Error::OutOfOrder(own::OutOfOrder {
            filled,
            unknown_: u(),
        }),
        RootError::BadFile => Error::BadFile(own::BadFile { unknown_: u() }),
        RootError::Unchecked => Error::Unchecked(own::Unchecked { unknown_: u() }),
        RootError::UsedUp => Error::UsedUp(own::UsedUp { unknown_: u() }),
    }
}

// ---- The service ----------------------------------------------------------

/// The service, as the call runtime calls it.
pub struct Serve<'k, W: World, S: Scheme> {
    keys: &'k RefCell<Keys<W, S>>,
    /// The eventcount that advances whenever `status` or `list` would say
    /// something else.
    changed: CSlot,
    clear: Clear,
    /// A call has begun this turn.
    called: bool,
    /// Who called `aspis.keys.root` last while it was theirs.
    root: Option<Payer>,
}

/// Whose the root key's session is, by the account that pays for it. Every
/// run of a program has the account of its grant.
fn client_of(payer: Payer) -> Client {
    Client(payer.number().into())
}

impl<'k, W: World, S: Scheme> Serve<'k, W, S> {
    /// `clear` clears the stack below it, and the thread's IPC buffer. It
    /// runs after each method that uses a key.
    pub fn new(keys: &'k RefCell<Keys<W, S>>, changed: CSlot, clear: Clear) -> Self {
        Serve {
            keys,
            changed,
            clear,
            called: false,
            root: None,
        }
    }

    /// What is left to do once a turn is over, before [`Serve::work`]. **After
    /// each turn, whatever it was:** a client's sessions end by a message to the
    /// grant minter, which no method hears of.
    ///
    /// - A root key goes, with all that belongs to it, if its client has no
    ///   session of the interface left.
    /// - After each message, `buf`, where the turn's answer was written, is
    ///   cleared, and what `clear` clears. Any may have had a recovery key in it,
    ///   whichever method took it: the call runtime refuses some before a method
    ///   hears of them, and a client may send one on the wrong session. It costs
    ///   little beside a signature. The answer went through the IPC buffer after
    ///   the method had returned, and the request lay on the stack above it.
    ///   **So the turn has to be over in a frame below the one that calls
    ///   this,** or `clear` doesn't reach it.
    pub fn end_turn<const G: usize, const A: usize, const N: usize>(
        &mut self,
        turn: &Turn,
        registry: &Registry<CSlot, G, A, N>,
        buf: &mut [u8],
    ) {
        let left = self.let_go(registry);
        let message = matches!(turn, Turn::Message);
        if message {
            buf.fill(0);
            black_box(buf);
        }
        if left || message {
            (self.clear)();
        }
    }

    /// Whether a root key's session was ended.
    fn let_go<const G: usize, const A: usize, const N: usize>(
        &mut self,
        registry: &Registry<CSlot, G, A, N>,
    ) -> bool {
        let mut keys = self.keys.borrow_mut();
        let Some(client) = keys.root_client() else {
            self.root = None;
            return false;
        };
        let stays = |p| client_of(p) == client && registry.has_session(p, ROOT);
        if self.root.is_some_and(stays) {
            return false;
        }
        keys.root_client_left(client);
        self.root = None;
        true
    }

    /// The service's own work ([`Keys::work`]), which the program has it do
    /// after each message, and when nothing came. A call that came just now
    /// and the work are one turn ([`Keys::begin_turn`]).
    pub fn work(&mut self) -> Time {
        let mut keys = self.keys.borrow_mut();
        if !core::mem::take(&mut self.called) {
            keys.begin_turn();
        }
        keys.work()
    }
}

/// The service is the one object that a bind can name, by naming none. A key
/// is never named ([`Binds`]).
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

    /// A turn begins with it, and [`Serve::work`] ends it.
    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let mut keys = self.keys.borrow_mut();
        keys.begin_turn();
        self.called = true;
        let session = host.session();
        let (object, payer, role) = (session.object, session.payer, session.role);
        let mut on = On {
            keys,
            changed: &self.changed,
            object,
            client: client_of(payer),
            role,
            used: false,
            said: None,
            signature: None,
            certificate: Vec::new(),
            asked: None,
            earlier: None,
            rows: Vec::new(),
        };
        match served {
            KEYS => keys::dispatch(&mut on, req, resp),
            MANAGE => manage::dispatch(&mut on, req, resp),
            ROOT => {
                root::dispatch(&mut on, req, resp);
                if on.keys.root_client() == Some(on.client) {
                    self.root = Some(payer);
                }
            }
            _ => lifecycle::dispatch(&mut on, req, resp),
        }
        if on.used {
            (self.clear)();
        }
    }
}

/// One request on a session.
struct On<'v, W: World, S: Scheme> {
    keys: RefMut<'v, Keys<W, S>>,
    changed: &'v CSlot,
    /// The session's.
    object: Object,
    /// Who pays for it.
    client: Client,
    /// The role of the grant that it was bound on.
    role: Option<u32>,
    /// The method used a private key, or something as secret.
    used: bool,
    // What an answer gives, while it is sent.
    said: Option<Status>,
    signature: Option<Box<Signature>>,
    certificate: Vec<u8>,
    asked: Option<Asked>,
    earlier: Option<EarlierKey>,
    rows: Vec<manage::types::Row<'static>>,
}

impl<W: World, S: Scheme> On<'_, W, S> {
    /// The key that this session is of.
    fn key<'a>(&self) -> Answer<'a, ObjectId> {
        match self.object {
            Object::Id(id) => Ok(ObjectId::from_octets(id)),
            // [`Binds`] makes no such session.
            Object::Unnamed | Object::Local(_) => Err(Fail::rpc(internal())),
        }
    }
}

impl<W: World, S: Scheme> keys::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn sign<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: keys::methods::sign::Request<'a>,
    ) -> Answer<'a, keys::methods::sign::Reply<'a>> {
        let key = self.key()?;
        let mut digest = [0; 64];
        for (to, octet) in digest.iter_mut().zip(req.digest.iter()) {
            *to = octet;
        }
        self.used = true;
        let signature = self.keys.sign(&key, &digest).map_err(sign_error)?;
        let signature: &[u8] = &self.signature.insert(signature)[..];
        Ok(keys::methods::sign::Reply {
            signature: Bytes::Borrowed(signature),
            unknown_: u(),
        })
    }

    fn public_key<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: keys::methods::public_key::Request<'a>,
    ) -> Answer<'a, keys::methods::public_key::Reply<'a>> {
        let key = self.key()?;
        let public = self.keys.public_key(&key).map_err(sign_error)?;
        Ok(keys::methods::public_key::Reply {
            key: Bytes::Borrowed(public),
            unknown_: u(),
        })
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: keys::methods::info::Request<'a>,
    ) -> Answer<'a, keys::methods::info::Reply<'a>> {
        let key = self.key()?;
        let (about, state) = self.keys.info(&key).map_err(sign_error)?;
        Ok(keys::methods::info::Reply {
            key: about.key.octets(),
            purpose: keys::types::Purpose(about.purpose.number().0),
            algorithm: keys::types::Algorithm(ALGORITHM.0),
            state: state.number(),
            unknown_: u(),
        })
    }
}

impl<W: World, S: Scheme> manage::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: manage::methods::status::Request<'a>,
    ) -> Managed<'a, manage::methods::status::Reply<'a>> {
        use manage::types::Signs;
        let s = self.said.insert(self.keys.status());
        let sign = |there: bool, sign: Signs| if there { sign.0 } else { 0 };
        Ok(manage::methods::status::Reply {
            phase: s.phase.number(),
            detects: Signs(
                sign(s.disk_serial, Signs::DISK_SERIAL)
                    | sign(s.vm_generation, Signs::VM_GENERATION),
            ),
            spare: s.spare,
            locked: s.locked,
            incarnation: s.incarnation,
            boots: s.boots,
            counted: s.counted,
            waits_for: s.waits_for.map(waits_for),
            problem: s.problem.map(|p| p.number()),
            node: s.node.map(|n| n.octets()),
            former: s.former.map(|n| n.octets()),
            realm: s.realm.as_ref().map(|r| Str::Borrowed(r.as_str())),
            root_key: s.root_key,
            emergency: s.emergency.as_ref().map(|d| Array(Seq::Slice(d))),
            lost_slot: s.lost_slot,
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: manage::methods::wait_points::Request<'a>,
    ) -> Managed<'a, manage::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        Ok(manage::methods::wait_points::Reply {
            changed: CapArg::Share(self.changed),
            unknown_: u(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: manage::methods::list::Request<'a>,
    ) -> Managed<'a, manage::methods::list::Reply<'a>> {
        let rows = self.keys.list().into_iter().map(|row| {
            let about = row.about.as_ref();
            manage::types::Row {
                // There are eight.
                row: u8::try_from(row.row).unwrap_or(u8::MAX),
                state: of_keys::KeyState(row.state.number().0),
                key: about.map(|a| a.key.octets()),
                purpose: about.map(|a| of_record::Purpose(a.purpose.number().0)),
                algorithm: about.map(|_| of_record::Algorithm(ALGORITHM.0)),
                created: about
                    .and_then(|a| a.created.as_ref())
                    .map(|d| of_record::Date {
                        seconds: d.seconds,
                        nanos: d.nanos,
                    }),
                unknown_: u(),
            }
        });
        self.rows = rows.collect();
        Ok(manage::methods::list::Reply {
            rows: Seq::Slice(&self.rows),
            unknown_: u(),
        })
    }

    fn create<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::create::Request<'a>,
    ) -> Managed<'a, manage::methods::create::Reply<'a>> {
        let purpose = Purpose::from_number(record::Purpose(req.purpose.0))
            .ok_or_else(|| Fail::rpc(malformed()))?;
        self.used = true;
        let key = self.keys.create(purpose).map_err(manage_error)?;
        Ok(manage::methods::create::Reply {
            key: key.octets(),
            unknown_: u(),
        })
    }

    fn destroy<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::destroy::Request<'a>,
    ) -> Managed<'a, manage::methods::destroy::Reply<'a>> {
        self.used = true;
        let done = self.keys.destroy(&ObjectId::from_octets(req.key));
        done.map_err(manage_error)?;
        Ok(manage::methods::destroy::Reply { unknown_: u() })
    }

    fn confirm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::confirm::Request<'a>,
    ) -> Managed<'a, manage::methods::confirm::Reply<'a>> {
        self.used = true;
        let done = self.keys.confirm(&ObjectId::from_octets(req.key));
        done.map_err(manage_error)?;
        Ok(manage::methods::confirm::Reply { unknown_: u() })
    }

    fn certify_node<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::certify_node::Request<'a>,
    ) -> Managed<'a, manage::methods::certify_node::Reply<'a>> {
        if req.at.nanos >= 1_000_000_000 {
            return Err(manage_error(ManageError::BadDate));
        }
        let emergency = req.emergency.map(|digest| {
            let mut octets = [0; 32];
            for (to, octet) in octets.iter_mut().zip(digest.iter()) {
                *to = octet;
            }
            octets
        });
        let which = which(req.which)?;
        self.used = true;
        let made = self
            .keys
            .certify_node(&req.realm, req.at.seconds, emergency.as_ref(), which);
        self.certificate = made.map_err(manage_error)?;
        Ok(manage::methods::certify_node::Reply {
            certificate: Bytes::Borrowed(&self.certificate),
            unknown_: u(),
        })
    }

    fn destroy_row<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::destroy_row::Request<'a>,
    ) -> Managed<'a, manage::methods::destroy_row::Reply<'a>> {
        self.used = true;
        self.keys.destroy_row(req.row).map_err(manage_error)?;
        Ok(manage::methods::destroy_row::Reply { unknown_: u() })
    }

    fn public_key<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::public_key::Request<'a>,
    ) -> Managed<'a, manage::methods::public_key::Reply<'a>> {
        let key = req.key.map(ObjectId::from_octets);
        let public = self.keys.public_key_of(key.as_ref());
        Ok(manage::methods::public_key::Reply {
            public_key: Bytes::Borrowed(public.map_err(manage_error)?),
            unknown_: u(),
        })
    }

    fn make_next<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: manage::methods::make_next::Request<'a>,
    ) -> Managed<'a, manage::methods::make_next::Reply<'a>> {
        self.used = true;
        let key = self.keys.make_next().map_err(manage_error)?;
        Ok(manage::methods::make_next::Reply {
            key: key.octets(),
            unknown_: u(),
        })
    }

    fn request<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::request::Request<'a>,
    ) -> Managed<'a, manage::methods::request::Reply<'a>> {
        let which = which(req.which)?;
        self.used = true;
        let asked = self.keys.request(which, &Uuid::from_octets(req.ca));
        let asked = self.asked.insert(asked.map_err(manage_error)?);
        Ok(manage::methods::request::Reply {
            request: Bytes::Borrowed(&asked.request),
            asking: Bytes::Borrowed(&asked.asking[..]),
            unknown_: u(),
        })
    }

    fn succession<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: manage::methods::succession::Request<'a>,
    ) -> Managed<'a, manage::methods::succession::Reply<'a>> {
        self.used = true;
        let earlier = self.keys.succession().map_err(manage_error)?;
        let earlier = self.earlier.insert(earlier);
        Ok(manage::methods::succession::Reply {
            statement: Bytes::Borrowed(&earlier.statement),
            public_key: Bytes::Borrowed(&earlier.public_key),
            signature: Bytes::Borrowed(&earlier.signature),
            unknown_: u(),
        })
    }

    fn switch_key<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::switch_key::Request<'a>,
    ) -> Managed<'a, manage::methods::switch_key::Reply<'a>> {
        self.used = true;
        let done = self.keys.switch_key(&ObjectId::from_octets(req.key));
        done.map_err(manage_error)?;
        Ok(manage::methods::switch_key::Reply { unknown_: u() })
    }

    fn take_emergency<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::take_emergency::Request<'a>,
    ) -> Managed<'a, manage::methods::take_emergency::Reply<'a>> {
        // The slot is written, so its private keys are sealed again.
        self.used = true;
        let done = self.keys.take_emergency(&req.realm, &req.key);
        done.map_err(manage_error)?;
        Ok(manage::methods::take_emergency::Reply { unknown_: u() })
    }

    fn renounce<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::renounce::Request<'a>,
    ) -> Managed<'a, manage::methods::renounce::Reply<'a>> {
        self.used = true;
        let done = self.keys.renounce(&Uuid::from_octets(req.node));
        done.map_err(manage_error)?;
        Ok(manage::methods::renounce::Reply { unknown_: u() })
    }

    /// The purpose is the grant's, and a client can name none.
    fn replace<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: manage::methods::replace::Request<'a>,
    ) -> Managed<'a, manage::methods::replace::Reply<'a>> {
        let purpose = self.role.and_then(of_role);
        let purpose = purpose.ok_or_else(|| manage_error(ManageError::NoSuchKey))?;
        self.used = true;
        let new = self
            .keys
            .replace(purpose, &ObjectId::from_octets(req.old))
            .map_err(manage_error)?;
        Ok(manage::methods::replace::Reply {
            key: new.octets(),
            unknown_: u(),
        })
    }
}

/// A recovery key, in a buffer that clears itself.
fn recovery(from: &Array<'_, u8, 32>) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    for (to, octet) in key.iter_mut().zip(from.iter()) {
        *to = octet;
    }
    key
}

/// **Every method that has a private key or a recovery key in its hands is
/// `used`.** The three others give or take what is encrypted or public.
impl<W: World, S: Scheme> root::Server for On<'_, W, S> {
    type Cap = CSlot;

    fn make<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::make::Request<'a>,
    ) -> Rooted<'a, root::methods::make::Reply<'a>> {
        // The decoder refuses 0.
        let generation = NonZeroU32::new(req.generation).ok_or_else(|| Fail::rpc(malformed()))?;
        let realm = ObjectId::from_octets(req.realm);
        self.used = true;
        let made = self
            .keys
            .make_root(self.client, AboutRoot { realm, generation });
        let RootPublic {
            public_key,
            emergency,
        } = made.map_err(root_error)?;
        Ok(root::methods::make::Reply {
            public_key: Bytes::Borrowed(public_key),
            emergency: Array(Seq::Slice(emergency)),
            unknown_: u(),
        })
    }

    fn fill<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::fill::Request<'a>,
    ) -> Rooted<'a, root::methods::fill::Reply<'a>> {
        let done = self.keys.fill_root(self.client, req.offset, &req.piece);
        done.map_err(root_error)?;
        Ok(root::methods::fill::Reply { unknown_: u() })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::open::Request<'a>,
    ) -> Rooted<'a, root::methods::open::Reply<'a>> {
        self.used = true;
        let recovery = recovery(&req.recovery);
        let opened = self.keys.open_root(self.client, req.length, &recovery);
        let RootPublic {
            public_key,
            emergency,
        } = opened.map_err(root_error)?;
        Ok(root::methods::open::Reply {
            public_key: Bytes::Borrowed(public_key),
            emergency: Array(Seq::Slice(emergency)),
            unknown_: u(),
        })
    }

    fn sign<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::sign::Request<'a>,
    ) -> Rooted<'a, root::methods::sign::Reply<'a>> {
        let mut digest = [0; 64];
        for (to, octet) in digest.iter_mut().zip(req.digest.iter()) {
            *to = octet;
        }
        self.used = true;
        let signature = self.keys.sign_with_root(self.client, &digest);
        let signature = signature.map_err(root_error)?;
        let signature: &[u8] = &self.signature.insert(signature)[..];
        Ok(root::methods::sign::Reply {
            signature: Bytes::Borrowed(signature),
            unknown_: u(),
        })
    }

    fn seal<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::seal::Request<'a>,
    ) -> Rooted<'a, root::methods::seal::Reply<'a>> {
        self.used = true;
        self.keys.seal_root(self.client).map_err(root_error)?;
        Ok(root::methods::seal::Reply { unknown_: u() })
    }

    fn sealed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::sealed::Request<'a>,
    ) -> Rooted<'a, root::methods::sealed::Reply<'a>> {
        let file = self.keys.sealed_root(self.client).map_err(root_error)?;
        Ok(root::methods::sealed::Reply {
            file: Bytes::Borrowed(file),
            unknown_: u(),
        })
    }

    /// The one answer with a secret. [`Serve::end_turn`] clears where it was.
    fn recovery<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::recovery::Request<'a>,
    ) -> Rooted<'a, root::methods::recovery::Reply<'a>> {
        self.used = true;
        let key = self.keys.root_recovery(self.client).map_err(root_error)?;
        Ok(root::methods::recovery::Reply {
            key: Array(Seq::Slice(key)),
            unknown_: u(),
        })
    }

    fn check<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::check::Request<'a>,
    ) -> Rooted<'a, root::methods::check::Reply<'a>> {
        self.used = true;
        let recovery = recovery(&req.recovery);
        let done = self.keys.check_root(self.client, req.length, &recovery);
        done.map_err(root_error)?;
        Ok(root::methods::check::Reply { unknown_: u() })
    }

    fn end<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::end::Request<'a>,
    ) -> Rooted<'a, root::methods::end::Reply<'a>> {
        self.used = true;
        self.keys.end_root(self.client).map_err(root_error)?;
        Ok(root::methods::end::Reply { unknown_: u() })
    }

    fn emergency<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::emergency::Request<'a>,
    ) -> Rooted<'a, root::methods::emergency::Reply<'a>> {
        let key = self.keys.root_emergency(self.client).map_err(root_error)?;
        Ok(root::methods::emergency::Reply {
            public_key: Bytes::Borrowed(key),
            unknown_: u(),
        })
    }
}

impl<W: World, S: Scheme> lifecycle::Server for On<'_, W, S> {
    type Cap = CSlot;

    /// Forgets every key. Each change was stored before it was answered, so
    /// one thing may be left to store: that this machine is a copy
    /// ([`Keys::clear`]).
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        self.used = true;
        self.keys.clear();
        Ok(lifecycle::methods::stop::Reply { unknown_: u() })
    }

    /// The thread that serves the clients answers, between two turns. The
    /// other thread's search may take as long as it takes.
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
        use ManageError as M;
        let key = ObjectId::from_octets([7; 32]);
        for e in [
            SignError::NotNow(WaitsFor::Reseed),
            SignError::Locked,
            SignError::NoKey,
            SignError::Stopped,
        ] {
            assert_eq!(name(sign_says(e)), name(e));
        }
        for e in vec![
            M::NotNow(WaitsFor::Reseed),
            M::Stopped,
            M::Exists(key),
            M::NoSpare,
            M::NoRoom,
            M::NoSuchKey,
            M::Damaged,
            M::StorageOffline,
            M::Unfinished,
            M::OtherRealm,
            M::BadRealm,
            M::BadDate,
            M::NoEmergency,
            M::BadKey,
            M::OtherNode,
            M::HasRealmKey,
            M::UnreadableKey,
        ] {
            assert_eq!(name(manage_says(e)), name(e));
        }
        use RootError as R;
        for e in [
            R::NotNow(WaitsFor::Reseed),
            R::Stopped,
            R::NoSpare,
            R::Busy,
            R::NoRoot,
            R::NotSealed,
            R::AlreadySaved,
            R::OutOfOrder { filled: 7 },
            R::BadFile,
            R::Unchecked,
            R::UsedUp,
        ] {
            assert_eq!(name(root_says(e)), name(e));
        }
    }
}
