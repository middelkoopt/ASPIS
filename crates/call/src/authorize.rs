// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server of `aspis.bind/1`, and who decides a bind (ADR 0072, rules 1,
//! 3 and 4; docs/design/call-language.md, "Binding").
//!
//! Below the bootstrap line the grant's badge is the authority, and
//! [`Bootstrap`] checks a bind against what the grant allows. C39's policy
//! enforcement point is another [`Authorizer`] (ADR 0079, rule 7).
//!
//! **An authorizer that takes credentials has more to say than yes or no.**
//! It hears which session came of its yes and that one ended, is asked before
//! each call on a session, and may end one between two messages. All of that
//! does nothing unless the authorizer says otherwise, and one that takes no
//! credentials needs none of it.

use aspis_interfaces::aspis::bind::v1::{
    self as v1, Server,
    errors::Error,
    methods::{bind, renew, word},
    types::Credentials,
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail},
    error::RpcError,
    rpc::v1::{
        errors::detail,
        types::{SessionEnd, TokenProblem},
    },
    view::{Array, Seq, Unknown},
};

use crate::{
    accounts::Payer,
    grants::{Allowed, Grant, Groups, Versions},
    limits::Served,
    port::Port,
    session::{
        GrantId, Label, MethodSet, NotMade, Object, Of, Opening, Registry, Session, SessionId,
    },
};

/// The length of a manager's word.
pub const WORD_LEN: usize = v1::consts::WORD_LEN as usize;

/// The objects a server has.
pub trait Objects {
    /// The object with this ID, if the server has it. Without an ID: the
    /// server itself, if it is an object that has none, as a driver is (ADR
    /// 0070, rule 5). A server whose objects have IDs answers None to that.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object>;
}

/// What a bind that may go ahead opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// The interface and major, by their place in what the server serves.
    pub served: u8,
    /// The minor the server will speak.
    pub minor: u16,
    pub granted: MethodSet,
    pub object: Object,
}

/// Why a bind is refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Denied {
    /// `version_unsupported`. The runtime lists what is served.
    Version,
    Error(RpcError<'static>),
    /// The same, and the client may try again after so many nanoseconds. That
    /// goes into the error's envelope. It is for a server that can't say yet
    /// whether it has the object, and then says so of any that the grant lets
    /// the client name.
    Later(RpcError<'static>, u64),
}

/// Whether a session may be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoesOn {
    Yes,
    /// It is over. The runtime ends it, and the client hears why.
    Over(SessionEnd),
    /// Nobody knows yet. The request is refused as `overloaded`, and nothing
    /// runs. The client may send it again after so many nanoseconds.
    NotNow(u64),
}

/// Decides binds, and what becomes of the sessions.
///
/// Whatever has a default here is for an authorizer that takes credentials.
/// The runtime calls each from the server's own thread, one at a time, and a
/// client waits meanwhile. So none may wait long.
pub trait Authorizer {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied>;

    /// The manager's word, which a client's proof is made with (`aspis.bind`
    /// 1.1). Each run of the server has another, and it may change meanwhile.
    ///
    /// **An authorizer with a word is one that takes credentials.** The
    /// runtime asks once, as the server starts. With a word, the server speaks
    /// `aspis.bind` 1.1: its grants may send memory along, since credentials
    /// are longer than a message. Without one it speaks 1.0, and nothing below
    /// is of use.
    fn word(&self) -> Option<[u8; WORD_LEN]> {
        None
    }

    /// The last yes opened this session. Answers at which value of the node's
    /// count it ends if nobody renews it, or None if it needs no renewal.
    ///
    /// Every yes is followed at once by this or by
    /// [`not_opened`](Authorizer::not_opened).
    fn opened(&mut self, id: SessionId, session: &Session) -> Option<u64> {
        let _ = (id, session);
        None
    }

    /// The last yes opened nothing: there was no room, or the kernel refused.
    fn not_opened(&mut self) {}

    /// A method on the session `through` made the session `id`, which no bind
    /// asked for. If the answer doesn't give it, it ends at once.
    fn issued(&mut self, id: SessionId, through: SessionId) {
        let _ = (id, through);
    }

    /// A session has ended, for whatever reason: any session of the server's,
    /// those too that this authorizer never heard of. Its ID is another's
    /// from now on.
    fn ended(&mut self, id: SessionId) {
        let _ = id;
    }

    /// A request came on this session, and is about to run. It is asked too
    /// before a client gets another badge of the session, and before each pull
    /// of a stream.
    ///
    /// It isn't asked before a badge or a stream is closed, nor before an
    /// answer is given again whose request has run.
    fn goes_on(&mut self, id: SessionId, session: &Session) -> GoesOn {
        let _ = (id, session);
        GoesOn::Yes
    }

    /// New credentials for a session that was bound on this grant. Answers at
    /// which value of the node's count it ends now. A refusal leaves the
    /// session as it was.
    fn renew<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Session,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        let _ = (grant, id, session, shown);
        Err(unknown_credentials())
    }

    /// At which value of the node's count [`tend`](Authorizer::tend) has
    /// something to do, if no message comes before. One that is past already
    /// means at once.
    fn due(&self) -> Option<u64> {
        None
    }

    /// Does one piece of what is due at `now`, if anything is, and says which
    /// session is over. The server calls it between two messages, and again
    /// for as long as [`due`](Authorizer::due) is past.
    fn tend(&mut self, now: u64) -> Option<(SessionId, SessionEnd)> {
        let _ = now;
        None
    }
}

/// The authorizer below the bootstrap line: a grant allows what the
/// server's spawner told it to, and shows no credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bootstrap;

/// A refusal of credentials that this authorizer doesn't know.
fn unknown_credentials() -> Denied {
    Denied::Error(RpcError::TokenRejected(detail::TokenRejected {
        reason: TokenProblem::OTHER,
        unknown_: Unknown::default(),
    }))
}

fn no_such_object() -> Denied {
    Denied::Error(RpcError::NoSuchObject(detail::NoSuchObject {
        unknown_: Unknown::default(),
    }))
}

/// What a bind outside its grant gets. The holder of a grant that names its
/// object knows of it, and any other learns nothing (ADR 0065, rule 7).
fn outside<C>(grant: &Grant<C>) -> Denied {
    match grant.object {
        None => no_such_object(),
        Some(_) => Denied::Error(RpcError::BindRefused(detail::BindRefused {
            acr_values: None,
            max_age: None,
            unknown_: Unknown::default(),
        })),
    }
}

impl Authorizer for Bootstrap {
    /// Refuses, in this order: any credentials, the object, an interface or
    /// a major outside the grant, a version that isn't served, and groups
    /// outside the grant.
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        // This server knows no credentials of any kind. The client may count
        // on what it showed, so it is never ignored.
        if req.credentials.is_some() {
            return Err(unknown_credentials());
        }
        let object = match (&grant.object, &req.object) {
            (Some(names), Some(asked)) if names != asked => None,
            (Some(names), _) => objects.resolve(Some(names)),
            (None, asked) => objects.resolve(asked.as_ref()),
        }
        .ok_or_else(no_such_object)?;

        let of = |a: &Allowed| served.get(usize::from(a.served));
        let interface = |s: &Served| s.meta.id == req.interface;
        if !grant.allows().any(|a| of(a).is_some_and(interface)) {
            return Err(outside(grant));
        }
        let place = served
            .iter()
            .position(|s| interface(s) && s.meta.major == req.major);
        let (place, s) = place
            .and_then(|i| Some((u8::try_from(i).ok()?, served.get(i)?)))
            .ok_or(Denied::Version)?;
        let allowed = grant
            .allows()
            .find(|a| a.served == place)
            .ok_or_else(|| outside(grant))?;
        if req.minimum_minor > s.highest_minor {
            return Err(Denied::Version);
        }

        let minor = s.highest_minor;
        // All that it asks for, or nothing; and never a session with no
        // method, which would be of no use.
        let granted = match &req.groups {
            None => Some(Groups::All),
            Some(names) => Groups::named(s.meta, names.iter()),
        }
        .filter(|g| g.within(allowed.groups))
        .map(|g| MethodSet::of(s.meta, minor, g))
        .filter(|m| !m.is_empty())
        .ok_or_else(|| outside(grant))?;
        Ok(Decision {
            served: place,
            minor,
            granted,
            object,
        })
    }
}

/// The server of `aspis.bind/1` for one bind, on the grant whose badge it
/// came with.
pub struct Binder<'m, P: Port, U, const G: usize, const A: usize, const N: usize> {
    registry: &'m mut Registry<P::Cap, G, A, N>,
    port: &'m P,
    authorizer: &'m mut U,
    objects: &'m dyn Objects,
    grant: GrantId,
    versions: Versions,
    /// What the answer to `word` borrows.
    word: [u8; WORD_LEN],
}

impl<'m, P: Port, U: Authorizer, const G: usize, const A: usize, const N: usize>
    Binder<'m, P, U, G, A, N>
{
    pub fn new(
        registry: &'m mut Registry<P::Cap, G, A, N>,
        port: &'m P,
        authorizer: &'m mut U,
        objects: &'m dyn Objects,
        grant: GrantId,
    ) -> Self {
        Binder {
            registry,
            port,
            authorizer,
            objects,
            grant,
            versions: Versions::NONE,
            word: [0; WORD_LEN],
        }
    }
}

impl<P: Port, U: Authorizer, const G: usize, const A: usize, const N: usize> Server
    for Binder<'_, P, U, G, A, N>
{
    type Cap = P::Cap;

    fn bind<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: bind::Request<'a>,
    ) -> Result<bind::Reply<'a, CapArg<'a, P::Cap>>, Fail<'a, Error<'a>>> {
        let served = self.registry.served;
        let Some(grant) = self.registry.grant(self.grant) else {
            return Err(refusal(no_such_object(), &mut self.versions, served, &req));
        };
        let (role, remote) = (grant.role, grant.remote);
        let d = match self.authorizer.authorize(grant, &req, served, self.objects) {
            Ok(d) => d,
            Err(e) => return Err(refusal(e, &mut self.versions, served, &req)),
        };
        // No authorizer can let another node in here (ADR 0066, rule 4).
        let local = served.get(usize::from(d.served)).map(|s| s.meta.local);
        if remote && local != Some(false) {
            self.authorizer.not_opened();
            return Err(Fail::rpc(RpcError::LocalOnly(detail::LocalOnly {
                unknown_: Unknown::default(),
            })));
        }
        let o = Opening {
            of: Of::Served(d.served),
            minor: d.minor,
            granted: d.granted,
            object: d.object,
            // From the capability it came on, never from a field (ADR 0072,
            // rule 6).
            remote,
            bound_for_peer: remote,
            role,
            label: Label::new(&req.label),
        };
        let payer = Payer::of_grant(self.grant.0);
        match self.registry.open(payer, Some(payer), o, self.port) {
            Ok(opened) => {
                let s = self.registry.session(opened.session);
                let ends = s.and_then(|s| {
                    let at = self.authorizer.opened(opened.session, s)?;
                    Some((s.number, at))
                });
                Ok(bind::Reply {
                    session: CapArg::Move(opened.cap),
                    minor: d.minor,
                    number: ends.map(|(number, _)| number),
                    ends: ends.map(|(_, at)| at),
                    unknown_: Unknown::default(),
                })
            }
            Err(e) => {
                self.authorizer.not_opened();
                Err(Fail::rpc(match e {
                    NotMade::Limit(l) => l.error(),
                    NotMade::Port(e) => e.error,
                    // An authorizer that allowed what the server doesn't serve.
                    NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => internal(),
                }))
            }
        }
    }

    fn word<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        _: word::Request<'a>,
    ) -> Result<word::Reply<'a>, Fail<'a, Error<'a>>> {
        // The runtime lets nobody get here without one, unless the authorizer
        // has lost its word since the start.
        self.word = self
            .authorizer
            .word()
            .ok_or_else(|| Fail::rpc(internal()))?;
        Ok(word::Reply {
            word: Array(Seq::Slice(&self.word)),
            unknown_: Unknown::default(),
        })
    }

    fn renew<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: renew::Request<'a>,
    ) -> Result<renew::Reply<'a>, Fail<'a, Error<'a>>> {
        // Who holds this grant learns nothing of another's sessions.
        let payer = Payer::of_grant(self.grant.0);
        let of = self.registry.numbered(payer, req.number);
        let (Some(grant), Some((id, s))) = (self.registry.grant(self.grant), of) else {
            return Err(Fail::rpc(RpcError::SessionEnded(detail::SessionEnded {
                reason: SessionEnd::UNKNOWN,
                unknown_: Unknown::default(),
            })));
        };
        match self.authorizer.renew(grant, id, s, &req.credentials) {
            Ok(ends) => Ok(renew::Reply {
                ends,
                unknown_: Unknown::default(),
            }),
            // No version of an interface is asked for here.
            Err(Denied::Version) => Err(Fail::rpc(internal())),
            Err(Denied::Error(e)) => Err(Fail::rpc(e)),
            Err(Denied::Later(e, nanoseconds)) => Err(Fail::rpc(e).after(nanoseconds)),
        }
    }
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(detail::Internal {
        unknown_: Unknown::default(),
    })
}

fn refusal<'a>(
    d: Denied,
    versions: &'a mut Versions,
    served: &[Served],
    req: &bind::Request<'_>,
) -> Fail<'a, Error<'a>> {
    match d {
        Denied::Version => Fail::rpc(versions.unsupported(served, &req.interface)),
        Denied::Error(e) => Fail::rpc(e),
        Denied::Later(e, nanoseconds) => Fail::rpc(e).after(nanoseconds),
    }
}
