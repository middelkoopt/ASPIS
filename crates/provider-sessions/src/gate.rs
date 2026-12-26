// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who gets a session with the provider: [`Gate`], over the enforcer of
//! `aspis-enforce`.
//!
//! | Interface | Who |
//! | --- | --- |
//! | `aspis.login/1` | A program by its grant alone, if the grant's role is that of one of [the programs](aspis_provider::Program). Nobody has a token before a login. |
//! | `aspis.people/1` | Whoever policy lets, by their tokens, on the realm's one object for its people. **A grant alone never gives it.** |
//! | `aspis.lifecycle/1` | The root server, on a session that the program offers. |
//!
//! The gate also remembers two things that the provider needs and that no
//! method hears of: whose token the request that runs now came with, and which
//! sessions have ended. A login belongs to its session.

use alloc::vec::Vec;
use core::cell::RefCell;

use aspis_call::{
    authorize::{Authorizer, Decision, Denied, GoesOn, Objects, WORD_LEN},
    grants::Grant,
    limits::Served,
    session::{Of, Session, SessionId},
};
use aspis_enforce::{Enforcer, Node, Pdp, Things};
use aspis_interfaces::aspis::{
    bind::v1::{methods::bind, types::Credentials},
    login::v1 as login,
};
use idl_rt::{
    error::RpcError,
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
};

use crate::{
    policy::Whose,
    wire::{LIFECYCLE, LOGIN},
};

/// What the gate remembers for the provider. One thread has both.
#[derive(Debug)]
pub struct Open {
    /// Whose request runs now, if it came on a session with tokens.
    whose: RefCell<Option<Whose>>,
    /// The sessions of `aspis.login` that are open, with their numbers.
    logins: RefCell<Vec<(SessionId, u64)>>,
    /// The numbers of those that have ended, until the provider hears.
    ended: RefCell<Vec<u64>>,
}

impl Open {
    /// Nobody has a session yet.
    pub(crate) const fn new() -> Self {
        Open {
            whose: RefCell::new(None),
            logins: RefCell::new(Vec::new()),
            ended: RefCell::new(Vec::new()),
        }
    }

    /// Whose request runs now.
    pub(crate) fn whose(&self) -> Option<Whose> {
        self.whose.borrow().clone()
    }

    /// The sessions that have ended since this was asked last.
    pub(crate) fn ended(&self) -> Vec<u64> {
        self.ended.take()
    }

    fn end(&self, id: SessionId) {
        let mut logins = self.logins.borrow_mut();
        let mut ended = self.ended.borrow_mut();
        logins.retain(|(of, number)| {
            if *of == id {
                ended.push(*number);
            }
            *of != id
        });
    }
}

/// The server's authorizer (module docs).
#[derive(Debug)]
pub struct Gate<'c, N, P, T> {
    guard: Enforcer<N, P, T>,
    open: &'c Open,
}

impl<'c, N, P, T> Gate<'c, N, P, T> {
    /// Over an enforcer whose list of trusted roles is that of the programs
    /// ([`roles`](crate::wire::roles)).
    pub const fn new(guard: Enforcer<N, P, T>, open: &'c Open) -> Self {
        Gate { guard, open }
    }

    /// The enforcer, for its counts.
    pub const fn guard(&self) -> &Enforcer<N, P, T> {
        &self.guard
    }
}

fn refused() -> Denied {
    Denied::Error(RpcError::BindRefused(detail::BindRefused {
        acr_values: None,
        max_age: None,
        unknown_: Unknown::default(),
    }))
}

impl<N: Node, P: Pdp, T: Things> Authorizer for Gate<'_, N, P, T> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        // Without tokens the enforcer lets a program's role have whatever its
        // grant allows.
        if req.credentials.is_none() && req.interface != login::ID {
            return Err(refused());
        }
        self.guard.authorize(grant, req, served, objects)
    }

    fn word(&self) -> Option<[u8; WORD_LEN]> {
        self.guard.word()
    }

    fn opened(&mut self, id: SessionId, session: &Session) -> Option<u64> {
        // Should the server have kept quiet about an end.
        self.open.end(id);
        if session.of == Of::Served(LOGIN) {
            self.open.logins.borrow_mut().push((id, session.number));
        }
        self.guard.opened(id, session)
    }

    fn not_opened(&mut self) {
        self.guard.not_opened();
    }

    fn issued(&mut self, id: SessionId, through: SessionId) {
        self.guard.issued(id, through);
    }

    fn ended(&mut self, id: SessionId) {
        self.open.end(id);
        self.guard.ended(id);
    }

    fn goes_on(&mut self, id: SessionId, session: &Session) -> GoesOn {
        self.open.whose.replace(None);
        // The program itself made that one, for the root server. No bind gives
        // such a session, so the enforcer has never heard of it.
        if session.of == Of::Served(LIFECYCLE) {
            return GoesOn::Yes;
        }
        let goes_on = self.guard.goes_on(id, session);
        if matches!(goes_on, GoesOn::Yes) {
            let whose = self.guard.bearer(id).map(Whose::from);
            self.open.whose.replace(whose);
        }
        goes_on
    }

    fn renew<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Session,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        self.guard.renew(grant, id, session, shown)
    }

    fn due(&self) -> Option<u64> {
        self.guard.due()
    }

    fn tend(&mut self, now: u64) -> Option<(SessionId, SessionEnd)> {
        self.guard.tend(now)
    }
}
