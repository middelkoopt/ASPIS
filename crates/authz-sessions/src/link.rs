// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session that is bound when it is needed, and what a call on it left.

use aspis_authz::world::Time;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, Session, Until, Want};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, Disposition, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    view::Str,
};

const SECOND: u128 = 1_000_000_000;
/// The service's name in its servers' logs.
pub(crate) const LABEL: &str = "authz-server";

/// The time now, on the clock that this crate's limits are measured with: the
/// node's virtual count, in nanoseconds.
pub fn now<K: Kernel>(caller: &Caller<'_, K>) -> Time {
    let count = u128::from(caller.kernel.now());
    let nanos = count * SECOND / u128::from(caller.timing.hz.max(1));
    Time(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A time as a count of the node's virtual counter.
pub(crate) fn count<K: Kernel>(caller: &Caller<'_, K>, time: Time) -> u64 {
    caller.timing.counts(time.0)
}

/// Why a call wasn't done, or what is known of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Why {
    /// It was refused, or never sent. Nothing changed.
    Refused,
    /// What was asked for may have happened or not.
    Unknown,
    /// There is no room for it, and nothing changed.
    Full,
    /// What the call names isn't there, and nothing changed.
    Gone,
    /// Nothing changed, and the next try has less to do.
    Unfinished,
}

/// What a call that failed leaves.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Undone {
    pub why: Why,
    /// The session is of no use any more.
    pub over: bool,
}

impl Undone {
    /// An answer that is none.
    pub const UNUSABLE: Undone = Undone {
        why: Why::Unknown,
        over: false,
    };

    /// What an error says. `named` gives the meaning of the interface's own,
    /// unless an earlier send of the same call may have run.
    pub fn of<E>(e: &CallError<'_, E>, named: impl FnOnce(&E) -> Why) -> Undone {
        let why = match (&e.kind, e.outcome) {
            (_, Outcome::Indeterminate) => Why::Unknown,
            (ErrorKind::App(own), _) => named(own),
            (_, Outcome::Refused | Outcome::Unreachable) => Why::Refused,
            (_, Outcome::Failed) => Why::Unknown,
        };
        let over = match &e.kind {
            ErrorKind::Rpc(
                RpcError::Indeterminate(_) | RpcError::Unreachable(_) | RpcError::SessionEnded(_),
            ) => true,
            ErrorKind::Rpc(_) => e.disposition == Disposition::REBIND,
            _ => false,
        };
        Undone { why, over }
    }
}

/// What makes a session one of an interface.
pub(crate) struct Kind<'a, K: Kernel, C> {
    pub meta: &'static InterfaceMeta,
    /// The groups of methods that the grant allows, if not all of them. A bind
    /// that asks for more is refused.
    pub groups: Option<&'static [Str<'static>]>,
    /// The generated client over a session, and its session again.
    pub client: fn(Session<'a, K>) -> C,
    pub channel: fn(&mut C) -> &mut Session<'a, K>,
}

/// The session. `C` is its generated client.
pub(crate) struct Link<'a, K: Kernel, C> {
    pub caller: Caller<'a, K>,
    /// None if the session came without one, and can't be had again.
    grant: Option<CSlot>,
    kind: Kind<'a, K, C>,
    session: Option<C>,
    /// What long answers need, while no session has it.
    long: Option<Long<'a, K>>,
}

impl<'a, K: Kernel, C> Link<'a, K, C> {
    /// Through the grant in this slot, which stays the caller's. Nothing is
    /// called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, kind: Kind<'a, K, C>) -> Self {
        Link {
            caller: caller.clone(),
            grant: Some(grant),
            kind,
            session: None,
            long: None,
        }
    }

    /// Over the session in this slot, which stays the caller's.
    pub fn given(caller: &Caller<'a, K>, session: CSlot, minor: u16, kind: Kind<'a, K, C>) -> Self {
        let session = (kind.client)(Session::borrowed(caller, session, minor));
        Link {
            caller: caller.clone(),
            grant: None,
            kind,
            session: Some(session),
            long: None,
        }
    }

    /// With room for long answers.
    pub fn with_long(mut self, long: Long<'a, K>) -> Self {
        self.long = Some(long);
        self
    }

    pub fn is_bound(&self) -> bool {
        self.session.is_some()
    }

    /// Makes a session by `until`, if there is none. A bind changes nothing
    /// that the service asks about.
    pub fn bind(&mut self, until: Time) -> Result<(), Undone> {
        if self.session.is_some() {
            return Ok(());
        }
        let refused = Undone {
            why: Why::Refused,
            over: true,
        };
        // Apart from the request that the thread serves: its deadline would
        // bound this call too.
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        let grant = self.grant.filter(|_| self.caller.kernel.now() < by);
        let mut binder = Binder::new(&self.caller, grant.ok_or(refused)?);
        let want = Want {
            groups: self.kind.groups,
            ..Want::all(self.kind.meta, LABEL)
        };
        let mut session = binder.bind(&want, Until::At(by)).map_err(|_| refused)?;
        session.set_long(self.long.take());
        self.session = Some((self.kind.client)(session));
        Ok(())
    }

    /// Lets go of the session. Its drop closes it. One that nobody can bind
    /// again stays, and says each time that it is over.
    pub fn forget(&mut self) {
        if self.grant.is_none() {
            return;
        }
        if let Some(mut client) = self.session.take()
            && let Some(long) = (self.kind.channel)(&mut client).set_long(None)
        {
            self.long = Some(long);
        }
    }

    /// Makes a call by `until`, **only on the session that is there, so with
    /// the same run of the server.** A new run knows nothing of what the last
    /// one was told. A session that turns out to be over is gone after this.
    pub fn call<T>(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, Undone> {
        let refused = |over| Undone {
            why: Why::Refused,
            over,
        };
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        let Some(client) = &mut self.session else {
            return Err(refused(true));
        };
        if self.caller.kernel.now() >= by {
            return Err(refused(false));
        }
        let done = once(client, &CallOptions::new(Until::At(by).deadline()));
        if matches!(done, Err(Undone { over: true, .. })) {
            self.forget();
        }
        done
    }

    /// The same for a call that changes nothing and belongs to no other: on a
    /// new session if there is none, or if the one that is there is over.
    pub fn ask<T>(
        &mut self,
        until: Time,
        mut once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, Undone> {
        let is_new = !self.is_bound();
        self.bind(until)?;
        match self.call(until, &mut once) {
            Err(Undone { over: true, .. }) if !is_new => {
                self.bind(until)?;
                self.call(until, once)
            }
            done => done,
        }
    }
}
