// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session that is bound when it is needed, and what a call on it left.
//!
//! **A server may start again while the ceremony runs.** Its sessions are over
//! then, and there is no other until it is back. So a bind is tried until the
//! call's own time is over. The run decides what a lost answer means
//! (`aspis_ceremony::world::Lost`), so nothing here sends a change twice.

use aspis_call::MAX_INLINE;
use aspis_ceremony::world::Time;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel as _, Long, Rt, Session, Until, Want};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, Disposition, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    view::Str,
};

const SECOND: u128 = 1_000_000_000;
/// How long to wait before a bind is tried again.
const AGAIN: u64 = 250_000_000;
/// The program's name in its servers' logs.
pub const LABEL: &str = "ceremony";

/// The time now, in the run's own unit: the nanoseconds of the node's virtual
/// count.
pub fn now(caller: &Caller<'_, Rt>) -> Time {
    let count = u128::from(caller.kernel.now());
    let nanos = count * SECOND / u128::from(caller.timing.hz.max(1));
    Time(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A time as a count of the node's virtual counter.
pub fn count(caller: &Caller<'_, Rt>, time: Time) -> u64 {
    caller.timing.counts(time.0)
}

/// Waits until then, or for a shorter time.
pub fn sleep(caller: &Caller<'_, Rt>, until: Time) {
    let _ = caller.kernel.sleep_until(count(caller, until));
}

/// What a call that failed leaves.
pub struct Undone<T> {
    /// What the server said. None if nobody knows what became of the call, or
    /// if it was never sent.
    pub said: Option<T>,
    /// The session is of no use any more.
    over: bool,
}

impl<T> Undone<T> {
    /// An answer that is none.
    pub const UNUSABLE: Self = Undone {
        said: None,
        over: false,
    };

    /// The server said this, in whatever way.
    pub const fn says(said: T) -> Self {
        Undone {
            said: Some(said),
            over: false,
        }
    }

    /// What an error says. `named` gives the meaning of the interface's own
    /// errors. **What an earlier send of the same call did isn't known,** so
    /// then the error says nothing.
    pub fn of<E>(e: &CallError<'_, E>, named: impl FnOnce(&E) -> Option<T>) -> Self {
        let said = match (&e.kind, e.outcome) {
            (_, Outcome::Indeterminate) => None,
            (ErrorKind::App(own), _) => named(own),
            _ => None,
        };
        let over = match &e.kind {
            ErrorKind::Rpc(
                RpcError::Indeterminate(_) | RpcError::Unreachable(_) | RpcError::SessionEnded(_),
            ) => true,
            ErrorKind::Rpc(_) => e.disposition == Disposition::REBIND,
            _ => false,
        };
        Undone { said, over }
    }

    /// For a method that has no errors of its own.
    pub fn lost<E>(e: &CallError<'_, E>) -> Self {
        Self::of(e, |_| None)
    }
}

/// What makes a session one of an interface.
pub struct Kind<'p, C, const BUF: usize> {
    pub meta: &'static InterfaceMeta,
    /// The groups of methods that the grant allows, if not all of them. A bind
    /// that asks for more is refused.
    pub groups: Option<&'static [Str<'static>]>,
    /// The generated client over a session, and its session again.
    pub client: fn(Session<'p, Rt, BUF>) -> C,
    pub channel: fn(&mut C) -> &mut Session<'p, Rt, BUF>,
}

/// The session. `C` is its generated client.
pub struct Link<'p, C, const BUF: usize = MAX_INLINE> {
    pub caller: Caller<'p, Rt>,
    /// None if the session came without one, and can't be had again.
    grant: Option<CSlot>,
    kind: Kind<'p, C, BUF>,
    session: Option<C>,
    /// What long messages need, while no session has it.
    long: Option<Long<'p, Rt>>,
}

impl<'p, C, const BUF: usize> Link<'p, C, BUF> {
    /// Through the grant in this slot. Nothing is called yet.
    pub fn new(
        caller: &Caller<'p, Rt>,
        grant: CSlot,
        kind: Kind<'p, C, BUF>,
        long: Option<Long<'p, Rt>>,
    ) -> Self {
        Link {
            caller: caller.clone(),
            grant: Some(grant),
            kind,
            session: None,
            long,
        }
    }

    /// Over the session in this slot, which stays the process's.
    pub fn given(
        caller: &Caller<'p, Rt>,
        session: CSlot,
        minor: u16,
        kind: Kind<'p, C, BUF>,
    ) -> Self {
        let session = (kind.client)(Session::borrowed(caller, session, minor));
        Link {
            caller: caller.clone(),
            grant: None,
            kind,
            session: Some(session),
            long: None,
        }
    }

    pub fn is_bound(&self) -> bool {
        self.session.is_some()
    }

    /// Makes a session by `until`, if there is none. False if there is none
    /// then.
    fn bind(&mut self, until: Time) -> bool {
        if self.session.is_some() {
            return true;
        }
        let Some(grant) = self.grant else {
            return false;
        };
        let want = Want {
            groups: self.kind.groups,
            ..Want::all(self.kind.meta, LABEL)
        };
        let mut binder = Binder::new(&self.caller, grant);
        loop {
            let at = now(&self.caller);
            if at >= until {
                return false;
            }
            let by = Until::At(count(&self.caller, until));
            if let Ok(mut session) = binder.bind_with::<BUF>(&want, by) {
                session.set_long(self.long.take());
                self.session = Some((self.kind.client)(session));
                return true;
            }
            sleep(&self.caller, at.after(AGAIN).min(until));
        }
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

    /// The same, and gives back what long messages need.
    pub fn into_long(mut self) -> Option<Long<'p, Rt>> {
        self.forget();
        self.long.take()
    }

    /// Clears what the last messages left, for one that had a secret in it.
    pub fn clear(&mut self) {
        if let Some(client) = &mut self.session {
            (self.kind.channel)(client).clear_messages();
        }
    }

    /// Makes a call by `until`, on a new session if there is none. A session
    /// that turns out to be over is gone after this.
    pub fn call<T, E>(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut C, &CallOptions) -> Result<T, Undone<E>>,
    ) -> Result<T, Undone<E>> {
        let unsent = Undone {
            said: None,
            over: false,
        };
        if !self.bind(until) {
            return Err(unsent);
        }
        let by = count(&self.caller, until);
        let Some(client) = &mut self.session else {
            return Err(unsent);
        };
        let done = once(client, &CallOptions::new(Until::At(by).deadline()));
        if matches!(done, Err(Undone { over: true, .. })) {
            self.forget();
        }
        done
    }

    /// The same for a call that may be made twice: once more on a new session
    /// if the one that was there turned out to be over.
    pub fn ask<T, E>(
        &mut self,
        until: Time,
        mut once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone<E>>,
    ) -> Result<T, Undone<E>> {
        let was_there = self.is_bound();
        match self.call(until, &mut once) {
            Err(Undone { over: true, .. }) if was_there && self.grant.is_some() => {
                self.call(until, once)
            }
            done => done,
        }
    }
}
