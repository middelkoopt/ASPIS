// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session that is bound when it is needed, and what a call on it left. It
//! is the link of `aspis-authz-sessions`, with [`Link::change`] beside it.

use aspis_call::MAX_INLINE;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, Session, Until, Want};
use aspis_tree_replica::Time;
use idl_rt::{
    channel::CallOptions,
    error::{CallError, Disposition, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    view::Str,
};

const SECOND: u128 = 1_000_000_000;
/// The service's name in its servers' logs.
pub(crate) const LABEL: &str = "provider";

/// The time now, on the provider's clock: the node's virtual count, in
/// nanoseconds.
pub fn now<K: Kernel>(caller: &Caller<'_, K>) -> Time {
    at(caller, caller.kernel.now())
}

/// A count of the node's virtual counter as a time.
pub(crate) fn at<K: Kernel>(caller: &Caller<'_, K>, count: u64) -> Time {
    let count = u128::from(count);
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
pub(crate) struct Kind<'a, K: Kernel, C, const BUF: usize = MAX_INLINE> {
    pub meta: &'static InterfaceMeta,
    /// The groups of methods that the grant allows, if not all of them. A bind
    /// that asks for more is refused.
    pub groups: Option<&'static [Str<'static>]>,
    /// The generated client over a session, and its session again.
    pub client: fn(Session<'a, K, BUF>) -> C,
    pub channel: fn(&mut C) -> &mut Session<'a, K, BUF>,
}

/// The session. `C` is its generated client, and `BUF` its longest request,
/// with the header.
pub(crate) struct Link<'a, K: Kernel, C, const BUF: usize = MAX_INLINE> {
    pub caller: Caller<'a, K>,
    /// None if the session came without one, and can't be had again.
    grant: Option<CSlot>,
    kind: Kind<'a, K, C, BUF>,
    session: Option<C>,
    /// What long answers need, while no session has it.
    long: Option<Long<'a, K>>,
}

impl<'a, K: Kernel, C, const BUF: usize> Link<'a, K, C, BUF> {
    /// Through the grant in this slot, which stays the caller's. Nothing is
    /// called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, kind: Kind<'a, K, C, BUF>) -> Self {
        Link {
            caller: caller.clone(),
            grant: Some(grant),
            kind,
            session: None,
            long: None,
        }
    }

    /// Over the session in this slot, which stays the caller's.
    pub fn given(
        caller: &Caller<'a, K>,
        session: CSlot,
        minor: u16,
        kind: Kind<'a, K, C, BUF>,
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
        let mut session = binder
            .bind_with::<BUF>(&want, Until::At(by))
            .map_err(|_| refused)?;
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

    /// The same for a change that belongs to no other: on a new session only if
    /// the one that was there had ended before it got the call. **One of which
    /// nobody knows whether it was made isn't made again.** The runtime
    /// doesn't send it again by itself either.
    pub fn change<T>(
        &mut self,
        until: Time,
        mut once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, Undone> {
        let channel = self.kind.channel;
        let mut alone = |client: &mut C, opts: &CallOptions| {
            channel(client).set_auto_retries(0);
            let done = once(client, opts);
            // As many as there may be, for every other call.
            channel(client).set_auto_retries(u8::MAX);
            done
        };
        let is_new = !self.is_bound();
        self.bind(until)?;
        match self.call(until, &mut alone) {
            Err(Undone {
                over: true,
                why: Why::Refused,
            }) if !is_new => {
                self.bind(until)?;
                self.call(until, alone)
            }
            done => done,
        }
    }

    /// Clears what the last messages left in the session.
    pub fn clear(&mut self) {
        if let Some(client) = &mut self.session {
            (self.kind.channel)(client).clear_messages();
        }
    }
}
