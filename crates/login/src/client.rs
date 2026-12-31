// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of `aspis.login/1`.
//!
//! **Nothing is sent again by itself.** Whoever sends a passphrase twice may
//! have two wrong tries for one. The one exception is a session that had ended
//! before it got the call: then nobody has read it.
//!
//! **Each try to log in has a session of its own,** which the login that comes of
//! it keeps. A login belongs to its session. So if an answer is lost, the close of
//! that one session ends whatever login it may have, and no other.
//!
//! **After each call nothing of it is left:** not in the session, not in the room
//! for long answers, not in the thread's message buffer and not on the stack.

use alloc::{boxed::Box, string::String, vec::Vec};

use aspis_crypto::stack::wiped;
use aspis_interfaces::aspis::login::v1::{
    self as login,
    errors::Error,
    methods as asks,
    types::{Method, TypedPassphrase, u1::Date},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, Session, Until, Want};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    view::{Bytes, Unknown},
};
use zeroize::Zeroizing;

use crate::{
    said::{Clock, Maker, NewCode, No, Opened, Said},
    taste::{CALL, CHECK, END},
};

/// The longest request, with its header: one with a public key and the scopes.
/// The buffer for long requests has as many octets.
pub const REQUEST: usize = 4_096;
/// The longest answer: a token. The room for long answers has as many octets.
pub const ANSWER: usize = longest(&login::META);
/// How much of the stack is overwritten after a call. The thread needs as much,
/// and what it uses besides.
pub const WIPED: usize = 96 << 10;

/// The longest answer of an interface.
pub(crate) const fn longest(meta: &InterfaceMeta) -> usize {
    let mut most = 0;
    let mut rest = meta.methods;
    while let [method, more @ ..] = rest {
        if let Some(reply) = &method.reply
            && reply.max > most
        {
            most = reply.max;
        }
        rest = more;
    }
    most as usize
}

type With<'a, K> = login::Client<Session<'a, K, REQUEST>>;

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// The node's running count, in nanoseconds.
pub fn now<K: Kernel>(caller: &Caller<'_, K>) -> u64 {
    nanoseconds(caller, caller.kernel.now())
}

/// A value of the count in nanoseconds. **It is rounded down,** and
/// the timing's own `counts` rounds up. So a clock
/// that the provider showed goes back to it with exactly the same count.
fn nanoseconds<K: Kernel>(caller: &Caller<'_, K>, count: u64) -> u64 {
    let hz = u128::from(caller.timing.hz.max(1));
    let ns = u128::from(count) * 1_000_000_000 / hz;
    u64::try_from(ns).unwrap_or(u64::MAX)
}

/// So many nanoseconds from now on.
pub(crate) fn within<K: Kernel>(caller: &Caller<'_, K>, ns: u64) -> Until {
    let count = caller.timing.counts(ns);
    Until::At(caller.kernel.now().saturating_add(count))
}

/// What came of an error, with a clock's time still as a count. **None is taken for a success.**
pub fn no(e: &CallError<'_, Error<'_>>) -> No {
    // Whatever answer came, the service gave it.
    match (&e.kind, e.outcome) {
        (ErrorKind::App(own), _) => named(own),
        (_, Outcome::Indeterminate) => No::Lost,
        (ErrorKind::Rpc(RpcError::SessionEnded(_) | RpcError::Unreachable(_)), _) => No::Gone,
        (ErrorKind::Rpc(RpcError::DeadlinePassed(_) | RpcError::Canceled(_)), _) => No::Late,
        _ => No::Odd,
    }
}

/// Each of the interface's errors. The tests hold this against the interface's
/// text, so one that is new there has to come here too.
fn named(own: &Error<'_>) -> No {
    match own {
        Error::NotNow(d) => No::NotNow(d.waits_for),
        Error::Wrong(d) => No::Wrong(d.wait_s),
        Error::Wait(d) => No::Wait(d.wait_s),
        Error::Suspended(_) => No::Suspended,
        Error::Restored(_) => No::Restored,
        Error::BadPassphrase(d) => No::BadPassphrase(d.why),
        Error::CodeUsed(_) => No::CodeUsed,
        Error::CodeEnded(_) => No::CodeEnded,
        Error::Ended(d) => No::Ended(d.why),
        Error::NoDate(_) => No::NoDate,
        Error::NotAdministrator(_) => No::NotAdministrator,
        Error::BeforeBuild(d) => No::BeforeBuild(d.build.seconds),
        Error::BeforeFloor(d) => No::BeforeFloor(d.floor.seconds),
        Error::ClockMoved(d) => No::ClockMoved(clock(&d.clock)),
        Error::BadScopes(_) => No::BadScopes,
        Error::BadKey(_) => No::BadKey,
        Error::NotAProgram(_) => No::NotAProgram,
        Error::Unfinished(_) => No::Unfinished,
        _ => No::Odd,
    }
}

fn clock(clock: &login::types::Clock) -> Clock {
    Clock {
        time: clock.time.as_ref().map(|time| time.seconds),
        at: clock.at,
    }
}

fn opened(o: &login::types::Opened<'_>) -> Opened {
    Opened {
        login: o.login,
        person: o.person,
        name: String::from(&*o.name),
        wrong_tries: o.wrong_tries,
        new_code: o.new_code.as_ref().map(|code| NewCode {
            by: code.by.map(|_| Maker {
                name: code.name.as_deref().map(String::from),
            }),
            made: code.made.as_ref().map(|made| made.seconds),
        }),
        no_date: o.no_date,
        ask: o.ask.as_ref().map(clock),
    }
}

/// A token, and the date when it ends.
pub struct Token {
    pub text: Zeroizing<String>,
    pub ends: i64,
}

impl Token {
    fn of(token: &login::types::Token<'_>) -> Token {
        let mut text = Zeroizing::new(String::with_capacity(token.text.len()));
        text.push_str(&token.text);
        Token {
            text,
            ends: token.ends.seconds,
        }
    }
}

/// The program's sessions with the provider, and its logins.
pub struct Client<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    /// What long messages need, while no session has it.
    long: Option<Long<'a, K>>,
    /// A session without a login.
    spare: Option<With<'a, K>>,
    logins: Vec<(u64, With<'a, K>)>,
}

impl<K: Kernel> core::fmt::Debug for Client<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl<'a, K: Kernel> Client<'a, K> {
    /// Over the bind grant in this slot, which stays the caller's. `long` has a
    /// buffer of [`REQUEST`] octets, and [`ANSWER`] for answers. Nothing is
    /// called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        Client {
            caller: caller.clone(),
            grant,
            long: Some(long),
            spare: None,
            logins: Vec::new(),
        }
    }

    /// The logins that have a session here.
    pub fn logins(&self) -> usize {
        self.logins.len()
    }

    fn bind(&self) -> Result<With<'a, K>, No> {
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want::all(&login::META, "dm");
        let bound = binder.bind_with::<REQUEST>(&want, within(&self.caller, CALL));
        let mut channel = bound.map_err(|_| No::Gone)?;
        channel.set_auto_retries(0);
        Ok(login::Client { channel })
    }

    /// Makes one call on this session, and leaves nothing of it.
    fn call<T>(
        &mut self,
        with: &mut With<'a, K>,
        ns: u64,
        ask: impl FnOnce(&mut With<'a, K>, &CallOptions) -> Result<T, No>,
    ) -> Result<T, No> {
        with.channel.set_long(self.long.take());
        let options = CallOptions::new(within(&self.caller, ns).deadline());
        let said = wiped::<WIPED, _>(|| ask(with, &options));
        with.channel.clear_messages();
        self.long = with.channel.set_long(None);
        said
    }

    /// A call that belongs to no login, on the spare session.
    fn once<T>(
        &mut self,
        ns: u64,
        mut ask: impl FnMut(&mut With<'a, K>, &CallOptions) -> Result<T, No>,
    ) -> Result<(T, With<'a, K>), No> {
        let (mut with, mut is_new) = match self.spare.take() {
            Some(spare) => (spare, false),
            None => (self.bind()?, true),
        };
        loop {
            match self.call(&mut with, ns, &mut ask) {
                Ok(said) => return Ok((said, with)),
                // It ended before it got the call.
                Err(No::Gone) if !is_new => {
                    with = self.bind()?;
                    is_new = true;
                }
                Err(no) => {
                    // After any other its state isn't known, and its drop ends
                    // whatever login it has.
                    if !matches!(no, No::Gone | No::Late | No::Lost | No::Odd) {
                        self.spare = Some(with);
                    }
                    return Err(no);
                }
            }
        }
    }

    /// Whether the provider is ready: it is asked about a login that nobody has.
    pub fn look(&mut self) -> No {
        match self.once(CALL, |with, options| stands(with, options, 0)) {
            // It would have to be somebody's.
            Ok(((), _)) => No::Odd,
            Err(no) => no,
        }
    }

    /// Logs somebody in.
    pub fn log_in(&mut self, name: &str, phrase: &str) -> Said {
        self.opens(|with, options| {
            let method = Method::Passphrase(TypedPassphrase {
                text: phrase.into(),
            });
            let request = asks::log_in::Request {
                name: name.into(),
                method,
                unknown_: u(),
            };
            let said = with.log_in(options, request);
            said.map(|r| opened(&r.opened)).map_err(|e| no(&e))
        })
    }

    /// The same with a one-time code, and with the passphrase from now on.
    pub fn first(&mut self, name: &str, code: &str, phrase: &str) -> Said {
        self.opens(|with, options| {
            let request = asks::first_passphrase::Request {
                name: name.into(),
                code: code.into(),
                passphrase: phrase.into(),
                unknown_: u(),
            };
            let said = with.first_passphrase(options, request);
            said.map(|r| opened(&r.opened)).map_err(|e| no(&e))
        })
    }

    fn opens(
        &mut self,
        ask: impl FnMut(&mut With<'a, K>, &CallOptions) -> Result<Opened, No>,
    ) -> Said {
        match self.once(CHECK, ask) {
            Ok((mut opened, with)) => {
                if let Some(clock) = &mut opened.ask {
                    clock.at = nanoseconds(&self.caller, clock.at);
                }
                self.logins.push((opened.login, with));
                Said::Opened(Box::new(opened))
            }
            Err(no) => Said::No(no),
        }
    }

    /// A call about a login. One that is over has no session any more.
    fn about<T>(
        &mut self,
        login: u64,
        ns: u64,
        ask: impl FnOnce(&mut With<'a, K>, &CallOptions) -> Result<T, No>,
    ) -> Result<T, No> {
        let at = self.logins.iter().position(|(number, _)| *number == login);
        let mut own = self.logins.swap_remove(at.ok_or(No::Gone)?);
        let said = self.call(&mut own.1, ns, ask);
        if !matches!(said, Err(No::Gone | No::Ended(_))) {
            self.logins.push(own);
        }
        said
    }

    /// Whether the login still stands. It costs the provider nothing.
    pub fn stands(&mut self, login: u64) -> Result<(), No> {
        self.about(login, CALL, |with, options| stands(with, options, login))
    }

    /// The access token of the login, for the program's public key.
    pub fn renew(&mut self, login: u64, key: &[u8], scopes: &str) -> Result<Token, No> {
        self.about(login, CALL, |with, options| {
            let request = asks::renew::Request {
                login,
                key: Bytes::from(key),
                scopes: scopes.into(),
                unknown_: u(),
            };
            let said = with.renew(options, request);
            said.map(|r| Token::of(&r.token)).map_err(|e| no(&e))
        })
    }

    /// The token that says which program this is.
    pub fn renew_program(&mut self, login: u64, key: &[u8]) -> Result<Token, No> {
        self.about(login, CALL, |with, options| {
            let request = asks::renew_program::Request {
                login,
                key: Bytes::from(key),
                unknown_: u(),
            };
            let said = with.renew_program(options, request);
            said.map(|r| Token::of(&r.token)).map_err(|e| no(&e))
        })
    }

    /// The person says that it was `time` at the running count `at`.
    /// That is in nanoseconds here.
    pub fn confirm(&mut self, login: u64, time: i64, at: u64, go_back: bool) -> Result<(), No> {
        let at = self.caller.timing.counts(at);
        let done = self.about(login, CALL, |with, options| {
            let request = asks::confirm_time::Request {
                login,
                time: Date {
                    seconds: time,
                    nanos: 0,
                },
                at,
                go_back,
                unknown_: u(),
            };
            let said = with.confirm_time(options, request);
            said.map(drop).map_err(|e| no(&e))
        });
        done.map_err(|no| match no {
            No::ClockMoved(Clock { time, at }) => No::ClockMoved(Clock {
                time,
                at: nanoseconds(&self.caller, at),
            }),
            no => no,
        })
    }

    /// Ends a login. **If the provider doesn't answer, the end of the session
    /// ends it.**
    pub fn end(&mut self, login: u64) {
        let _ = self.about(login, END, |with, options| {
            let request = asks::log_out::Request {
                login,
                unknown_: u(),
            };
            with.log_out(options, request).map(drop).map_err(|e| no(&e))
        });
        self.logins.retain(|(number, _)| *number != login);
    }
}

/// Asks for a token that is good for nothing, which the provider refuses. But
/// first it says whether it is ready, and whether the login is over.
fn stands<K: Kernel>(with: &mut With<'_, K>, options: &CallOptions, login: u64) -> Result<(), No> {
    let request = asks::renew::Request {
        login,
        key: Bytes::from(&[][..]),
        scopes: "".into(),
        unknown_: u(),
    };
    match with.renew(options, request) {
        Ok(_) => Ok(()),
        Err(e) => match no(&e) {
            No::BadScopes | No::BadKey | No::NoDate => Ok(()),
            no => Err(no),
        },
    }
}
