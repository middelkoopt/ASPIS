// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program's session with the realm's provider, over `aspis.login/1`: what a
//! person types goes in, and what they are told comes out.
//!
//! **Nothing is sent again by itself.** Whoever sends a passphrase twice may
//! have two wrong tries for one.

use super::{
    alloc::string::{String, ToString},
    secret::Typed,
};

use aspis_interfaces::aspis::login::v1::{
    self as login,
    errors::Error,
    methods as m,
    types::{Ending, Method, TypedPassphrase, WaitsFor, u1::Date},
};
use aspis_session::{Rt, Session};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, RpcError},
    view::{Bytes, Unknown},
    wire::Id,
};

use crate::{Process, authz::bound, pdp::By, sleep_ms, until_ms};

/// How long a call may take. A check of a passphrase took 4 to 8 s here. The
/// first one after a start took up to 28 s, since the memory for it is made
/// then. Other machines are up to 4 times slower.
const CALL_MS: u64 = 120_000;
/// How long the provider may take to have all that a login needs, a new run of
/// it too.
const READY_MS: u64 = 200_000;

/// The longest request has a public key.
const BUF: usize = 4_096;

/// Why there is no answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum No {
    /// It waits for this.
    NotNow(WaitsFor),
    /// The name or what proves it is wrong, and the next try waits so many
    /// seconds.
    Wrong(u32),
    /// This try wasn't checked.
    Wait(u32),
    Suspended,
    Restored,
    CodeUsed,
    Ended(Ending),
    /// The node has no date.
    Undated,
    /// Another of the interface's errors, by its number.
    Other(u16),
    /// The provider's run is over, or its answer is lost.
    Gone,
    /// Another of the system's errors.
    Rpc(&'static str),
}

impl No {
    fn of(e: &CallError<'_, Error<'_>>) -> Self {
        match (e.app(), e.rpc()) {
            (Some(own), _) => match own {
                Error::NotNow(d) => Self::NotNow(d.waits_for),
                Error::Wrong(d) => Self::Wrong(d.wait_s),
                Error::Wait(d) => Self::Wait(d.wait_s),
                Error::Suspended(_) => Self::Suspended,
                Error::Restored(_) => Self::Restored,
                Error::CodeUsed(_) => Self::CodeUsed,
                Error::Ended(d) => Self::Ended(d.why),
                Error::NoDate(_) => Self::Undated,
                other => Self::Other(other.code()),
            },
            (
                None,
                Some(
                    RpcError::SessionEnded(_)
                    | RpcError::Indeterminate(_)
                    | RpcError::NoSuchObject(_)
                    | RpcError::DeadlinePassed(_),
                ),
            ) => Self::Gone,
            (None, Some(e)) => Self::Rpc(e.name().unwrap_or("?")),
            (None, None) => Self::Rpc("?"),
        }
    }
}

/// What a person is told at a login.
#[derive(Clone, Debug)]
pub struct Opened {
    pub login: u64,
    pub person: Id,
    pub name: String,
    pub wrong_tries: u32,
    /// Somebody made a code for them since their last login.
    pub new_code: bool,
    pub no_date: bool,
    /// They may confirm the date: they are asked for it.
    pub asked: bool,
}

impl Opened {
    fn of(o: &login::types::Opened<'_>) -> Self {
        Self {
            login: o.login,
            person: o.person,
            name: o.name.to_string(),
            wrong_tries: o.wrong_tries,
            new_code: o.new_code.is_some(),
            no_date: o.no_date,
            asked: o.ask.is_some(),
        }
    }
}

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

fn options() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

/// The session. The program's logins end with it.
pub struct Pad<'p>(login::Client<Session<'p, Rt, BUF>>);

impl<'p> Pad<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let mut channel = bound::<BUF>(p, "pad", &login::META, None);
        channel.set_auto_retries(0);
        Self(login::Client { channel })
    }

    /// A call, and nothing of it stays in this process.
    fn call<T>(
        &mut self,
        ask: impl FnOnce(&mut login::Client<Session<'p, Rt, BUF>>) -> Result<T, No>,
    ) -> Result<T, No> {
        let said = ask(&mut self.0);
        self.0.channel.clear_messages();
        said
    }

    /// Asks again for as long as the provider isn't ready.
    fn patiently<T>(&mut self, mut ask: impl FnMut(&mut Self) -> Result<T, No>) -> Result<T, No> {
        let by = By::ms(READY_MS);
        loop {
            match ask(self) {
                Err(No::NotNow(_)) if !by.is_over() => sleep_ms(250),
                said => return said,
            }
        }
    }

    pub fn log_in<const N: usize>(&mut self, name: &str, typed: &Typed<N>) -> Result<Opened, No> {
        self.patiently(|pad| typed.with(|typed| pad.log_in_once(name, typed)))
    }

    fn log_in_once(&mut self, name: &str, typed: &str) -> Result<Opened, No> {
        self.call(|client| {
            let req = m::log_in::Request {
                name: name.into(),
                method: Method::Passphrase(TypedPassphrase { text: typed.into() }),
                unknown_: u(),
            };
            let said = client.log_in(&options(), req);
            said.map(|r| Opened::of(&r.opened)).map_err(|e| No::of(&e))
        })
    }

    pub fn first_passphrase<const N: usize, const M: usize>(
        &mut self,
        name: &str,
        code: &Typed<N>,
        typed: &Typed<M>,
    ) -> Result<Opened, No> {
        let once = |pad: &mut Self, code: &str, typed: &str| {
            pad.call(|client| {
                let req = m::first_passphrase::Request {
                    name: name.into(),
                    code: code.into(),
                    passphrase: typed.into(),
                    unknown_: u(),
                };
                let said = client.first_passphrase(&options(), req);
                said.map(|r| Opened::of(&r.opened)).map_err(|e| No::of(&e))
            })
        };
        self.patiently(|pad| code.with(|code| typed.with(|typed| once(pad, code, typed))))
    }

    /// The access token of a login for this public key.
    pub fn renew(&mut self, login: u64, key: &[u8], scopes: &str) -> Result<String, No> {
        self.patiently(|pad| {
            pad.call(|client| {
                let req = m::renew::Request {
                    login,
                    key: Bytes::from(key),
                    scopes: scopes.into(),
                    unknown_: u(),
                };
                let said = client.renew(&options(), req);
                said.map(|r| r.token.text.to_string())
                    .map_err(|e| No::of(&e))
            })
        })
    }

    /// The token that says which program this is.
    pub fn renew_program(&mut self, login: u64, key: &[u8]) -> Result<String, No> {
        self.patiently(|pad| {
            pad.call(|client| {
                let req = m::renew_program::Request {
                    login,
                    key: Bytes::from(key),
                    unknown_: u(),
                };
                let said = client.renew_program(&options(), req);
                said.map(|r| r.token.text.to_string())
                    .map_err(|e| No::of(&e))
            })
        })
    }

    /// The person says that it was `seconds` at the count `at`.
    pub fn confirm(&mut self, login: u64, seconds: i64, at: u64, back: bool) -> Result<(), No> {
        self.patiently(|pad| {
            pad.call(|client| {
                let req = m::confirm_time::Request {
                    login,
                    time: Date { seconds, nanos: 0 },
                    at,
                    go_back: back,
                    unknown_: u(),
                };
                let said = client.confirm_time(&options(), req);
                said.map(drop).map_err(|e| No::of(&e))
            })
        })
    }

    pub fn log_out(&mut self, login: u64) -> Result<(), No> {
        self.call(|client| {
            let req = m::log_out::Request {
                login,
                unknown_: u(),
            };
            let said = client.log_out(&options(), req);
            said.map(drop).map_err(|e| No::of(&e))
        })
    }
}
