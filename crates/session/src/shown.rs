// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`TokenBinder`], a client of `aspis.bind/1` 1.1 that shows tokens with its
//! binds (ADR 0072; ADR 0099): it asks the manager for its word, has the
//! program make a proof with it, binds, and renews.
//!
//! **What it shows, the program makes.** The binder knows no key and reads no
//! token. It tells a [`Prover`] what the next request is, and sends what that
//! gives.
//!
//! **A word is asked for once,** and again when a proof was rejected as
//! `bad_proof`. If it is another word then, the manager has started again, or
//! drew a new one, and the binder tries once more with a new proof. If it is the
//! same, the proof was bad for another reason, and the caller hears of it.
//!
//! **A proof is good for one request.** So the binder never sends one twice by
//! itself, and each try has a proof of its own. The manager may have marked it
//! as used even when it refused the request for a reason that passes.
//!
//! **It is big.** The channel holds the request, [`REQUEST_LEN`] octets of it,
//! wherever the program puts the binder. And a request with tokens is longer
//! than a message, so it goes through a [`Buffer`](crate::Buffer) of
//! [`BODY_LEN`] octets at least.
//!
//! A bind without credentials is [`Binder`](crate::Binder)'s, whatever the
//! manager speaks.

use aspis_call::{MAX_HEADER_WORDS, header::WORD};
use aspis_interfaces::aspis::bind::v1::{
    self as bind, consts,
    errors::Error,
    methods,
    types::{Credentials, Tokens},
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    error::{CallError, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    rpc::v1::types::TokenProblem,
    view::{Seq, Str, Unknown},
    wire::Id,
};

use crate::{
    bind::{NotBound, Want, made, make_room},
    kernel::Kernel,
    session::{Session, Until},
    transport::{Caller, Long},
};

/// The length of a manager's word.
pub const WORD_LEN: usize = consts::WORD_LEN as usize;

/// The most octets that a request with tokens has without its header: what a
/// buffer for it must hold.
pub const BODY_LEN: usize = {
    let (mut most, mut i) = (0, 0);
    while let Some((m, _)) = bind::META.methods.split_at(i).1.split_first() {
        if m.request.max > most {
            most = m.request.max;
        }
        i += 1;
    }
    most as usize
};

/// The same with the longest header.
pub const REQUEST_LEN: usize = MAX_HEADER_WORDS as usize * WORD + BODY_LEN;

/// What a request is for, which its proof has to say.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Purpose<'a> {
    /// A bind, with these groups exactly as they are sent, or None for all.
    Bind {
        groups: Option<&'a [Str<'a>]>,
        label: &'a str,
    },
    /// The renewal of the session with this number.
    Renew { session: u64 },
}

/// The request that is about to be sent.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    /// The manager's word.
    pub word: &'a [u8; WORD_LEN],
    /// As in [`Want::object`]. Without one the grant names the object, and the
    /// prover has to know which: the proof names it in any case.
    pub object: Option<Id>,
    pub interface: &'a InterfaceMeta,
    pub purpose: Purpose<'a>,
}

/// The tokens for one request, each in its exact text. Its `Debug` text has none
/// of them, so none reaches a log that way.
#[derive(Clone, Copy)]
pub struct Shown<'s> {
    pub access: Option<&'s str>,
    pub wit: &'s str,
    pub proof: &'s str,
}

impl core::fmt::Debug for Shown<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Shown(..)")
    }
}

/// Has the program's tokens and its key.
pub trait Prover {
    /// The tokens for this request, with a new proof. None if there are none
    /// now: nobody is logged in, or the node has no date.
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>>;
}

/// Why no session came, or none was renewed. It borrows nothing of the answer,
/// since the next try goes over the same channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotShown {
    /// The prover had nothing to show.
    Nothing,
    /// The call failed, with this error of `aspis.rpc`'s.
    Call {
        /// The error's name. Empty for one that this client doesn't know.
        error: &'static str,
        outcome: Outcome,
        /// What is wrong with the tokens, of `token_rejected`.
        problem: Option<TokenProblem>,
        /// The nanoseconds that the server asks the client to wait.
        retry_after: Option<u64>,
    },
    /// The server gave a session that won't do ([`NotBound::Short`]).
    Short {
        missing: Rights,
        below_minimum: Option<u16>,
    },
}

impl NotShown {
    fn of(e: &CallError<'_, Error<'_>>) -> Self {
        let (error, problem) = match &e.kind {
            ErrorKind::Rpc(RpcError::TokenRejected(d)) => ("token_rejected", Some(d.reason)),
            ErrorKind::Rpc(e) => (e.name().unwrap_or(""), None),
            _ => ("", None),
        };
        NotShown::Call {
            error,
            outcome: e.outcome,
            problem,
            retry_after: e.raw.as_ref().and_then(|r| r.retry_after),
        }
    }

    fn is(&self, name: &str) -> bool {
        matches!(self, NotShown::Call { error, outcome: Outcome::Refused, .. } if *error == name)
    }

    fn bad_proof(&self) -> bool {
        self.is("token_rejected")
            && matches!(self, NotShown::Call { problem, .. } if *problem == Some(TokenProblem::BAD_PROOF))
    }
}

/// A session that was bound with tokens.
#[derive(Debug)]
pub struct Bound<'a, K: Kernel, const BUF: usize = { aspis_call::MAX_INLINE }> {
    pub session: Session<'a, K, BUF>,
    /// What [`TokenBinder::renew`] calls it, and at which value of the node's
    /// count it ends by itself. None if it needs no renewal.
    pub lasts: Option<Lasts>,
}

/// How long a session goes on without a renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lasts {
    pub number: u64,
    pub ends: u64,
}

/// A client's end of a bind grant of a manager that takes tokens (module
/// docs).
#[derive(Debug)]
pub struct TokenBinder<'a, K: Kernel> {
    caller: Caller<'a, K>,
    client: bind::Client<Session<'a, K, REQUEST_LEN>>,
    grant: CSlot,
    word: Option<[u8; WORD_LEN]>,
}

impl<'a, K: Kernel> TokenBinder<'a, K> {
    /// Over the grant in this slot, which stays the caller's. `long` needs a
    /// buffer of [`BODY_LEN`] octets for the requests. No answer is long, so
    /// its room may be empty.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        let mut channel = Session::borrowed(caller, grant, bind::MINOR);
        channel.set_long(Some(long));
        // The same proof again would only be refused.
        channel.set_auto_retries(0);
        TokenBinder {
            caller: caller.clone(),
            client: bind::Client { channel },
            grant,
            word: None,
        }
    }

    /// Gives back what [`TokenBinder::new`] took.
    pub fn into_long(mut self) -> Option<Long<'a, K>> {
        self.client.channel.set_long(None)
    }

    /// Asks for a session with tokens, as [`Binder::bind`](crate::Binder::bind)
    /// does without.
    pub fn bind(
        &mut self,
        want: &Want<'_>,
        by: &mut dyn Prover,
        until: Until,
    ) -> Result<Bound<'a, K>, NotShown> {
        self.bind_with::<{ aspis_call::MAX_INLINE }>(want, by, until)
    }

    /// The same, for a session whose requests may have `BUF` octets.
    pub fn bind_with<const BUF: usize>(
        &mut self,
        want: &Want<'_>,
        by: &mut dyn Prover,
        until: Until,
    ) -> Result<Bound<'a, K, BUF>, NotShown> {
        let purpose = Purpose::Bind {
            groups: want.groups,
            label: want.label,
        };
        self.tries(want, by, until, purpose, |b, opts, credentials| {
            let req = methods::bind::Request {
                object: want.object,
                interface: want.interface.id,
                major: want.interface.major,
                minimum_minor: want.minimum_minor,
                groups: want.groups.map(Seq::Slice),
                credentials: Some(credentials),
                label: Str::Borrowed(want.label),
                unknown_: Unknown::default(),
            };
            let got = b.client.bind(opts, req).map_err(|e| NotShown::of(&e))?;
            let lasts = got.reply.number.zip(got.reply.ends);
            match made(&b.caller, b.grant, want, got) {
                Ok(session) => Ok(Bound {
                    session,
                    lasts: lasts.map(|(number, ends)| Lasts { number, ends }),
                }),
                Err(NotBound::Short {
                    missing,
                    below_minimum,
                }) => Err(NotShown::Short {
                    missing,
                    below_minimum,
                }),
                Err(NotBound::Call(e)) => Err(NotShown::of(&e)),
            }
        })
    }

    /// Shows new tokens for a session that this grant bound, and answers how
    /// long it lasts now. `want` is what it was bound with: its object and
    /// interface are in the proof.
    ///
    /// When this fails, the session goes on until its old end, if it isn't
    /// over already.
    pub fn renew(
        &mut self,
        want: &Want<'_>,
        session: u64,
        by: &mut dyn Prover,
        until: Until,
    ) -> Result<Lasts, NotShown> {
        let purpose = Purpose::Renew { session };
        self.tries(want, by, until, purpose, |b, opts, credentials| {
            let req = methods::renew::Request {
                number: session,
                credentials,
                unknown_: Unknown::default(),
            };
            let got = b.client.renew(opts, req).map_err(|e| NotShown::of(&e))?;
            Ok(Lasts {
                number: session,
                ends: got.ends,
            })
        })
    }

    /// Asks for something with a new proof each time, and tries again once for
    /// each of two reasons: the manager has a new word, or a bind found no
    /// room and some could be made ([`Binder`](crate::Binder)).
    fn tries<T>(
        &mut self,
        want: &Want<'_>,
        by: &mut dyn Prover,
        until: Until,
        purpose: Purpose<'_>,
        mut ask: impl FnMut(&mut Self, &CallOptions, Credentials<'_>) -> Result<T, NotShown>,
    ) -> Result<T, NotShown> {
        let opts = CallOptions::new(until.deadline());
        let (mut reworded, mut room) = (false, false);
        loop {
            let word = match self.word {
                Some(w) => w,
                None => self.ask_word(&opts)?,
            };
            let shown = by.show(&Ask {
                word: &word,
                object: want.object,
                interface: want.interface,
                purpose,
            });
            let shown = shown.ok_or(NotShown::Nothing)?;
            let tokens = Credentials::Tokens(Tokens {
                access: shown.access.map(Str::Borrowed),
                wit: Str::Borrowed(shown.wit),
                proof: Str::Borrowed(shown.proof),
            });
            let e = match ask(self, &opts, tokens) {
                Ok(t) => return Ok(t),
                Err(e) => e,
            };
            if e.bad_proof() && !core::mem::replace(&mut reworded, true) {
                if self.ask_word(&opts)? == word {
                    return Err(e);
                }
            } else if e.is("resource_limit") && !core::mem::replace(&mut room, true) {
                if !make_room(&self.caller, self.grant, until) {
                    return Err(e);
                }
            } else {
                return Err(e);
            }
        }
    }

    /// Asks for the manager's word, and keeps it.
    fn ask_word(&mut self, opts: &CallOptions) -> Result<[u8; WORD_LEN], NotShown> {
        let req = methods::word::Request {
            unknown_: Unknown::default(),
        };
        let got = (self.client.word(opts, req)).map_err(|e| NotShown::of(&e))?;
        let mut word = [0; WORD_LEN];
        for (to, octet) in word.iter_mut().zip(got.word.iter()) {
            *to = octet;
        }
        self.word = Some(word);
        Ok(word)
    }
}
