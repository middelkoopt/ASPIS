// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the thread that calls the provider does. It makes the pad's calls, one
//! after another, and between them it keeps the tokens of the login that the
//! screen has.
//!
//! **A lost answer to a renewal says nothing about the login,** so the next one is
//! asked. But once the tokens have ended without new ones, nobody can say any more
//! that the person is logged in.

use aspis_rt::slots::CSlot;
use aspis_seal::Phrase;
use aspis_session::{
    Caller, Kernel, Long, Prover,
    shown::{Ask, Shown},
};

use crate::{
    client::{Client, now},
    pad::{Call, What},
    said::{No, Over, Said},
    taste::{DATE_IS_NEW, RENEW_AGAIN, RENEW_AGAIN_MOST, STANDS_EVERY},
    tokens::{Key, NoKey, SCOPES, Tokens},
};

/// The login that the screen has.
struct Kept {
    login: u64,
    tokens: Option<Tokens>,
    /// When the next tokens are asked for, and how long after a failure.
    renew_at: u64,
    again: u64,
    /// When the provider is asked whether it stands.
    look_at: u64,
    /// When the last tokens ended or end, if there were some.
    over_at: Option<u64>,
}

/// See the [module](self).
pub struct Work<'a, K: Kernel> {
    caller: Caller<'a, K>,
    client: Client<'a, K>,
    key: Key<'a, K>,
    kept: Option<Kept>,
    /// When a person confirmed a date here.
    dated: Option<u64>,
    /// The date of the next proof.
    date: i64,
}

/// What the thread is given: the bind grants of `aspis.login/1` and of
/// `aspis.keys/1`, and what the long messages of each need.
pub struct Given<'a, K: Kernel> {
    pub login: (CSlot, Long<'a, K>),
    pub key: (CSlot, Long<'a, K>),
}

fn read(phrase: &Phrase) -> Option<&str> {
    str::from_utf8(phrase.as_bytes()?).ok()
}

impl<'a, K: Kernel> Work<'a, K> {
    /// Nothing is called yet.
    pub fn new(caller: &Caller<'a, K>, given: Given<'a, K>) -> Self {
        let Given { login, key } = given;
        Work {
            caller: caller.clone(),
            client: Client::new(caller, login.0, login.1),
            key: Key::new(caller, key.0, key.1),
            kept: None,
            dated: None,
            date: 0,
        }
    }

    fn now(&self) -> u64 {
        now(&self.caller)
    }

    /// Makes a call of the pad's. What is given back is its answer, if it has one.
    /// **What was typed is gone after this.**
    pub fn does(&mut self, call: Call) -> Option<(u64, Said)> {
        let Call { number, what } = call;
        let said = match what {
            What::Look => Said::No(self.client.look()),
            What::LogIn { name, phrase } => match read(&phrase) {
                Some(typed) => self.client.log_in(&name, typed),
                _ => Said::No(No::Odd),
            },
            What::First { name, code, phrase } => match (read(&code), read(&phrase)) {
                (Some(code), Some(typed)) => self.client.first(&name, code, typed),
                _ => Said::No(No::Odd),
            },
            What::Confirm {
                login,
                time,
                at,
                go_back,
            } => match self.client.confirm(login, time, at, go_back) {
                Ok(()) => {
                    self.dated = Some(self.now());
                    Said::Done
                }
                Err(no) => Said::No(no),
            },
            What::Keep { login } => {
                let now = self.now();
                self.kept = Some(Kept {
                    login,
                    tokens: None,
                    renew_at: now,
                    again: RENEW_AGAIN,
                    look_at: now.saturating_add(STANDS_EVERY),
                    over_at: None,
                });
                return None;
            }
            What::End { login } => {
                self.kept.take_if(|kept| kept.login == login);
                self.client.end(login);
                return None;
            }
        };
        Some((number, said))
    }

    /// When [`turn`](Self::turn) has something to do.
    pub fn next(&self) -> Option<u64> {
        let kept = self.kept.as_ref()?;
        let due = kept.renew_at.min(kept.look_at);
        Some(kept.over_at.map_or(due, |over| over.min(due)))
    }

    /// Asks for new tokens, or whether the login still stands, if either is due.
    /// Something is given back once if it is over: which one, and why. `date` is
    /// asked for the date, in seconds since 1970.
    pub fn turn(&mut self, date: impl FnOnce() -> Option<i64>) -> Option<(u64, Over)> {
        let now = self.now();
        if self.next()? > now {
            return None;
        }
        let date = date();
        let kept = self.kept.as_mut()?;
        let login = kept.login;
        // One that was changed makes them old at once.
        if let (Some(tokens), Some(date)) = (&kept.tokens, date)
            && tokens.are_old(date)
        {
            kept.renew_at = kept.renew_at.min(now);
        }
        let is_over_at = kept.over_at.is_some_and(|over| over <= now);
        let said = match (kept.renew_at <= now || is_over_at, date) {
            (true, Some(date)) => self.renews(login, date),
            _ => self.client.stands(login),
        };
        let now = self.now();
        let kept = self.kept.as_mut()?;
        if kept.renew_at <= now {
            // Nothing new came.
            kept.renew_at = now.saturating_add(kept.again);
            kept.again = kept.again.saturating_mul(2).min(RENEW_AGAIN_MOST);
        }
        kept.look_at = now.saturating_add(STANDS_EVERY);
        let ended = said.err().and_then(|no| Over::of(&no));
        let is_over = kept.over_at.is_some_and(|over| over <= now);
        let over = ended.or(is_over.then_some(Over::NoToken))?;
        self.kept = None;
        self.client.end(login);
        Some((login, over))
    }

    /// Both tokens anew. If only one comes, neither counts.
    fn renews(&mut self, login: u64, date: i64) -> Result<(), No> {
        // The service may have another key by now.
        self.key.forget();
        let key = match self.key.public() {
            Ok(public) => public.to_bytes().to_vec(),
            // The login may be over all the same.
            Err(NoKey) => return self.client.stands(login),
        };
        let access = self.client.renew(login, &key, SCOPES)?;
        let program = self.client.renew_program(login, &key)?;
        let now = self.now();
        if let Some(kept) = &mut self.kept {
            let tokens = Tokens::new(access, program, key, date, now);
            kept.renew_at = tokens.half();
            kept.over_at = Some(tokens.over());
            kept.again = RENEW_AGAIN;
            kept.tokens = Some(tokens);
        }
        Ok(())
    }

    /// Shows a manager who is logged in, at this date. None if nobody is, or if
    /// there are no tokens that it would take. [`turn`](Self::turn) comes before,
    /// and says if the login is over.
    pub fn shows(&mut self, date: i64) -> Option<&mut dyn Prover> {
        let now = self.now();
        let kept = self.kept.as_mut()?;
        let tokens = kept.tokens.as_ref()?;
        if tokens.are_old(date) {
            kept.renew_at = kept.renew_at.min(now);
        }
        if !tokens.hold(date, now) {
            return None;
        }
        self.date = date;
        Some(self)
    }

    /// Whether somebody confirmed the date only just now. A manager may say then
    /// that an object isn't there, since the policy decision point doesn't know
    /// the date yet. It is worth asking again.
    pub fn date_is_new(&self) -> bool {
        let now = self.now();
        self.dated
            .is_some_and(|at| now < at.saturating_add(DATE_IS_NEW))
    }

    /// The login that has the tokens, for tests and measures.
    pub fn keeps(&self) -> Option<u64> {
        self.kept.as_ref().map(|kept| kept.login)
    }

    pub fn has_tokens(&self) -> bool {
        self.kept.as_ref().is_some_and(|kept| kept.tokens.is_some())
    }

    pub fn client(&self) -> &Client<'a, K> {
        &self.client
    }
}

impl<K: Kernel> Prover for Work<'_, K> {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        let now = self.now();
        let kept = self.kept.as_mut()?;
        let shown = kept
            .tokens
            .as_mut()?
            .show(ask, &mut self.key, self.date, now);
        if shown.is_none() {
            // Perhaps they are for a key that is gone.
            kept.renew_at = kept.renew_at.min(now);
        }
        shown
    }
}
