// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a proof is for, beyond its audience (ADR 0099, rule 6): a bind or a
//! renewal, at a manager that has this word, with these action groups and
//! this label. The proof has the hash of a text that says so, in its claim
//! `rqh`. So whoever passes a bind on can change none of it.

use alloc::format;
use alloc::string::String;

use aspis_crypto::hash::sha256;
use idl_rt::names::is_member_name;

use crate::base64url;
use crate::names::{Bind, quiet};
use crate::work::step;

/// A manager's word: 16 random octets that it draws when it starts, and tells
/// whoever holds a capability to bind. A proof is made for one word. So a
/// manager that has just started takes no proof from before, though it
/// remembers none.
///
/// It is no secret, it gives no right, and it doesn't replace the memory of
/// proofs: within one word that alone refuses a second use.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Word([u8; 16]);

impl Word {
    /// The word with these octets. They come fresh from the entropy service
    /// or the process's own generator.
    pub const fn from_random(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    /// The octets.
    pub const fn octets(&self) -> &[u8; 16] {
        &self.0
    }
}

/// The hash of a request's text: a proof's `rqh`.
pub(crate) type RequestHash = [u8; 32];

/// What a program asks of a manager, and so what its proof is for. The
/// program makes it from what it sends, and the manager from what it got.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub(crate) bind: Bind,
    pub(crate) word: Word,
    pub(crate) hash: RequestHash,
}

impl Request {
    /// A bind. `groups` are the action groups just as they are sent, in their
    /// order, and `None` if they are left out, which asks for every method.
    /// `None` comes back if one of them isn't a group's name: no interface
    /// has it.
    pub fn bind(bind: Bind, word: Word, groups: Option<&[&str]>, label: &str) -> Option<Self> {
        let text = bind_text(&word, groups, label)?;
        Some(Self::of(bind, word, &text))
    }

    /// The renewal of a session that `bind` opened, with the number that the
    /// manager gave it.
    pub fn renew(bind: Bind, word: Word, session: u64) -> Self {
        Self::of(bind, word, &renew_text(&word, session))
    }

    fn of(bind: Bind, word: Word, text: &str) -> Self {
        step(text.len());
        Self {
            bind,
            word,
            hash: sha256(text.as_bytes()),
        }
    }

    /// The object, the interface and the version.
    pub fn audience(&self) -> &Bind {
        &self.bind
    }
}

/// `proof-request` for a bind. The label comes last, since it alone may hold
/// any character.
pub(crate) fn bind_text(word: &Word, groups: Option<&[&str]>, label: &str) -> Option<String> {
    let groups = match groups {
        None => String::from("*"),
        Some(groups) => {
            // Else two lists could have one text.
            let names = groups.iter().all(|name| is_member_name(name.as_bytes()));
            names.then(|| groups.join(" "))?
        }
    };
    let word = base64url::encode(&word.0);
    Some(format!("bind\n{word}\n{groups}\n{label}"))
}

/// `proof-request` for a renewal.
pub(crate) fn renew_text(word: &Word, session: u64) -> String {
    format!("renew\n{}\n{session}", base64url::encode(&word.0))
}

quiet!(Word, Request);
