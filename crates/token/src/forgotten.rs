// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a manager has forgotten of the proofs that it took (ADR 0099, rule
//! 6). It remembers each for a while, so that none counts twice. A date may
//! step back, and a proof that had ended then holds again. So a forgotten
//! proof is refused by its end, whatever the date is.
//!
//! Proofs from before the manager's start, which it never knew, are refused
//! by its word.

use crate::date::MAX_LEEWAY;
use crate::request::Word;
use crate::{Proof, Reason};

/// The date until which a proof that ends at `end` is remembered.
pub(crate) const fn remember_until(end: u64) -> u64 {
    // Both are at most MAX_DATE + 60.
    end + MAX_LEEWAY
}

/// A manager's word, and the proofs for it that the manager can't tell from
/// used ones any more. [`Checker::proof`](crate::Checker::proof) refuses them
/// all. A manager has one of these beside its memory of proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgotten {
    word: Word,
    /// Each proof that is to be remembered until then, or for less.
    until: u64,
}

impl Forgotten {
    /// For a manager that starts, or that begins anew with an empty memory of
    /// proofs. `word` is one that it has just drawn: nobody can have made a
    /// proof for it yet, so none was used, and new ones are taken at once.
    ///
    /// **Never with a word that was used before.** Then used proofs would be
    /// taken again.
    pub const fn at_start(word: Word) -> Self {
        Self { word, until: 0 }
    }

    /// The word that a proof is made for.
    pub const fn word(&self) -> &Word {
        &self.word
    }

    /// Call this whenever a used proof is forgotten. It is best forgotten at
    /// its [`remember_until`](Proof::remember_until), when no honest program
    /// notices. Earlier is safe too: then other proofs that end no later than
    /// this one are refused with it.
    pub fn forget(&mut self, proof: &Proof) {
        self.until = self.until.max(proof.remember_until());
    }

    /// Whether a proof that ends at `end` can still be told from a forgotten
    /// one. If not even one that a program makes now can, then the date has
    /// stepped back far, and the manager begins anew with another word.
    pub const fn takes(&self, end: u64) -> bool {
        self.knows(end).is_ok()
    }

    /// Refuses a proof that ends at `end`, if it may be a forgotten one.
    pub(crate) const fn knows(&self, end: u64) -> Result<(), Reason> {
        if remember_until(end) > self.until {
            Ok(())
        } else {
            Err(Reason::Expired)
        }
    }
}
