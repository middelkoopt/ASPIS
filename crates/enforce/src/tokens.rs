// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a manager remembers of tokens: those it checked, and the proofs that
//! were used.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use aspis_token::{AccessToken, Forgotten, Kind, Now, Proof, TokenHash, Word, WorkloadToken};

use crate::limits::Bounds;

/// The last tokens of one kind that were checked, by the hash of their text.
/// A new one takes the place of the one that was used the longest ago.
///
/// Only a token whose signature held gets here, so nobody without one can
/// push others out.
#[derive(Debug)]
pub(crate) struct Checked<T> {
    /// The last one used is the last here.
    rows: Vec<(TokenHash, Arc<T>)>,
    most: usize,
}

impl<T> Checked<T> {
    pub const fn new(most: usize) -> Self {
        Self {
            rows: Vec::new(),
            most,
        }
    }

    pub fn find(&mut self, hash: &TokenHash) -> Option<Arc<T>> {
        let i = self.rows.iter().position(|(h, _)| h == hash)?;
        let row = self.rows.remove(i);
        let token = row.1.clone();
        self.rows.push(row);
        Some(token)
    }

    pub fn keep(&mut self, hash: TokenHash, token: Arc<T>) {
        if self.most == 0 {
            return;
        }
        while self.rows.len() >= self.most {
            self.rows.remove(0);
        }
        self.rows.push((hash, token));
    }

    /// Forgets those that `good` doesn't take.
    pub fn retain(&mut self, mut good: impl FnMut(&T) -> bool) {
        self.rows.retain(|(_, token)| good(token));
    }
}

/// Why a proof isn't taken, though it is good by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotTaken {
    /// It was used before.
    Used,
    /// So many were used in the last minutes, through this grant or in all.
    Full,
}

/// The proofs that were used, by the program's key and the proof's own name,
/// and the word that proofs are made for (ADR 0099, rule 6).
///
/// **How many are taken goes by the bind grant** that they came through, since
/// a program has a key for each of its instances. Each grant has a few places
/// that no other can use, and all share the rest. So nobody can keep the others
/// from binding or renewing.
#[derive(Debug)]
pub(crate) struct Used {
    proofs: BTreeMap<([u8; 32], [u8; 16]), (u32, Proof)>,
    /// How many of them came through each grant. None is 0.
    grants: BTreeMap<u32, usize>,
    forgotten: Forgotten,
    most: usize,
    most_of_one: usize,
    kept: usize,
}

impl Used {
    /// `word` was just drawn.
    pub fn new(word: [u8; 16], bounds: &Bounds) -> Self {
        Self {
            proofs: BTreeMap::new(),
            grants: BTreeMap::new(),
            forgotten: Forgotten::at_start(Word::from_random(word)),
            most: bounds.proofs,
            most_of_one: bounds.proofs_of_one,
            kept: bounds.proofs_kept,
        }
    }

    pub const fn forgotten(&self) -> &Forgotten {
        &self.forgotten
    }

    /// Whether the date has stepped back so far that new proofs are refused
    /// with the forgotten ones. Then [`Self::begin_anew`] is the only cure.
    /// Many proofs never bring this about, only a date.
    pub fn is_stuck(&self, now: Now) -> bool {
        !self
            .forgotten
            .takes(now.seconds().saturating_add(Kind::Proof.max_life()))
    }

    /// With another word, which was just drawn, all proofs from before are
    /// refused, so none has to be remembered.
    pub fn begin_anew(&mut self, word: [u8; 16]) {
        self.proofs.clear();
        self.grants.clear();
        self.forgotten = Forgotten::at_start(Word::from_random(word));
    }

    /// Notes that this proof was used, through this grant. Ones that ended make
    /// room.
    pub fn take(&mut self, proof: Proof, grant: u32, now: Now) -> Result<(), NotTaken> {
        let (forgotten, grants) = (&mut self.forgotten, &mut self.grants);
        self.proofs.retain(|_, (through, old)| {
            let keep = old.remember_until() > now.seconds();
            if !keep {
                forgotten.forget(old);
                if let Some(n) = grants.get_mut(through) {
                    *n = n.saturating_sub(1);
                }
            }
            keep
        });
        grants.retain(|_, n| *n > 0);
        let name = (*proof.key().octets(), *proof.id().octets());
        if self.proofs.contains_key(&name) {
            return Err(NotTaken::Used);
        }
        let of_one = grants.get(&grant).copied().unwrap_or(0);
        if of_one >= self.kept {
            let shared = grants.values().map(|n| n.saturating_sub(self.kept));
            if of_one >= self.most_of_one || shared.sum::<usize>() >= self.most {
                return Err(NotTaken::Full);
            }
        }
        *grants.entry(grant).or_default() += 1;
        self.proofs.insert(name, (grant, proof));
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.proofs.len()
    }
}

/// Every token that a manager remembers.
#[derive(Debug)]
pub(crate) struct Tokens {
    pub access: Checked<AccessToken>,
    pub workload: Checked<WorkloadToken>,
    pub used: Used,
}

impl Tokens {
    pub fn new(word: [u8; 16], bounds: &Bounds) -> Self {
        Self {
            access: Checked::new(bounds.access_tokens),
            workload: Checked::new(bounds.workload_tokens),
            used: Used::new(word, bounds),
        }
    }
}
