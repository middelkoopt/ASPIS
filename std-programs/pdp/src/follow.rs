// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a manager hears after its yes (ADR 0085, rule 8): that there is another
//! tree, what became of the paths that a permit rests on, and with which keys
//! the realm's tokens are checked.
//!
//! None of it is a decision, and **none of it names anybody.** The paths are
//! the caller's own.

use core::num::NonZeroU64;

use aspis_interfaces::aspis::pdp::v1::types::{Fate, u1::TokenKey};
use aspis_policy::Records;
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use aspis_tree::{
    Hash, Key, Path,
    key::TokenSlot,
    record::{Entry, check},
};
use aspis_tree_replica::{Damaged, History, tree::Held};
use idl_rt::view::{Bytes, Unknown};

/// What became of a path since the epoch `since`.
pub(crate) fn fate(
    records: &dyn Records,
    history: &History,
    path: &Path,
    since: u64,
) -> Result<Fate, Damaged> {
    Ok(match records.get(path)? {
        Held::Record(_) if history.changed(path, since) => Fate::CHANGED,
        Held::Record(_) => Fate::SAME,
        Held::Absent => Fate::GONE,
        Held::Revoked { epoch, .. } if !history.is_new(epoch, since) => Fate::WAS_REVOKED,
        Held::Revoked { prefix, .. } if usize::from(prefix.bits()) == 8 * Path::LEN => {
            Fate::REVOKED
        }
        Held::Revoked { .. } => Fate::REVOKED_ABOVE,
    })
}

/// The realm's domain and its keys for tokens.
pub(crate) struct Realm {
    pub(crate) epoch: NonZeroU64,
    pub(crate) domain: String,
    pub(crate) keys: Vec<TokenKey<'static>>,
}

/// None if the realm's own record can't be read. **A key that can't be read
/// isn't there,** and nothing that it signed is good.
pub(crate) fn realm(records: &dyn Records, epoch: NonZeroU64) -> Result<Option<Realm>, Damaged> {
    let entry = |key: Key| -> Result<_, Damaged> {
        let path = key.path();
        Ok(match records.get(&path)? {
            Held::Record(octets) => check(&path, octets).ok(),
            Held::Absent | Held::Revoked { .. } => None,
        })
    };
    let Some(Entry::Realm(realm)) = entry(Key::Realm)? else {
        return Ok(None);
    };
    let mut keys = Vec::new();
    for slot in TokenSlot::all() {
        if let Some(Entry::TokenKey(key)) = entry(Key::TokenKey(slot))? {
            keys.push(TokenKey {
                slot: key.slot,
                key: Bytes::Owned(key.key.to_vec()),
                unknown_: Unknown::default(),
            });
        }
    }
    Ok(Some(Realm {
        epoch,
        domain: realm.domain.to_string(),
        keys,
    }))
}

/// The eventcount for whoever has to ask again, in two slots.
#[derive(Clone, Copy, Debug)]
pub struct Points {
    /// The server's own, to advance it.
    pub own: CSlot,
    /// The copy with the read right alone, which callers get a copy of.
    pub to_read: CSlot,
}

/// What the eventcount has told.
#[derive(Debug)]
pub(crate) struct Teller {
    points: Points,
    /// The tree that it advanced for last.
    root: Option<Hash>,
    /// How many moves it has told of.
    moves: u64,
}

impl Teller {
    pub(crate) const fn new(points: Points) -> Self {
        Self {
            points,
            root: None,
            moves: 0,
        }
    }

    pub(crate) const fn to_read(&self) -> &CSlot {
        &self.points.to_read
    }

    /// Advances it if the tree is another one, or a directory was moved. A tree
    /// that got too old is no other one.
    ///
    /// If the kernel refused, the next round tries again.
    pub(crate) fn tell<K: Kernel>(&mut self, kernel: &K, root: Option<Hash>, moves: u64) {
        let root = root.or(self.root);
        if (root != self.root || moves != self.moves) && kernel.advance(self.points.own) {
            self.root = root;
            self.moves = moves;
        }
    }
}
