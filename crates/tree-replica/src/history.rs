// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What changed since an epoch, for whoever decided something from an earlier
//! tree and wants to know whether it still stands.
//!
//! The tree itself says when a branch was revoked, but not when a record was
//! written. So a [`Replica`](crate::Replica) that follows by changes remembers
//! which paths they were about.
//!
//! **What it doesn't know, it calls changed.** It knows nothing from before the
//! last time that the whole tree was read, or from before more than [`KEPT`]
//! paths ago. So it can have somebody look at a record again for nothing, and
//! never lets a change go unseen.

use alloc::collections::BTreeMap;

use aspis_tree::{Key, Path, Prefix};

/// The most paths that it remembers: as many as
/// [`FOLLOW`](crate::replica::FOLLOW) epochs of 64 changes can have. Each has
/// 41 octets, and what the map adds.
pub const KEPT: usize = 4_096;

/// What the last epochs changed (module docs).
#[derive(Clone, Debug, Default)]
pub struct History {
    /// It knows every change after this epoch.
    since: u64,
    /// There was a tree of an epoch below this one that isn't an earlier one of
    /// this tree.
    fork: u64,
    /// The last epoch that wrote a record here or took it away.
    paths: BTreeMap<Path, u64>,
    /// The last epoch that changed a static policy or the schema.
    rules: u64,
}

impl History {
    /// Nothing is known from before this epoch, whose tree was read whole.
    /// `last` is the epoch of the tree that was used until then, if any.
    pub fn whole(epoch: u64, last: Option<u64>) -> Self {
        // An epoch that comes twice, or goes back, is of another history.
        let fork = match last {
            Some(last) if last >= epoch => last.saturating_add(1),
            _ => 0,
        };
        Self {
            since: epoch.max(fork),
            fork,
            paths: BTreeMap::new(),
            rules: 0,
        }
    }

    /// This epoch wrote a record here, or took it away.
    pub fn wrote(&mut self, epoch: u64, path: Path) {
        if matches!(Key::parse(&path), Some(Key::Policy(_) | Key::Schema(_))) {
            self.rules = epoch;
        }
        self.paths.insert(path, epoch);
        while self.paths.len() > KEPT {
            let Some(&oldest) = self.paths.values().min() else {
                return;
            };
            self.since = self.since.max(oldest);
            self.paths.retain(|_, epoch| *epoch > oldest);
        }
    }

    /// This epoch revoked a branch. The marker says so of what is in it, but
    /// not of the rules, which nobody asks for by their paths.
    pub fn revoked(&mut self, epoch: u64, branch: &Prefix) {
        let of_rules = Key::Policy([0; 31]).path().tree();
        let is_template = matches!(Key::parse(branch.first()), Some(Key::Template(_)));
        if branch.first().tree() == of_rules && !is_template {
            self.rules = epoch;
        }
    }

    /// Whether the record at this path may be another one than in that epoch.
    pub fn changed(&self, path: &Path, epoch: u64) -> bool {
        epoch < self.since || self.paths.get(path).is_some_and(|last| *last > epoch)
    }

    /// Whether a static policy or the schema may be another one than in that
    /// epoch, or a new one may be there.
    pub const fn rules_changed(&self, epoch: u64) -> bool {
        epoch < self.since || self.rules > epoch
    }

    /// Whether a branch whose marker has the epoch `marked` wasn't revoked yet
    /// in that epoch. After a fork nobody can say, and then it wasn't.
    pub const fn is_new(&self, marked: u64, epoch: u64) -> bool {
        marked > epoch || epoch < self.fork
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at(n: u16) -> Path {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&n.to_be_bytes());
        Path::new(2, key).unwrap()
    }

    #[test]
    fn it_knows_what_came_after_the_whole_tree() {
        let mut all = History::whole(7, Some(3));
        all.wrote(8, at(1));
        all.wrote(9, at(2));
        for (n, epoch, changed) in [
            (1, 7, true),
            (1, 8, false),
            (2, 8, true),
            (3, 7, false),
            // From before the tree was read.
            (3, 6, true),
        ] {
            assert_eq!(all.changed(&at(n), epoch), changed, "{n} {epoch}");
        }
        assert!(!all.rules_changed(7) && all.rules_changed(6));
        // The markers are as good as the tree.
        assert!(all.is_new(5, 4) && !all.is_new(5, 5) && !all.is_new(2, 3));
    }

    #[test]
    fn a_policy_or_a_fragment_is_a_rule() {
        let paths = [Key::policy("a").path(), Key::Schema([1; 31]).path()];
        for path in paths {
            let mut all = History::whole(7, None);
            all.wrote(8, path);
            assert!(all.rules_changed(7) && !all.rules_changed(8));
            for length in [16, 264] {
                let mut all = History::whole(7, None);
                all.revoked(9, &Prefix::new(&path, length).unwrap());
                assert!(all.rules_changed(8), "{length}");
            }
        }
        let mut all = History::whole(7, None);
        let template = Key::Template([1; 31]).path();
        all.wrote(8, template);
        all.revoked(8, &Prefix::whole(&template));
        all.revoked(8, &Prefix::new(&at(1), 16).unwrap());
        assert!(!all.rules_changed(7));
    }

    /// Two trees had the epochs 8 and 9. What was decided from one of them says
    /// nothing of the other.
    #[test]
    fn after_a_fork_nothing_is_known() {
        for (epoch, last) in [(8, 9), (9, 9)] {
            let mut all = History::whole(epoch, Some(last));
            all.wrote(epoch + 1, at(1));
            for before in 1..10 {
                assert!(all.changed(&at(2), before) && all.rules_changed(before));
                assert!(all.is_new(1, before));
            }
            assert!(!all.changed(&at(2), 10) && !all.is_new(1, 10));
        }
    }

    #[test]
    fn it_forgets_the_oldest_epochs_first() {
        let mut all = History::whole(1, None);
        let epochs = KEPT as u16 / 64 + 3;
        for n in 0..epochs * 64 {
            all.wrote(2 + u64::from(n / 64), at(n));
        }
        assert!(all.paths.len() <= KEPT);
        let last = u64::from(epochs) + 1;
        // Epochs 2, 3 and 4 had to go.
        assert_eq!(all.since, 4);
        assert!(all.changed(&at(u16::MAX), 3));
        assert!(!all.changed(&at(u16::MAX), 4));
        assert!(all.changed(&at(epochs * 64 - 1), last - 1));
        // One path that changes all the time takes one place.
        for epoch in 0..10_000 {
            all.wrote(last + epoch, at(epochs * 64 - 1));
        }
        assert_eq!(all.since, 4);
    }
}
