// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `/services`: names for the servers of the node whose IDs are the same on
//! every node (ADR 0070, rule 5), so that a person can say `/services/entropy`
//! where a program says `0x8001`.
//!
//! The name service makes the directory and its entries itself, once its
//! directories are read, one change at a time and between its clients' calls.
//!
//! **It is a directory like any other,** and stored like any other: a tree is
//! of one kind (ADR 0078, rule 11). Whoever may change it may do so, and rights
//! on `/` hold for it.
//!
//! - A server that runs has its name. A name that is missing is made at the
//!   next start.
//! - The name of one that doesn't run is taken away, if it still names that
//!   server.
//! - What somebody else put there stays, also under one of these names, and so
//!   does whatever is called `services` and is no directory.
//!
//! **A change that isn't made does no harm.** It is tried [`TRIES`] times, and
//! then left to the next start.

use aspis_call::limits::Timing;
use aspis_object_id::well_known::{
    self, CATALOG, ENTROPY_SERVICE, KEY_SERVICE, MEMORY_SERVER, NAME_SERVICE,
};

use crate::tree::{DirId, Found, Refused, Tree};

/// The directory's name, in `/`.
pub const NAME: &[u8] = b"services";
/// The servers that have a name here, and their numbers as node services.
pub const SERVICES: [(&str, u16); 5] = [
    ("catalog", CATALOG),
    ("entropy", ENTROPY_SERVICE),
    ("keys", KEY_SERVICE),
    ("memory", MEMORY_SERVER),
    ("names", NAME_SERVICE),
];

/// How often one change is tried, and how long after a failure it is again, in
/// milliseconds.
pub const TRIES: u8 = 3;
pub const AGAIN_MS: u64 = 5_000;

/// The next change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wanted {
    Directory,
    Entry(DirId, &'static [u8], [u8; 32]),
    Gone(DirId, &'static [u8]),
}

/// What is left to do (module docs).
#[derive(Debug, Clone, Copy)]
pub struct Services {
    /// Which of [`SERVICES`] run. None: nobody keeps the directory.
    run: Option<[bool; SERVICES.len()]>,
    timing: Timing,
    /// When the next change is due. None: everything is done.
    due: Option<u64>,
    tried: u8,
}

impl Services {
    /// For the servers that run here.
    pub fn new(timing: Timing, runs: impl Fn(&str) -> bool) -> Self {
        Services {
            run: Some(SERVICES.map(|(name, _)| runs(name))),
            timing,
            due: Some(0),
            tried: 0,
        }
    }

    /// For a name service that keeps no such directory.
    pub(crate) const NONE: Services = Services {
        run: None,
        timing: Timing::at(1),
        due: None,
        tried: 0,
    };

    /// When the next change is due, once the directories are read.
    pub(crate) const fn due(&self) -> Option<u64> {
        self.due
    }

    /// What isn't as it should be yet.
    pub(crate) fn wanted(&self, tree: &Tree) -> Result<Option<Wanted>, Refused> {
        let Some(run) = self.run else {
            return Ok(None);
        };
        let at = |from, name| match tree.walk(from, name) {
            Ok(w) => Ok(Some(w.found)),
            Err(Refused::NoSuchEntry { .. }) => Ok(None),
            Err(e) => Err(e),
        };
        let dir = match at(DirId::ROOT, NAME)? {
            None => return Ok(Some(Wanted::Directory)),
            Some(Found::Directory(dir)) => dir,
            Some(_) => return Ok(None),
        };
        for ((name, number), runs) in SERVICES.iter().zip(run) {
            let name = name.as_bytes();
            let Some(id) = well_known::reserved(*number).map(|id| id.octets()) else {
                continue;
            };
            match at(dir, name)? {
                None if runs => return Ok(Some(Wanted::Entry(dir, name, id))),
                Some(Found::Object(it)) if !runs && *it == id => {
                    return Ok(Some(Wanted::Gone(dir, name)));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// A change was made, or none is wanted any more, or it was refused.
    /// Answers what to log: that all is done, or why it is given up.
    pub(crate) fn done(
        &mut self,
        now: u64,
        what: Result<Option<Wanted>, Refused>,
    ) -> Option<Result<(), Refused>> {
        match what {
            Ok(Some(_)) => {
                self.tried = 0;
                self.due = Some(now);
                None
            }
            Ok(None) => {
                self.due = None;
                Some(Ok(()))
            }
            Err(e) => {
                self.tried += 1;
                let wait = self.timing.counts(AGAIN_MS * 1_000_000);
                self.due = (self.tried < TRIES).then(|| now.saturating_add(wait));
                self.due.is_none().then_some(Err(e))
            }
        }
    }
}
