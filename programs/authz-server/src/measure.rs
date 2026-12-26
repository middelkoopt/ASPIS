// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says about its own work (C30a): how long each part of a
//! turn took, how many pages a commit had, and how many handle slots are left.
//! It stands between the service and the rest of the node ([`Measured`]), and
//! looks at the clock where the service does.
//!
//! The lines begin with `measured`. No test holds the service to them: the
//! numbers behind its constants were read there, at the entry's own share of a
//! core, and are beside each constant.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use aspis_authz::world::{
    Calendar, Clock, Entropy, File, Files, Identity, KeyService, NoEntropy, NoKey, Note,
    StoreError, Time, Watcher,
};
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_log::fixed;
use aspis_object_id::ObjectId;
use aspis_tree::root::Date;

use crate::record::LOG;

/// The next look at the clock begins a turn.
static RESTS: AtomicBool = AtomicBool::new(true);

/// The turn under way is over.
pub fn rests() {
    RESTS.store(true, Relaxed);
}

/// The rest of the node, with a watch.
pub struct Measured<W> {
    world: W,
    /// When the process first looked at the clock, until it has served a realm.
    began: Option<Time>,
    /// When the turn under way began.
    turn: Time,
    /// When the key service answered, until its signature is checked.
    signed: Option<Time>,
    /// The pages that were written since the last commit.
    pages: BTreeSet<(File, u64)>,
}

impl<W: Clock> Measured<W> {
    pub fn new(mut world: W) -> Self {
        let now = world.now();
        Self {
            world,
            began: Some(now),
            turn: now,
            signed: None,
            pages: BTreeSet::new(),
        }
    }

    fn us_since(&mut self, from: Time) -> u64 {
        self.world.now().since(from) / 1_000
    }
}

impl<W: Clock> Clock for Measured<W> {
    fn now(&mut self) -> Time {
        let now = self.world.now();
        if RESTS.swap(false, Relaxed) {
            self.turn = now;
        }
        now
    }
}

impl<W: Entropy> Entropy for Measured<W> {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        self.world.generate(out, until)
    }
}

impl<W: Calendar> Calendar for Measured<W> {
    fn date(&mut self, until: Time) -> Option<Date> {
        self.world.date(until)
    }
}

impl<W: Files + Clock> Files for Measured<W> {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.pages.clear();
        self.world.revert(until)
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.world.open(file, id, until)
    }

    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.world.close(file, until)
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        self.world.create(file, random, size, until)
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.world.delete(file, until)
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.world.resize(file, size, until)
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        self.world.read(file, at, out);
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.pages.insert((file, at / 4_096));
        self.world.write(file, at, octets);
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        let pages = core::mem::take(&mut self.pages).len() as u64;
        let first = self.us_since(self.turn);
        let begins = self.world.now();
        let done = self.world.commit(files, until);
        let took = self.us_since(begins);
        fixed!(
            LOG,
            INFO,
            "measured commit: {} pages in {} us, after a first part of {} us",
            pages,
            took,
            first
        );
        done
    }
}

impl<W: KeyService + Clock> KeyService for Measured<W> {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        self.world.identity(until)
    }

    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        self.world.public_key(until)
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        let begins = self.world.now();
        let done = self.world.sign(digest, until);
        let took = self.us_since(begins);
        fixed!(LOG, INFO, "measured signature: {} us", took);
        self.signed = Some(self.world.now());
        done
    }
}

impl<W: Watcher + Clock> Watcher for Measured<W> {
    fn changed(&mut self) {
        if let Some(signed) = self.signed.take() {
            let (check, turn) = (self.us_since(signed), self.us_since(self.turn));
            fixed!(
                LOG,
                INFO,
                "measured check of the signature: {} us; the turn: {} us",
                check,
                turn
            );
            if let Some(began) = self.began.take() {
                let took = self.us_since(began);
                fixed!(
                    LOG,
                    INFO,
                    "measured first root: {} us after the start",
                    took
                );
            }
        }
        self.world.changed();
    }

    fn note(&mut self, note: Note) {
        self.world.note(note);
    }
}
