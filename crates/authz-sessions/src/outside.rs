// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Outside`], all that the service needs from outside, in one place: the
//! storage server, the key service, the entropy service, the time service, the
//! clock, and whoever wants to know what it is doing.

use alloc::boxed::Box;

use aspis_authz::world::{
    Calendar, Clock, Entropy, File, Files, Identity, KeyService, NoEntropy, NoKey, Note,
    StoreError, Time, Watcher,
};
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_object_id::ObjectId;
use aspis_random::{Page, Random, State};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};
use aspis_time::client;
use aspis_tree::root::Date;

use crate::{
    files::Stored,
    keys::Keys,
    link::{count, now},
    maps::Maps,
};

/// The rest of the node (module docs).
pub struct Outside<'a, K: Kernel, M: Maps, P: Page, S: State, T> {
    pub caller: Caller<'a, K>,
    pub files: Stored<'a, K, M>,
    pub keys: Keys<'a, K>,
    /// The process's own generator, which gives nothing that is from before a
    /// restore of the machine.
    pub random: Random<'a, K, P, S>,
    pub time: client::Time<'a, K>,
    /// The eventcount that `wait_points` gives out.
    pub changed: CSlot,
    /// Writes a note into the log.
    pub tell: T,
}

impl<K: Kernel, M: Maps, P: Page, S: State, T> core::fmt::Debug for Outside<'_, K, M, P, S, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Outside").finish_non_exhaustive()
    }
}

impl<K: Kernel, M: Maps, P: Page, S: State, T> Clock for Outside<'_, K, M, P, S, T> {
    fn now(&mut self) -> Time {
        now(&self.caller)
    }
}

impl<K: Kernel, M: Maps, P: Page, S: State, T> Entropy for Outside<'_, K, M, P, S, T> {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        self.random.fill(out, Some(by)).map_err(|_| NoEntropy)
    }
}

impl<K: Kernel, M: Maps, P: Page, S: State, T> Calendar for Outside<'_, K, M, P, S, T> {
    fn date(&mut self, until: Time) -> Option<Date> {
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        let date = self.time.now(by).ok()?.time;
        Date::new(date.seconds(), date.nanos())
    }
}

/// New IDs are under the node that the key service names here, and there are
/// none before.
impl<K: Kernel, M: Maps, P: Page, S: State, T> KeyService for Outside<'_, K, M, P, S, T> {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        let identity = self.keys.identity(until)?;
        self.files.set_node(identity.node);
        Ok(identity)
    }

    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        self.keys.public_key(until)
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        self.keys.sign(digest, until)
    }
}

impl<K: Kernel, M: Maps, P: Page, S: State, T: FnMut(Note)> Watcher for Outside<'_, K, M, P, S, T> {
    fn changed(&mut self) {
        self.caller.kernel.advance(self.changed);
    }

    fn note(&mut self, note: Note) {
        (self.tell)(note);
    }
}

impl<K: Kernel, M: Maps, P: Page, S: State, T> Files for Outside<'_, K, M, P, S, T> {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.files.revert(until)
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.files.open(file, id, until)
    }

    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.files.close(file, until)
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        self.files.create(file, random, size, until)
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.files.delete(file, until)
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.files.resize(file, size, until)
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        self.files.read(file, at, out);
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.files.write(file, at, octets);
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        self.files.commit(files, until)
    }
}
