// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node that the authorization service has here: its files are those of a
//! mounted volume, and the rest is a stand-in. The key service has the key
//! that the test node's own had, which is one of the committed test keys, and
//! the clock goes by itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use aspis_authz::world::{
    Calendar, Clock, Entropy, File, Files, Identity, KeyService, NoEntropy, NoKey, Note, SECOND,
    StoreError, Time, Watcher,
};
use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN,
    RANDOMNESS_LEN, SIGNATURE_LEN,
};
use aspis_kfuzz::rng::Rng;
use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known};
use aspis_power_loss::OnePrefix;
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, Error, Store};
use aspis_tree::hash::key_id;
use aspis_tree::root::{CONTEXT, Date};

/// The manager whose objects the service's files are.
pub const MANAGER: u32 = well_known::AUTHZ as u32;

/// The keys of aspis-x509's tests, from which a test node takes its own.
pub static KEYS: LazyLock<Vec<CompositeSigningKey>> = LazyLock::new(|| {
    let text = include_str!("../../../crates/x509/tests/data/keys.json");
    let field = |of: &str, name: &str| -> Vec<u8> {
        let from = of.split(&format!("\"{name}\": \"")).nth(1);
        let hex = from.and_then(|t| t.split('"').next()).unwrap_or("");
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        let digit = |o: u8| char::from(o).to_digit(16).unwrap_or(0) as u8;
        pairs
            .iter()
            .map(|[a, b]| digit(*a) << 4 | digit(*b))
            .collect()
    };
    let key = |of: &str| {
        let private: [u8; PRIVATE_KEY_LEN] = field(of, "private").try_into().ok()?;
        let public = CompositeVerifyingKey::from_bytes(&field(of, "public")).ok()?;
        CompositeSigningKey::from_bytes(&private, &public).ok()
    };
    text.split("\"name\"").skip(1).filter_map(key).collect()
});

/// The key with this ID, if it is one of them.
pub fn key_of(id: &aspis_tree::Hash) -> Option<&'static CompositeSigningKey> {
    let is = |key: &&CompositeSigningKey| key_id(&key.verifying_key().to_bytes()) == *id;
    KEYS.iter().find(is)
}

/// What a test has go wrong, to show that the replay finds it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// Each commit leaves the state's object out.
    NoState,
    /// Each commit is made only when the next one comes, and the service hears
    /// that it is done.
    Late,
}

/// The node (module docs).
pub struct Node<'m, D: BlockDevice> {
    /// The volume.
    pub store: Store<'m, D, OnePrefix>,
    node: Uuid,
    /// The key for the tree.
    pub key: Option<&'static CompositeSigningKey>,
    /// The time now, in nanoseconds.
    pub now: u64,
    /// The date at the clock's 0, in seconds since 1970, if the node knows it.
    pub date: Option<i64>,
    rng: Rng,
    open: BTreeMap<File, ObjectId>,
    touched: BTreeSet<ObjectId>,
    pages: BTreeSet<(File, u64)>,
    /// What a test has go wrong.
    pub fault: Option<Fault>,
    late: Vec<ObjectId>,
    /// The first thing that the store refused, but for a full volume.
    pub wrong: Option<String>,
    /// What the service had to say.
    pub notes: Vec<Note>,
    /// How many commits there were.
    pub commits: u64,
    /// How many pages the last one had.
    pub dirty: usize,
}

impl<D: BlockDevice> std::fmt::Debug for Node<'_, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a node with {} commits", self.commits)
    }
}

impl<'m, D: BlockDevice> Node<'m, D> {
    /// The node of this authority, with this volume.
    pub fn new(store: Store<'m, D, OnePrefix>, node: Uuid) -> Self {
        Node {
            store,
            node,
            key: None,
            now: SECOND,
            date: None,
            rng: Rng::new(1),
            open: BTreeMap::new(),
            touched: BTreeSet::new(),
            pages: BTreeSet::new(),
            dirty: 0,
            fault: None,
            late: Vec::new(),
            wrong: None,
            notes: Vec::new(),
            commits: 0,
        }
    }

    /// What the service hears of a store's error.
    fn said<T>(&mut self, what: &str, done: Result<T, Error>) -> Result<T, StoreError> {
        done.map_err(|e| match e {
            Error::NoSpace => StoreError::Full,
            e => {
                self.wrong.get_or_insert(format!("{what}: {e}"));
                StoreError::Unknown
            }
        })
    }

    fn id(&mut self, file: File) -> Result<ObjectId, StoreError> {
        let id = self.open.get(&file).copied();
        id.ok_or_else(|| {
            self.wrong.get_or_insert(format!("{file:?} isn't open"));
            StoreError::Refused
        })
    }

    /// Changes a part of a page, or reads it.
    fn page(&mut self, file: File, at: u64, change: impl FnOnce(&mut [u8]) -> bool) {
        let Ok(id) = self.id(file) else { return };
        let (n, from) = (at / BLOCK_SIZE as u64, at as usize % BLOCK_SIZE);
        let mut page = Block::ZERO;
        let read = self.store.read_page(id, n, &mut page);
        let what = format!("page {n} of {file:?}");
        if self.said(&what, read).is_ok() && change(&mut page.0[from..]) {
            self.touched.insert(id);
            self.pages.insert((file, n));
            let written = self.store.write_page(id, n, &page);
            let _ = self.said(&what, written);
        }
    }
}

impl<D: BlockDevice> Clock for Node<'_, D> {
    fn now(&mut self) -> Time {
        self.now += 10_000;
        Time(self.now)
    }
}

impl<D: BlockDevice> Entropy for Node<'_, D> {
    fn generate(&mut self, out: &mut [u8], _: Time) -> Result<(), NoEntropy> {
        out.iter_mut().for_each(|o| *o = self.rng.word() as u8);
        Ok(())
    }
}

impl<D: BlockDevice> Calendar for Node<'_, D> {
    fn date(&mut self, _: Time) -> Option<Date> {
        Date::new(self.date? + (self.now / SECOND) as i64, 0)
    }
}

impl<D: BlockDevice> Files for Node<'_, D> {
    fn revert(&mut self, _: Time) -> Result<(), StoreError> {
        self.pages.clear();
        for id in std::mem::take(&mut self.touched) {
            match self.store.revert(id) {
                Ok(()) | Err(Error::NoSuchObject) => {}
                Err(e) => return self.said("a revert", Err(e)),
            }
        }
        let open: Vec<_> = self.open.iter().map(|(f, id)| (*f, *id)).collect();
        for (file, id) in open {
            if self.store.stat(id, MANAGER).is_err() {
                self.open.remove(&file);
            }
        }
        Ok(())
    }

    fn open(&mut self, file: File, id: &ObjectId, _: Time) -> Result<Option<u64>, StoreError> {
        match self.store.stat(*id, MANAGER) {
            Ok(stat) => {
                self.open.insert(file, *id);
                Ok(Some(stat.size))
            }
            Err(Error::NoSuchObject) => Ok(None),
            Err(e) => self.said("an open", Err(e)),
        }
    }

    fn close(&mut self, file: File, _: Time) -> Result<(), StoreError> {
        self.open.remove(&file);
        Ok(())
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        _: Time,
    ) -> Result<ObjectId, StoreError> {
        let id = if file == File::State {
            well_known::authz_state(self.node).ok_or(StoreError::Refused)?
        } else {
            let block = self.store.reserve_block(&self.node, 1);
            let (number, _) = self.said("a number", block)?;
            let (one, random) = (ObjectId::VERSION_1, Random::from_octets(random));
            ObjectId::from_parts(self.node, number, one, Class::GENERAL, random)
        };
        let made = self.store.create(id, MANAGER, size);
        self.said("a new file", made)?;
        self.touched.insert(id);
        self.open.insert(file, id);
        Ok(id)
    }

    fn delete(&mut self, file: File, _: Time) -> Result<(), StoreError> {
        let id = self.id(file)?;
        self.touched.insert(id);
        let done = self.store.delete(id);
        self.said("a deletion", done)
    }

    fn resize(&mut self, file: File, size: u64, _: Time) -> Result<(), StoreError> {
        let id = self.id(file)?;
        self.touched.insert(id);
        let done = self.store.resize(id, size);
        self.said("another size", done)
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        out.fill(0);
        self.page(file, at, |page| {
            let from = page.get(..out.len());
            from.into_iter().for_each(|from| out.copy_from_slice(from));
            false
        });
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.page(file, at, |page| {
            let to = page.get_mut(..octets.len());
            to.into_iter().for_each(|to| to.copy_from_slice(octets));
            true
        });
    }

    fn commit(&mut self, files: &[File], _: Time) -> Result<(), StoreError> {
        let mut ids = Vec::new();
        for file in files {
            if *file == File::State && self.fault == Some(Fault::NoState) {
                continue;
            }
            let id = self.id(*file)?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        if self.fault == Some(Fault::Late) {
            std::mem::swap(&mut ids, &mut self.late);
        }
        self.commits += 1;
        self.dirty = std::mem::take(&mut self.pages).len();
        if !ids.is_empty() {
            let done = self.store.commit(&ids);
            self.said("a commit", done)?;
        }
        // What the storage server does when it has nothing else to do.
        while {
            let more = self.store.work(16);
            self.said("a promotion", more)?
        } {}
        self.touched.retain(|id| self.late.contains(id));
        let open: Vec<_> = self.open.iter().map(|(f, id)| (*f, *id)).collect();
        for (file, id) in open {
            if self.store.stat(id, MANAGER).is_err() {
                self.open.remove(&file);
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> KeyService for Node<'_, D> {
    fn identity(&mut self, _: Time) -> Result<Identity, NoKey> {
        Ok(Identity {
            node: self.node,
            former: None,
            incarnation: 1,
            lost_slot: false,
        })
    }

    fn public_key(&mut self, _: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        let key = self.key.ok_or(NoKey)?;
        Ok(Box::new(key.verifying_key().to_bytes()))
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        _: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        let key = self.key.ok_or(NoKey)?;
        let mut random = [0; RANDOMNESS_LEN];
        random.iter_mut().for_each(|o| *o = self.rng.word() as u8);
        let signature = key.sign_prehashed(digest, CONTEXT, &random);
        Ok(Box::new(signature.map_err(|_| NoKey)?.to_bytes()))
    }
}

impl<D: BlockDevice> Watcher for Node<'_, D> {
    fn changed(&mut self) {}

    fn note(&mut self, note: Note) {
        self.notes.push(note);
    }
}
