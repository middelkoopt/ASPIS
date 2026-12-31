// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first administrator's code on the disk of a node that has founded a realm
//! (C35; ADR 0094), for the boot test's rows of a founding. No image has the
//! provider's program and such a realm yet. So this takes the first tree and the
//! provider's object from the volume, and starts the provider's own library
//! (`aspis-provider`) over them, in the world of its tests: a tree, a store, a
//! key service with the committed test keys, and a clock.
//!
//! - [`Login::takes`]: a wrong code is refused, the right one is good, and it is
//!   good once, also after the provider has started again.
//! - [`Login::has_taken`]: the same disk later, with the object that [`write()`]
//!   has put there: the code is used.
//!
//! **What this doesn't show:** nothing of it runs on the node.

use aspis_ceremony::code::Code;
use aspis_object_id::{Uuid, well_known};
use aspis_power_loss::{Disk, OnePrefix, Room};
use aspis_provider::{
    login::Refused,
    passphrase::new_cost,
    rows::{MANAGER, OBJECT},
};
use aspis_store::{BLOCK_SIZE, Block, Numbers, Store, mount::mount};
use aspis_tree::{
    Key, Path,
    key::TokenSlot,
    record::{self, Entry, PrincipalKind},
};
use authz_replay::look::{Volume, leaves, state_of};
use world::{MINUTE, PAD, Stand, World};

/// The provider's own tests' world.
#[path = "../../../crates/provider/tests/world/outside.rs"]
#[allow(missing_docs, missing_debug_implementations, unreachable_pub)]
mod world;

/// The committed test keys' names, one of which signs the realm's tokens.
const KEYS: [&str; 14] = [
    "root",
    "rpc-ca",
    "https-ca",
    "tree",
    "genesis",
    "node",
    "workload",
    "server",
    "partner-root",
    "partner-rpc-ca",
    "next-root",
    "spare",
    "peer",
    "bad-node",
];

/// The passphrase that the administrator chooses, and one for whoever comes
/// after them.
const CHOSEN: &str = "four herons over a cold estuary";
const LATER: &str = "nine lanterns on the harbor wall";

/// Whose code it is.
pub struct Person {
    /// Their name.
    pub name: String,
    /// The code, as it was shown.
    pub code: String,
}

impl std::fmt::Debug for Person {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} with a code", self.name)
    }
}

/// What a login needs of the volume.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Login {
    /// The realm's first tree, by its records.
    pub tree: Vec<(Path, Vec<u8>)>,
    /// The provider's object.
    pub object: Vec<u8>,
}

/// Runs `with` on the volume in these octets, and gives them back.
fn open<T>(
    partition: Vec<u8>,
    of: &Volume,
    with: impl FnOnce(&mut Store<'_, &mut Disk, OnePrefix>) -> Result<T, String>,
) -> Result<(T, Vec<u8>), String> {
    let mut disk = Disk(partition);
    let mut room = Room::new(disk.0.len() as u64 / BLOCK_SIZE as u64);
    let numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    let mounted = mount(&mut disk, room.memory(), &of.key, numbers);
    let (mut store, _) = mounted.map_err(|e| format!("no mount: {e}"))?;
    let done = with(&mut store)?;
    Ok((done, disk.0))
}

/// The provider's object on this node.
fn object_of(node: Uuid) -> Result<aspis_object_id::ObjectId, String> {
    well_known::provider_state(node).ok_or("the node has no authority".into())
}

/// Reads what the volume in these octets has.
pub fn read(partition: Vec<u8>, of: &Volume) -> Result<Login, String> {
    let read = open(partition, of, |store| {
        let state = state_of(store, of.node)?.ok_or("there is no realm")?;
        let tree = leaves(store, &state)?;
        Ok(Login {
            tree,
            object: object(store, of.node)?,
        })
    });
    read.map(|(login, _)| login)
}

fn object(store: &mut Store<'_, &mut Disk, OnePrefix>, node: Uuid) -> Result<Vec<u8>, String> {
    let id = object_of(node)?;
    let is = |e| format!("the provider's object: {e}");
    let size = store.stat(id, MANAGER).map_err(is)?.size;
    if size != OBJECT as u64 {
        return Err(format!("the provider's object has {size} octets"));
    }
    let (mut all, mut page) = (Vec::with_capacity(OBJECT + BLOCK_SIZE), Block::ZERO);
    for n in 0..OBJECT.div_ceil(BLOCK_SIZE) as u64 {
        store.read_page(id, n, &mut page).map_err(is)?;
        all.extend(page.0);
    }
    all.truncate(OBJECT);
    Ok(all)
}

/// Puts this object in the place of the provider's, as its program would
/// commit it, and returns the volume's octets.
pub fn write(partition: Vec<u8>, of: &Volume, object: &[u8]) -> Result<Vec<u8>, String> {
    let written = open(partition, of, |store| {
        let id = object_of(of.node)?;
        let is = |e| format!("the provider's object: {e}");
        for (n, part) in (0..).zip(object.chunks(BLOCK_SIZE)) {
            let mut page = Block::ZERO;
            page.0[..part.len()].copy_from_slice(part);
            store.write_page(id, n, &page).map_err(is)?;
        }
        store.commit(&[id]).map_err(is)
    });
    written.map(|((), octets)| octets)
}

impl Login {
    /// The provider over this tree and object, at this date. The program that
    /// shows the pad is in no tree yet, so this adds its principal.
    fn stand(&self, date: i64) -> Result<Stand, String> {
        let mut world = World::new(5);
        world.store.clone_from(&self.object);
        let mut tree = world::Flat::default();
        for (path, record) in &self.tree {
            tree.put((*path, record.clone()));
        }
        let slot = Key::TokenKey(TokenSlot::FIRST).path();
        let token = self.tree.iter().find(|(path, _)| *path == slot);
        let (_, token) = token.ok_or("the tree has no key for tokens")?;
        let Ok(Entry::TokenKey(token)) = record::check(&slot, token) else {
            return Err("the tree's key for tokens can't be read".into());
        };
        let is_it = |name: &&str| world::public(name).to_bytes()[..] == token.key[..];
        world.key = KEYS
            .into_iter()
            .find(is_it)
            .ok_or("the key for tokens is none of the test keys")?;
        tree.put(world::person_record(
            world::program(),
            None,
            PrincipalKind::SERVICE,
            &[],
        ));
        world.flat = tree.into();
        world.date = Some(date);
        Ok(Stand::over(world, new_cost().ok_or("no cost")?))
    }

    /// Whether the code is good, and good once. Returns the provider's object
    /// after that.
    pub fn takes(&self, who: &Person, date: i64) -> Result<Vec<u8>, String> {
        let mut stand = self.stand(date)?;
        let wrong = Code::copied(&[0x55; 16]).ok_or("no code")?;
        let wrong = first(&mut stand, &who.name, wrong.text().as_str(), CHOSEN);
        if !matches!(wrong, Err(Refused::Wrong(_))) {
            return Err(format!("a wrong code: {wrong:?}"));
        }
        first(&mut stand, &who.name, &who.code, CHOSEN)
            .map_err(|e| format!("the code isn't good: {e:?}"))?;
        for is_new in [false, true] {
            if is_new {
                stand.restart();
                stand.settle();
            }
            used(&mut stand, who)?;
        }
        let object = stand.world.borrow().store.clone();
        Ok(object)
    }

    /// Whether the code has been used, and the passphrase that [`Self::takes`]
    /// chose is good, an hour after this date. That one let minutes pass which
    /// nobody waited for, and the last login has its date. To the provider a date
    /// before it is a clock that has gone back, and it changes the key for tokens.
    pub fn has_taken(&self, who: &Person, date: i64) -> Result<(), String> {
        used(&mut self.stand(date + 3_600)?, who)
    }
}

/// The code is used, and the administrator's passphrase is good.
fn used(stand: &mut Stand, who: &Person) -> Result<(), String> {
    let again = first(stand, &who.name, &who.code, LATER);
    if again != Err(Refused::CodeUsed) {
        return Err(format!("a code that was used: {again:?}"));
    }
    stand.wait(MINUTE);
    let logs_in = stand.call(|p| p.log_in(&PAD, &who.name, CHOSEN));
    let opened = logs_in.map_err(|e| format!("the passphrase isn't good: {e:?}"))?;
    let id = opened.person;
    match stand.world.borrow().is_administrator(&id) {
        true => Ok(()),
        false => Err(format!("{} is no administrator", who.name)),
    }
}

/// One try, and a wait after which the next one isn't too early.
fn first(stand: &mut Stand, name: &str, code: &str, passphrase: &str) -> Result<(), Refused> {
    let done = stand.call(|p| p.first_passphrase(&PAD, name, code, passphrase));
    stand.wait(MINUTE);
    done.map(drop)
}
