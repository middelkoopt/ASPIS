// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the authorization service makes of a volume: the service's own library
//! starts on it, and then all that it stored is read past the service and held
//! to the root that it signs.

use std::collections::BTreeSet;

use aspis_authz::bitmap::Bitmap;
use aspis_authz::limits::{LINKS, NODES, PAGE, UNIT};
use aspis_authz::log::{Entry, Link as LogLink};
use aspis_authz::service::{Next, Phase};
use aspis_authz::state::{self, State};
use aspis_authz::{Authz, Caller, Composite};
use aspis_interfaces::aspis::authz::v1::types::Role;
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_power_loss::{Disk, OnePrefix, Room};
use aspis_store::mount::{Probe, mount, probe};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, KEY_LEN, Numbers, Store};
use aspis_tree::root::{SignedRoot, TreeKey};
use aspis_tree::{Addr, Link, Node as TreeNode, Path, ReadNodes, RecordRef, hash};

use crate::world::{MANAGER, Node, key_of};

/// The volume that is looked at.
#[derive(Clone, Copy)]
pub struct Volume {
    /// Its key.
    pub key: [u8; KEY_LEN],
    /// The node's authority, which the key service would say.
    pub node: Uuid,
}

impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the volume of {:?}", self.node)
    }
}

/// How far the realm on a volume has come.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Stage {
    /// Its newest epoch, or 0 without a realm.
    pub epoch: u64,
    /// The hash of that epoch's body, or zeros.
    pub body: [u8; 32],
}

impl Stage {
    /// No realm, whether there is a volume or not.
    pub const NOTHING: Stage = Stage {
        epoch: 0,
        body: [0; 32],
    };
}

/// How many pieces a start may take, and how much there may be to clear up
/// after it.
const PIECES: usize = 200;
const UPKEEP: usize = 5_000;

/// What the volume in these octets has, or what is wrong with it. With `goes_on`
/// the service then also does the work that it left, and the rest must still
/// be right.
pub fn look(partition: Vec<u8>, of: &Volume, goes_on: bool) -> Result<Stage, String> {
    let mut disk = Disk(partition);
    let mut room = Room::new(disk.blocks());
    let found = probe(&mut disk, &mut room.work).map_err(|e| format!("probe: {e}"))?;
    match found {
        // The storage server would format it. `xtask/src/power.rs` tries that.
        Probe::Empty => return Ok(Stage::NOTHING),
        Probe::Foreign => return Err("the start would refuse it as something else".into()),
        Probe::Formatted => {}
    }
    let numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    let (store, report) =
        mount(disk, room.memory(), &of.key, numbers).map_err(|e| format!("no mount: {e}"))?;
    if let Some(why) = report.fell_back.or(report.passed_over) {
        return Err(format!("the newer root record is of no use: {why}"));
    }
    judge(Node::new(store, of.node), of, goes_on)
}

/// The same of a volume that is mounted.
fn judge(
    mut node: Node<'_, impl BlockDevice>,
    of: &Volume,
    goes_on: bool,
) -> Result<Stage, String> {
    // What was stored, before the service changes anything.
    let stored = state_of(&mut node.store, of.node)?;
    let realm = stored.as_ref().and_then(|s| s.realm);
    if let Some(realm) = &realm {
        let id = realm.body.key_id();
        node.key = Some(key_of(id).ok_or("the tree's key is none of the test keys")?);
    }
    // The key service gives the volume the node's authority before the
    // authorization service can ask it for anything.
    if !node.store.has_authorities() {
        return match stored {
            None => Ok(Stage::NOTHING),
            Some(_) => Err("there is a state, and no authority".into()),
        };
    }
    // Everything of a state that the disk has is whole.
    if let Some(state) = &stored {
        whole(&mut node.store, state)?;
    }
    let mut service: Authz<_, Composite> = Authz::new(node, None);
    let phase = start(&mut service)?;
    let Some(realm) = realm else {
        return match phase {
            Phase::NoRealm => Ok(Stage::NOTHING),
            _ => Err(format!("there is no realm, and the service is {phase:?}")),
        };
    };
    if phase != Phase::Serving {
        return Err(format!("there is a realm, and the service is {phase:?}"));
    }
    let reader = Caller {
        client: 1,
        role: Role::REPLICA,
        label: "replay",
    };
    let newest = service.newest(&reader).map_err(|e| format!("{e:?}"))?;
    let root = newest.root.filter(|_| newest.current);
    let root = SignedRoot::decode(root.ok_or("it serves no root")?);
    let root = root.map_err(|e| format!("its root: {e:?}"))?;
    let key = key_of(realm.body.key_id()).ok_or("no key")?;
    let key = TreeKey::new(realm.body.generation(), key.verifying_key().clone());
    root.verify(&realm.id, &key)
        .map_err(|e| format!("its root's signature: {e:?}"))?;
    if *root.body() != realm.body {
        return Err("it signed another body than the stored one".into());
    }
    if goes_on {
        idle(&mut service)?;
        let after = state_of(&mut service.world().store, of.node)?.ok_or("the state is gone")?;
        whole(&mut service.world().store, &after)?;
        if after.realm.map(|r| r.body) != Some(realm.body) || !after.sweeps.is_empty() {
            return Err("the work after a start changed the root, or isn't done".into());
        }
    }
    Ok(Stage {
        epoch: realm.body.epoch().get(),
        body: realm.body.hash().octets(),
    })
}

/// Has a service read what is stored.
pub fn start<D: BlockDevice>(service: &mut Authz<Node<'_, D>, Composite>) -> Result<Phase, String> {
    for _ in 0..PIECES {
        if let Next::At(at) = service.background() {
            let node = service.world();
            node.now = node.now.max(at.0);
        }
        right(service)?;
        if !matches!(service.phase(), Phase::Starting | Phase::Unsigned) {
            return Ok(service.phase());
        }
    }
    Err(format!(
        "the service doesn't start, and is {:?}",
        service.phase()
    ))
}

/// Has it do all that it has to do now.
pub fn idle<D: BlockDevice>(service: &mut Authz<Node<'_, D>, Composite>) -> Result<(), String> {
    for _ in 0..UPKEEP {
        let next = service.background();
        right(service)?;
        match next {
            Next::Now => {}
            Next::At(at) => service.world().now = at.0,
            Next::Idle(_) => return Ok(()),
        }
    }
    Err("the service never rests".into())
}

/// Whether nothing went wrong so far.
pub fn right<D: BlockDevice>(service: &mut Authz<Node<'_, D>, Composite>) -> Result<(), String> {
    let phase = service.phase();
    let node = service.world();
    if let Some(wrong) = &node.wrong {
        return Err(format!("the store: {wrong}"));
    }
    if phase == Phase::Damaged {
        return Err(format!("the service finds damage: {:?}", node.notes));
    }
    Ok(())
}

/// So many octets of a stored object, from `at` on.
fn octets(
    store: &mut Store<'_, impl BlockDevice, OnePrefix>,
    id: ObjectId,
    at: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let (mut out, mut page) = (Vec::with_capacity(len), Block::ZERO);
    while out.len() < len {
        let at = at + out.len() as u64;
        let read = store.read_page(id, at / BLOCK_SIZE as u64, &mut page);
        read.map_err(|e| format!("the octet {at} of an object: {e}"))?;
        let from = at as usize % BLOCK_SIZE;
        let some = (BLOCK_SIZE - from).min(len - out.len());
        out.extend(&page.0[from..from + some]);
    }
    Ok(out)
}

/// The state, if the service has stored one.
pub fn state_of(
    store: &mut Store<'_, impl BlockDevice, OnePrefix>,
    node: Uuid,
) -> Result<Option<State>, String> {
    let id = well_known::authz_state(node).ok_or("no authority")?;
    let owner = store.owner(id).map_err(|e| format!("the state: {e}"))?;
    if owner != Some(MANAGER) {
        return Ok(None);
    }
    let all = octets(store, id, 0, state::PAGES * PAGE)?;
    let (pages, _) = all.as_chunks::<PAGE>();
    let state = State::from_pages(pages).map_err(|e| format!("the state: {e:?}"))?;
    Ok(Some(state))
}

/// Reads the nodes and the records past the service.
struct Raw<'a, 'm, D: BlockDevice> {
    store: &'a mut Store<'m, D, OnePrefix>,
    state: &'a State,
    /// The slots and the units that were met, each once.
    slots: BTreeSet<u32>,
    units: BTreeSet<u32>,
}

impl<D: BlockDevice> ReadNodes for Raw<'_, '_, D> {
    type Error = String;

    fn read(&mut self, at: Addr) -> Result<TreeNode, String> {
        if !self.slots.insert(at.0 as u32) {
            return Err(format!("the slot {} is in the tree twice", at.0));
        }
        let (id, len) = (self.state.ids.nodes, TreeNode::STORED_LEN);
        let stored = octets(self.store, id, at.0 * len as u64, len)?;
        let stored = stored.try_into().map_err(|_| "a node's length")?;
        TreeNode::decode(&stored).map_err(|e| format!("the slot {}: {e:?}", at.0))
    }
}

impl<D: BlockDevice> Raw<'_, '_, D> {
    fn record(&mut self, record: &RecordRef) -> Result<(), String> {
        let first = record.at.0 as u32;
        for unit in first..first + record.len.div_ceil(UNIT) {
            if !self.units.insert(unit) {
                return Err(format!("the unit {unit} has two records"));
            }
        }
        let id = self.state.ids.records;
        let at = record.at.0 * u64::from(UNIT);
        let octets = octets(self.store, id, at, record.len as usize)?;
        match hash::record(&octets) == record.hash {
            true => Ok(()),
            false => Err(format!("the record at the unit {first} has another hash")),
        }
    }

    /// Everything under a link has the hash that the link says. A record that
    /// was cut off may have made room already, as its branch waits.
    fn walk(&mut self, link: Link) -> Result<(), String> {
        let mut left = vec![link];
        while let Some(link) = left.pop() {
            let node = self.read(link.at)?;
            if node.hash().map_err(|e| format!("a node: {e:?}"))? != link.hash {
                return Err(format!("the slot {} has another hash", link.at.0));
            }
            match node {
                TreeNode::Branch { left: a, right, .. } => left.extend([a, right]),
                TreeNode::Leaf { record, .. } => self.record(&record)?,
                TreeNode::Marker { .. } => {}
            }
        }
        Ok(())
    }
}

/// The places that a bitmap says are used.
fn used(bitmap: &Bitmap, all: u32) -> BTreeSet<u32> {
    (0..all).filter(|n| bitmap.is_used(*n)).collect()
}

/// The tree has the root that the body says, with every record; each slot is
/// used by one thing or is free; and the log's chain holds, up to the entry
/// that the body names and to the newest.
pub fn whole(
    store: &mut Store<'_, impl BlockDevice, OnePrefix>,
    state: &State,
) -> Result<(), String> {
    let Some(realm) = state.realm else {
        return match state.nodes.used() + state.records.used() {
            0 => Ok(()),
            _ => Err("there is no realm, and something is used".into()),
        };
    };
    let mut raw = Raw {
        store,
        state,
        slots: BTreeSet::new(),
        units: BTreeSet::new(),
    };
    if realm.body.contents().tree != aspis_tree::root(realm.top) {
        return Err("the tree has another root than the body".into());
    }
    realm.top.map_or(Ok(()), |top| raw.walk(top))?;
    for branch in &state.sweeps {
        raw.walk(*branch)?;
    }
    let units = aspis_authz::limits::UNITS;
    if raw.slots != used(&state.nodes, NODES) || raw.units != used(&state.records, units) {
        return Err("something is used and nothing's, or the other way round".into());
    }
    let mut before = realm.folded.hash;
    for number in realm.folded.number + 1..=realm.newest.number {
        let at = (number - 1) % LINKS * LogLink::LEN as u64;
        let stored = octets(raw.store, state.ids.links, at, LogLink::LEN)?;
        let stored = stored.try_into().map_err(|_| "a link's length")?;
        let of = |e| format!("the log's link {number}: {e:?}");
        let link = LogLink::decode(&stored).map_err(of)?;
        if link.number != number || !link.follows(&before) {
            return Err(format!("the log's link {number} doesn't follow"));
        }
        if let Some((_, segment)) = state.segment_of(number) {
            let len = link.entry_len() as usize;
            let octets = octets(raw.store, segment.id, link.at.into(), len)?;
            let entry = Entry::decode(&octets).map_err(of)?;
            if (entry.what_hash(), entry.who_hash()) != (link.what, link.who) {
                return Err(format!("the log's entry {number} has another hash"));
            }
        }
        if number == realm.body_link && link.link != realm.body.contents().audit {
            return Err("the body names another entry of the log".into());
        }
        before = link.link;
    }
    match before == realm.newest.hash {
        true => Ok(()),
        false => Err("the log ends with another link".into()),
    }
}

/// The paths and the octets of all of the tree's records.
pub fn leaves(
    store: &mut Store<'_, impl BlockDevice, OnePrefix>,
    state: &State,
) -> Result<Vec<(Path, Vec<u8>)>, String> {
    let mut raw = Raw {
        store,
        state,
        slots: BTreeSet::new(),
        units: BTreeSet::new(),
    };
    let mut left: Vec<Link> = state.realm.and_then(|r| r.top).into_iter().collect();
    let mut all = Vec::new();
    while let Some(link) = left.pop() {
        match raw.read(link.at)? {
            TreeNode::Branch { left: a, right, .. } => left.extend([a, right]),
            TreeNode::Leaf { path, record } => {
                let at = record.at.0 * u64::from(UNIT);
                let record = octets(raw.store, state.ids.records, at, record.len as usize)?;
                all.push((path, record));
            }
            TreeNode::Marker { .. } => {}
        }
    }
    Ok(all)
}
