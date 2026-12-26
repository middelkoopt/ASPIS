// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fills the realm of a stopped node near its tree's limit, for the boot test's
//! run `authz-full`. What a guest could do in an hour, at the pace that the
//! service allows its writers, takes seconds here: the service's own library
//! makes the sets, over the store's own code, on a clock that jumps.
//!
//! The tree then has some 30,000 nodes, of which it may have 32,768:
//!
//! - [`WEEKS`] certificates of the CA for calls between nodes that each lie beneath 30 branches, so that deleting
//!   one changes as many nodes as deleting anything can;
//! - for the rest, small policies.
//!
//! **Its nodes are scattered:** the free slots are spread evenly over the pages,
//! and a branch's nodes lie far apart, as after years of changes. So a set
//! touches as many pages as it can (`crates/authz/tests/common/full.rs` does
//! the same for the tests of the limits).
//!
//! `programs/test-entry/src/authz/full.rs` knows what is here by the same
//! formulas.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use aspis_authz::bitmap::Bitmap;
use aspis_authz::limits::NODES;
use aspis_authz::service::Phase;
use aspis_authz::state::State;
use aspis_authz::world::SECOND;
use aspis_authz::{Authz, Caller, Composite, SetError};
use aspis_interfaces::aspis::authz::v1::methods::submit;
use aspis_interfaces::aspis::authz::v1::types::{Change, Put, Role};
use aspis_kfuzz::rng::Rng;
use aspis_object_id::{Class, ObjectId, well_known};
use aspis_power_loss::{Disk, OnePrefix, Room};
use aspis_store::mount::mount;
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, Numbers, Store};
use aspis_tree::key::{IssuerPart, Key};
use aspis_tree::record::{Certificate, Date, Entry, StaticPolicy, decode, encode};
use aspis_tree::{Addr, Link, Node as TreeNode, Path};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

use crate::look::{Volume, leaves, right, start, state_of, whole};
use crate::world::{Node, key_of};

/// How many slots of nodes the tree uses in the end.
pub const USED: u32 = 30_000;
/// The weeks of certificates, each of which is a chain of 31.
pub const WEEKS: u32 = 64;
/// The first of them, in weeks since 1970: in 2027.
const FIRST_WEEK: u32 = 3_000;
const DEEP: u32 = 30;
/// The seconds of a week.
const WEEK: i64 = 604_800;

/// Whoever may write all of it.
pub const WRITER: Caller<'static> = Caller {
    client: 7,
    role: Role(Role::POLICY.0 | Role::REGISTRY.0 | Role::CA.0),
    label: "fill",
};

/// The issuer whose head is in the tree and that is neither the realm's root nor
/// a node: the CA for calls between nodes.
fn issuer(store: &mut Mounted<'_>, state: &State) -> Result<ObjectId, String> {
    for (_, record) in leaves(store, state)? {
        if let Ok(Entry::Issuer(head)) = decode(&record) {
            let id = ObjectId::from_octets(head.issuer);
            if ![Class::REALM, Class::NODE].contains(&id.class()) {
                return Ok(id);
            }
        }
    }
    Err("the tree has no CA".into())
}

/// A record, and its path.
pub type Record = (Path, Vec<u8>);

fn made(path: Path, entry: &Entry<'_>) -> Result<Record, String> {
    let octets = encode(entry).map_err(|e| format!("a record: {e:?}"))?;
    Ok((path, octets))
}

/// The certificate `n` of a week. That with 0 is the deep one: each of the
/// others differs from it in one bit.
pub fn certificate(issuer: &ObjectId, week: u32, n: u64) -> Result<Record, String> {
    let mut serial = [3; 16];
    serial[8..].copy_from_slice(&n.to_be_bytes());
    let week = FIRST_WEEK + week;
    let date = |seconds| Date { seconds, nanos: 0 };
    let entry = Entry::Certificate(Certificate {
        issuer: issuer.octets(),
        serial: Array(Seq::Slice(&serial)),
        principal: issuer.octets(),
        key: Array(Seq::Slice(&[5; 32])),
        signed_part: Array(Seq::Slice(&[6; 32])),
        not_before: date(0),
        not_after: date(i64::from(week) * WEEK),
        profile: 1,
        unknown_: Unknown::default(),
    });
    let key = Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week: NonZeroU32::new(week).ok_or("week 0")?,
        serial,
    };
    made(key.path(), &entry)
}

fn policy(n: u32) -> Result<Record, String> {
    let name = format!("policy-{n}");
    let entry = Entry::Policy(StaticPolicy {
        name: name.as_str().into(),
        text: "x".into(),
        unknown_: Unknown::default(),
    });
    made(Key::policy(&name).path(), &entry)
}

type Service<'m, D> = Authz<Node<'m, D>, Composite>;

/// Adds these records in one set.
fn put(service: &mut Service<'_, Disk>, mut records: Vec<Record>) -> Result<(), String> {
    records.sort_by_key(|(path, _)| path.octets());
    let paths: Vec<_> = records.iter().map(|(path, _)| path.octets()).collect();
    let changes = paths.iter().zip(&records).map(|(path, (_, record))| {
        Change::Put(Put {
            path: Array(Seq::Slice(path)),
            length: record.len() as u32,
            was: None,
        })
    });
    let changes: Vec<_> = changes.collect();
    let octets: Vec<u8> = records.iter().flat_map(|(_, r)| r.clone()).collect();
    let request = submit::Request {
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&octets[..]),
        next: None,
        actor: None,
        unknown_: Unknown::default(),
    };
    for _ in 0..3 {
        let done = service.submit(&WRITER, &request);
        right(service)?;
        match done {
            Ok(_) => return Ok(()),
            // It wants its writers to wait.
            Err(SetError::NotNow(_)) => service.world().now += 86_400 * SECOND,
            Err(e) => return Err(format!("a set: {e:?}")),
        }
    }
    Err("the service takes no more sets".into())
}

/// What a tree was filled with.
#[derive(Clone, Copy, Debug)]
pub struct Filled {
    /// The slots of nodes in use.
    pub nodes: u32,
    /// The policies.
    pub policies: u32,
    /// The newest epoch.
    pub epoch: u64,
}

/// Fills the realm on the volume in these octets.
pub fn fill(partition: &mut Vec<u8>, of: &Volume) -> Result<Filled, String> {
    let policies = with_store(partition, of, |store| add(store, of))?;
    with_store(partition, of, |mut store| {
        scatter(&mut store, of)?;
        Ok(((), taken(&mut store)?))
    })?;
    with_store(partition, of, |mut store| {
        let state = state_of(&mut store, of.node)?.ok_or("the state is gone")?;
        whole(&mut store, &state)?;
        let filled = Filled {
            nodes: state.nodes.used(),
            policies,
            epoch: state.realm.map_or(0, |r| r.body.epoch().get()),
        };
        Ok((filled, taken(&mut store)?))
    })
}

type Mounted<'m> = Store<'m, Disk, OnePrefix>;

/// The volume's octets, with everything in its place.
fn taken(store: &mut Mounted<'_>) -> Result<Vec<u8>, String> {
    let bad = |e| format!("the store: {e}");
    while store.work(64).map_err(bad)? {}
    store.checkpoint().map_err(bad)?;
    Ok(std::mem::take(&mut store.device().0))
}

/// Mounts the volume and does this, which gives the volume back.
fn with_store<T>(
    partition: &mut Vec<u8>,
    of: &Volume,
    work: impl FnOnce(Mounted<'_>) -> Result<(T, Vec<u8>), String>,
) -> Result<T, String> {
    let disk = Disk(std::mem::take(partition));
    let mut room = Room::new(disk.blocks());
    let numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    let (store, _) =
        mount(disk, room.memory(), &of.key, numbers).map_err(|e| format!("no mount: {e}"))?;
    let (is, left) = work(store)?;
    *partition = left;
    Ok(is)
}

/// Has the service add the certificates and the policies.
fn add(mut store: Mounted<'_>, of: &Volume) -> Result<(u32, Vec<u8>), String> {
    let state = state_of(&mut store, of.node)?;
    let state = state.ok_or("there is no state")?;
    let realm = state.realm.ok_or("there is no realm")?;
    let issuer = issuer(&mut store, &state)?;
    let mut node = Node::new(store, of.node);
    node.key = Some(key_of(realm.body.key_id()).ok_or("the tree's key is no test key")?);
    let mut service: Service<'_, Disk> = Authz::new(node, None);
    match start(&mut service)? {
        Phase::Serving => {}
        phase => return Err(format!("the service is {phase:?}")),
    }
    for week in 0..WEEKS {
        let others = (0..DEEP).map(|bit| 1 << bit);
        let all: Result<_, _> = others
            .chain([0])
            .map(|n| certificate(&issuer, week, n))
            .collect();
        put(&mut service, all?)?;
    }
    let mut policies = 0;
    loop {
        let used = service.state().map_or(0, |s| s.nodes.used());
        // Each brings a branch too.
        let more = (USED.saturating_sub(used) / 2).min(64);
        if more == 0 {
            break;
        }
        let new: Result<_, _> = (policies..policies + more).map(policy).collect();
        put(&mut service, new?)?;
        policies += more;
    }
    Ok((policies, taken(&mut service.world().store)?))
}

/// Moves every node (module docs). A node's hash has no address in it, so the
/// tree stays the same.
fn scatter(store: &mut Mounted<'_>, of: &Volume) -> Result<(), String> {
    let mut state = state_of(store, of.node)?.ok_or("the state is gone")?;
    let id = state.ids.nodes;
    let bad = |e| format!("the nodes: {e}");
    let size = store
        .stat(id, crate::world::MANAGER)
        .map_err(bad)?
        .size
        .max(NODES as u64 * TreeNode::STORED_LEN as u64);
    store.resize(id, size).map_err(bad)?;
    let mut old: Vec<u32> = (0..NODES).filter(|n| state.nodes.is_used(*n)).collect();
    let mut rng = Rng::new(1);
    for i in (1..old.len()).rev() {
        old.swap(i, rng.below(i as u64 + 1) as usize);
    }
    // The `n`th of the free ones is at n * NODES / free.
    let all = u64::from(NODES);
    let free = all - old.len() as u64;
    let is_free = |slot: u64| slot == 0 || slot * free / all != (slot - 1) * free / all;
    let new = (0..NODES).filter(|slot| !is_free((*slot).into()));
    let moved: BTreeMap<u32, u32> = old.iter().copied().zip(new).collect();
    let there = |link: Link| {
        let at = moved.get(&(link.at.0 as u32)).ok_or("a link to nothing")?;
        Ok::<_, String>(Link {
            at: Addr((*at).into()),
            ..link
        })
    };
    let (mut pages, len) = (BTreeMap::<u64, Block>::new(), TreeNode::STORED_LEN);
    let (mut used, mut page) = (Bitmap::new(), (u64::MAX, Block::ZERO));
    let place = |slot: u32| {
        let at = slot as usize * len;
        ((at / BLOCK_SIZE) as u64, at % BLOCK_SIZE)
    };
    for (from, to) in &moved {
        let (n, at) = place(*from);
        if page.0 != n {
            store.read_page(id, n, &mut page.1).map_err(bad)?;
            page.0 = n;
        }
        let stored = page.1.0[at..at + len].try_into().map_err(|_| "a node")?;
        let mut node = TreeNode::decode(&stored).map_err(|e| format!("{e:?}"))?;
        if let TreeNode::Branch { left, right, .. } = &mut node {
            (*left, *right) = (there(*left)?, there(*right)?);
        }
        let (n, at) = place(*to);
        let octets = node.encode().map_err(|e| format!("{e:?}"))?;
        let page = pages.entry(n).or_insert(Block::ZERO);
        page.0[at..at + len].copy_from_slice(&octets);
        used.set(*to, true);
    }
    for (n, page) in &pages {
        store.write_page(id, *n, page).map_err(bad)?;
    }
    state.nodes = used;
    let realm = state.realm.as_mut().ok_or("there is no realm")?;
    realm.top = realm.top.map(there).transpose()?;
    let state_id = well_known::authz_state(of.node).ok_or("no authority")?;
    for (n, octets) in state.pages(None) {
        store
            .write_page(state_id, n, &Block(*octets))
            .map_err(bad)?;
    }
    store.commit(&[id, state_id]).map_err(bad)
}
