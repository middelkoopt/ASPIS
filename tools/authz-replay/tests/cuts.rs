// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The replay over runs that are made here, of the service's own library over a
//! disk that logs its writes: a founding, usual sets, a revocation with its
//! sweep, and a new revocation list. This is what a change is tested with; the
//! nightly's run has QEMU, the real programs and more sets.
//!
//! A replay that finds nothing would pass anything, so some of the runs here are
//! wrong, and each must be found.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_authz::limits::{UNIT, UNITS};
use aspis_authz::log::Link;
use aspis_authz::service::Phase;
use aspis_authz::state::State;
use aspis_authz::{Authz, Composite};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_power_loss::recorder::{Recorder, log};
use aspis_power_loss::{Log, OnePrefix, Room};
use aspis_store::mount::{format, mount};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, IoError, KEY_LEN, LOCK_LEN, Numbers};
use aspis_x509::EnterpriseNumber;
use authz_replay::look::{Stage, Volume, idle, look, start, state_of};
use authz_replay::replay::{Found, Told, replay};
use authz_replay::world::{Fault, KEYS, Node};

mod common;
use common::papers;
use common::records::{
    ALL, Ask, Asks, CEREMONY, GrantAt, Head, Place, genesis, object, person_path, person_record,
    policy, policy_path,
};

const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
/// 8 MiB, the least that a volume has, and what the nightly's has.
const BLOCKS: u64 = 2_048;

fn volume() -> Volume {
    Volume {
        key: KEY,
        node: Uuid::v8_from_hash(&[1; 16]),
    }
}

/// The disk, which its volume and the test share.
#[derive(Clone)]
struct Shared(Rc<RefCell<Recorder>>);

impl BlockDevice for Shared {
    fn blocks(&self) -> u64 {
        self.0.borrow().disk.blocks()
    }
    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        (&mut *self.0.borrow_mut()).read(block, into)
    }
    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        (&mut *self.0.borrow_mut()).write(block, from)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        (&mut *self.0.borrow_mut()).flush()
    }
}

/// A run of the service, and what its clients were told.
struct Run {
    entries: Vec<Vec<u8>>,
    told: Told,
}

impl Run {
    fn log(&self) -> Log {
        log(self.entries.len() as u64, &self.entries, BLOCKS).unwrap()
    }

    fn judged(&self) -> Result<Found, String> {
        let before = vec![0; BLOCKS as usize * BLOCK_SIZE];
        replay(&self.log(), &before, &volume(), &self.told, 1, 4, None)
    }
}

/// Founds a realm and changes it seven times, with something wrong or nothing.
fn run(fault: Option<Fault>, flushes: bool) -> Run {
    let disk = Shared(Rc::new(RefCell::new(Recorder::new(BLOCKS))));
    let mut room = Room::new(BLOCKS);
    let mut numbers = Numbers::new(OnePrefix).unwrap();
    let node = volume().node;
    let (work, lock) = (&mut room.work, [1; LOCK_LEN]);
    format(&mut disk.clone(), work, node, &KEY, &lock, &mut numbers).unwrap();
    disk.0.borrow_mut().flushes = flushes;
    let (mut store, _) = mount(disk.clone(), room.memory(), &KEY, numbers).unwrap();
    store.add_authority(&node).unwrap();
    let mut world = Node::new(store, node);
    world.key = Some(&KEYS[papers::TREE]);
    world.date = Some(papers::MADE);
    let mut service: Authz<_, Composite> = Authz::new(world, Some(EnterpriseNumber::example()));
    assert_eq!(start(&mut service), Ok(Phase::NoRealm));

    let mut told = Told::default();
    let mut tell = |service: &Authz<_, Composite>, epoch: u64| {
        let realm = service.state().unwrap().realm.unwrap();
        assert_eq!(realm.body.epoch().get(), epoch);
        told.bodies.insert(epoch, realm.body.hash().octets());
        told.answered.push((epoch, disk.0.borrow().octets()));
    };
    // The first thing that is wrong with the commits comes after the founding.
    assert_eq!(genesis().found(&mut service), Ok(1));
    tell(&service, 1);
    service.world().fault = fault;
    let head = Head::new(object(1), 1, 1);
    let grant = GrantAt::new(object(1), Place(1, 1, 0, 0), 5, 0);
    let mut sets = Vec::new();
    for n in 1..=2 {
        let person = Ask::put(person_path(n), person_record(n, true), None);
        let long = policy(&format!("p{n}"), 3_000);
        let policy = Ask::put(policy_path(&format!("p{n}")), long, None);
        sets.push(Asks::new([person, policy]));
    }
    let was = policy("p1", 3_000);
    sets.push(Asks::new([Ask::delete(policy_path("p1"), &was)]));
    sets.push(Asks::new([head.put(None), grant.put(None)]).next(5));
    sets.push(Asks::new([Ask::Revoke(
        Place(1, 1, 0, 0).branch(&object(1)),
    )]));
    for (epoch, set) in (2..).zip(&sets) {
        let submitted = set.submit(&mut service, &ALL);
        assert_eq!(submitted.map(|(epoch, _)| epoch), Ok(epoch));
        tell(&service, epoch);
        if fault.is_none() {
            idle(&mut service).unwrap();
        }
    }
    let epoch = 2 + sets.len() as u64;
    let list = papers::set_crl(&mut service, &CEREMONY, papers::crl(2));
    assert_eq!(list, Ok(epoch));
    tell(&service, epoch);
    drop(service);
    let entries = disk.0.borrow().entries.clone();
    Run { entries, told }
}

/// Wherever the power goes, the realm is that of the last answer or of the set
/// under way.
#[test]
fn a_cut_at_every_write_leaves_an_epoch() {
    let run = run(None, true);
    let found = run.judged().unwrap();
    println!("{found:?}");
    assert_eq!(found.last, 7);
    assert!(found.writes > 100 && found.disks > 3 * found.writes / 2);
    assert!(found.torn > found.writes, "{found:?}");
    // A commit's last write may be there before its flush.
    assert!(found.newer > 0);

    // What the clients were told counts: another body, an epoch more, and an
    // answer that was there before its commit.
    let mut other = Run {
        entries: run.entries.clone(),
        told: run.told.clone(),
    };
    other.told.bodies.get_mut(&3).unwrap()[0] ^= 1;
    let e = other.judged().unwrap_err();
    assert!(e.contains("epoch 3 has a body of no answer"), "{e}");
    other.told = run.told.clone();
    other.told.bodies.insert(8, [0; 32]);
    let e = other.judged().unwrap_err();
    assert!(
        e.contains("has epoch 7, and the client was told of 8"),
        "{e}"
    );
    other.told = run.told.clone();
    other.told.answered[3].1 = run.told.answered[2].1;
    let e = other.judged().unwrap_err();
    assert!(e.contains("the client had the answer about 4"), "{e}");
}

/// A service whose commits leave the state's object out.
#[test]
fn a_commit_without_the_state_is_found() {
    let e = run(Some(Fault::NoState), true).judged().unwrap_err();
    assert!(e.contains("the client had the answer about 2"), "{e}");
}

/// A service that publishes a signature, and answers, before the commit.
#[test]
fn an_answer_before_its_commit_is_found() {
    let e = run(Some(Fault::Late), true).judged().unwrap_err();
    assert!(e.contains("the client had the answer about 2"), "{e}");
}

/// A driver that doesn't flush, and says that it did.
#[test]
fn a_disk_without_flushes_is_found() {
    let e = run(None, false).judged().unwrap_err();
    assert!(e.contains("after a loss of power"), "{e}");
}

/// An octet that changes in any of the service's files is found: in the tree's
/// nodes, a record, the log or the state.
#[test]
fn what_is_changed_past_the_service_is_found() {
    let run = run(None, true);
    let log = run.log();
    let mut disk = vec![0; BLOCKS as usize * BLOCK_SIZE];
    (0..log.len()).for_each(|n| _ = log.play(&mut disk, n, || true));
    let is = look(disk.clone(), &volume(), true).unwrap();
    assert_eq!(Some(&is.body), run.told.bodies.get(&is.epoch));
    let empty = look(vec![0; disk.len()], &volume(), true);
    assert_eq!(empty, Ok(Stage::NOTHING));

    // An octet of an object, or a state that this gives instead.
    type Change<'a> = &'a dyn Fn(&mut State) -> Option<(ObjectId, u64)>;
    let change = |of: Change<'_>| {
        let mut recorder = Recorder::new(BLOCKS);
        recorder.disk.0.clone_from(&disk);
        let shared = Shared(Rc::new(RefCell::new(recorder)));
        let mut room = Room::new(BLOCKS);
        let numbers = Numbers::new(OnePrefix).unwrap();
        let (mut store, _) = mount(shared.clone(), room.memory(), &KEY, numbers).unwrap();
        let mut state = state_of(&mut store, volume().node).unwrap().unwrap();
        let mut id = well_known::authz_state(volume().node).unwrap();
        if let Some((of, at)) = of(&mut state) {
            let (n, mut page) = (at / BLOCK_SIZE as u64, Block::ZERO);
            id = of;
            store.read_page(id, n, &mut page).unwrap();
            page.0[at as usize % BLOCK_SIZE] ^= 1;
            store.write_page(id, n, &page).unwrap();
        } else {
            for (n, octets) in state.pages(None) {
                store.write_page(id, n, &Block(*octets)).unwrap();
            }
        }
        store.commit(&[id]).unwrap();
        drop(store);
        let left = shared.0.borrow().disk.0.clone();
        look(left, &volume(), false).unwrap_err()
    };
    let e = change(&|s| Some((s.ids.nodes, s.realm?.top?.at.0 * 128 + 70)));
    assert!(e.contains("the slot"), "{e}");
    let used = |s: &State| (0..UNITS).find(|n| s.records.is_used(*n)).unwrap();
    let e = change(&|s| Some((s.ids.records, u64::from(used(s) * UNIT) + 9)));
    assert!(e.contains("the record at the unit"), "{e}");
    let e = change(&|s| Some((s.ids.links, 3 * Link::LEN as u64 + 50)));
    assert!(e.contains("the log's"), "{e}");
    let e = change(&|s| Some((s.segment_of(3)?.1.id, 40)));
    assert!(e.contains("the log's entry"), "{e}");
    let e = change(&|_| Some((well_known::authz_state(volume().node)?, 30)));
    assert!(e.contains("the state: "), "{e}");
    let e = change(&|s| {
        s.nodes.set(9_000, true);
        None
    });
    assert!(e.contains("something is used and nothing's"), "{e}");
}
