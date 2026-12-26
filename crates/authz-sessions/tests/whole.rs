// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service itself on its real files: `aspis_authz` over sessions of the
//! storage server's. The key service is a stand-in, and so are the clock's
//! date and the entropy service. `files.rs` and `lost.rs` test the files by
//! themselves, and `crates/authz/tests` the service on a model of them.

#[path = "../../authz/tests/common/mod.rs"]
mod authz_model;
mod common;

use aspis_authz::{
    Authz, SetError,
    error::WaitsFor,
    service::{Next, Phase},
    world::*,
};
use aspis_authz_sessions::{SEGMENTS_OPEN, now};
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_object_id::ObjectId;
use aspis_session::{
    Caller,
    testing::{Fault, Op, Thread},
};
use aspis_tree::{hash, root::Date};
use aspis_x509::EnterpriseNumber;
use authz_model::{Bound, Rng, model::KEYS, papers::TREE, records::*, sim::Cheap};
use common::store::{Files as Stored, World, node};

/// The real files, and stand-ins for the rest of the node.
struct Outside {
    caller: Caller<'static, Thread>,
    files: Stored,
    rng: Rng,
}

type Service = Authz<Outside, Cheap>;

fn key() -> [u8; PUBLIC_KEY_LEN] {
    KEYS[TREE].verifying_key().to_bytes()
}

impl Clock for Outside {
    fn now(&mut self) -> Time {
        now(&self.caller)
    }
}

impl Entropy for Outside {
    fn generate(&mut self, out: &mut [u8], _: Time) -> Result<(), NoEntropy> {
        self.rng.fill(out);
        Ok(())
    }
}

impl Calendar for Outside {
    fn date(&mut self, _: Time) -> Option<Date> {
        Date::new(1_800_000_000 + (self.now().0 / SECOND) as i64, 0)
    }
}

impl KeyService for Outside {
    fn identity(&mut self, _: Time) -> Result<Identity, NoKey> {
        self.files.set_node(node());
        Ok(Identity {
            node: node(),
            former: None,
            incarnation: 1,
            lost_slot: false,
        })
    }

    fn public_key(&mut self, _: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        Ok(Box::new(key()))
    }

    /// What [`Cheap`] takes for a signature.
    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        _: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        let mut out = Box::new([0; SIGNATURE_LEN]);
        out[..32].copy_from_slice(hash::key_id(&key()).as_octets());
        out[32..32 + PREHASH_LEN].copy_from_slice(digest);
        Ok(out)
    }
}

impl Watcher for Outside {
    fn changed(&mut self) {}

    fn note(&mut self, note: Note) {
        assert!(!matches!(note, Note::Damaged(_)), "{note:?}");
    }
}

impl Files for Outside {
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

/// A run of the service that has just begun.
fn start(w: &World) -> Service {
    let outside = Outside {
        caller: w.client.caller(),
        files: w.stored(),
        rng: Rng::new(5),
    };
    Authz::new(outside, Some(EnterpriseNumber::example()))
}

/// Lets it do its own work until it has none.
fn idle(w: &World, service: &mut Service) {
    let mut bound = Bound::new(5_000, 60);
    loop {
        bound.step();
        match service.background() {
            Next::Now => {}
            Next::At(at) => {
                let left = at.0.saturating_sub(now(&w.client.caller()).0);
                w.node.pass(left.div_ceil(SECOND / 1_000).max(1));
            }
            Next::Idle(_) => return,
        }
    }
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

fn has_person(service: &mut Service, n: u64) -> bool {
    let epoch = service.status().epoch;
    let path = person_path(n).octets();
    match service.record(&REPLICA, epoch, path, 0) {
        Ok(answer) => {
            assert_eq!(answer.part, person_record(n, true));
            true
        }
        Err(e) => {
            assert_eq!(e, aspis_authz::ReadError::NoRecord);
            false
        }
    }
}

/// A set whose entry in the log takes a quarter of a segment.
fn long_set(n: usize) -> Asks {
    let name = |i: u32| format!("{n}-{i}");
    let put = |i| Ask::put(policy_path(&name(i)), policy(&name(i), 7_800), None);
    Asks::new((0..16).map(put))
}

/// Sends a set until it is taken, and says after how many tries.
fn takes(w: &World, service: &mut Service, set: &Asks, by: &aspis_authz::Caller<'_>) -> usize {
    for tries in 1..100 {
        match set.submit(service, by) {
            Ok(_) => {
                idle(w, service);
                return tries;
            }
            // The rate gives a writer a long set an hour.
            Err(SetError::NotNow(WaitsFor::RATE)) => w.node.pass(4_000_000),
            Err(SetError::NotNow(_)) => w.node.pass(30_000),
            Err(e) => panic!("{e:?}"),
        }
        idle(w, service);
    }
    panic!("the set is never taken: {:?}", service.phase());
}

/// A node whose log has at least so many segments. Gives the number of the
/// first entry of each but the newest.
fn with_segments(least: usize) -> (World, Service, Vec<u64>) {
    let w = old();
    let mut service = start(&w);
    idle(&w, &mut service);
    let segments = |s: &Service| {
        let state = s.state().unwrap();
        let mut firsts: Vec<_> = state.segments.iter().flatten().map(|s| s.first).collect();
        firsts.sort_unstable();
        firsts
    };
    let mut bound = Bound::new(100, 60);
    let mut n = 0;
    while segments(&service).len() < least {
        bound.step();
        takes(&w, &mut service, &long_set(n), &POLICY);
        n += 1;
    }
    let mut firsts = segments(&service);
    firsts.pop();
    (w, service, firsts)
}

/// The call that ends a set.
fn is_commit(op: &Op) -> bool {
    matches!(op, Op::Call(sent) if sent.method() == 5)
}

fn is_close(op: &Op) -> bool {
    matches!(op, Op::Call(sent) if sent.method() == 10)
}

/// A node with a realm at epoch 2.
fn old() -> World {
    let w = World::new();
    let mut service = start(&w);
    idle(&w, &mut service);
    assert_eq!(service.phase(), Phase::NoRealm);
    assert_eq!(genesis().found(&mut service), Ok(1));
    assert_eq!(new_person(1).submit(&mut service, &REGISTRY), Ok((2, true)));
    w
}

#[test]
fn a_realm_is_there_after_each_start() {
    let w = old();
    for n in 2..6 {
        // One time in two the storage server starts again too.
        if n % 2 == 0 {
            w.restart();
        }
        let mut service = start(&w);
        idle(&w, &mut service);
        assert_eq!(service.phase(), Phase::Serving);
        assert_eq!(service.status().epoch, n);
        assert!((1..n).all(|p| has_person(&mut service, p)));
        let set = new_person(n);
        assert_eq!(set.submit(&mut service, &REGISTRY), Ok((n + 1, true)));
        drop(service);
        w.check();
    }
}

/// Before the `n`th call to the storage server it starts again, or the call
/// goes wrong in some way, or both. The set is there or it isn't, as the
/// service says as soon as it knows, and the next one is taken.
#[test]
fn whatever_happens_to_a_call_a_set_is_whole() {
    let mut fates: Vec<_> = Fault::ALL.into_iter().map(|f| (false, Some(f))).collect();
    fates.push((true, None));
    fates.push((true, Some(Fault::TimeOutAfter)));
    let mut made = [0; 2];
    for (restarts, fault) in fates {
        for n in 0.. {
            assert!(n < 200, "there is no end");
            if !one_life(n, restarts, fault, &mut made) {
                break;
            }
        }
    }
    assert!(made.iter().all(|n| *n > 5), "{made:?}");
}

/// Says whether the call was made. `made` counts the lives in which the set
/// wasn't stored by the first try, and in which it was.
fn one_life(n: usize, restarts: bool, fault: Option<Fault>, made: &mut [u32; 2]) -> bool {
    let w = old();
    let mut service = start(&w);
    let is_call = |op: &Op| matches!(op, Op::Call(_));
    let k = w.client.k.clone();
    k.take_ops();
    if restarts {
        w.restart_before(n, is_call, fault);
    } else {
        common::store::at_the(n, k.clone(), is_call, move || fault);
    }
    idle(&w, &mut service);
    let done = new_person(2).submit(&mut service, &REGISTRY);
    let hit = k.take_ops().iter().filter(|op| is_call(op)).count() > n;
    if !hit {
        // The call comes later, so nothing went wrong yet.
        assert_eq!(done, Ok((3, true)));
        return false;
    }
    idle(&w, &mut service);
    assert_eq!(service.phase(), Phase::Serving, "{n}: {fault:?}");
    let epoch = service.status().epoch;
    let there = has_person(&mut service, 2);
    assert_eq!(there, epoch == 3, "{n}: {fault:?}");
    match done {
        Ok(done) => assert_eq!((done, epoch), ((3, true), 3)),
        Err(SetError::Unfinished) => {}
        Err(SetError::NotNow(_)) => assert_eq!(epoch, 2, "{n}: {fault:?}"),
        Err(e) => panic!("{n}, {fault:?}: {e:?}"),
    }
    made[usize::from(there)] += 1;
    // The next one is taken, and a later run finds the same.
    let next = new_person(3).submit(&mut service, &REGISTRY);
    assert_eq!(next, Ok((epoch + 1, true)), "{n}: {fault:?}");
    drop(service);
    let mut service = start(&w);
    idle(&w, &mut service);
    assert_eq!(service.status().epoch, epoch + 1);
    assert_eq!(has_person(&mut service, 2), there);
    assert!(has_person(&mut service, 3));
    true
}

/// Each lost answer brings the service back to its start, and a reader had an
/// older segment open each time. None of them stays mapped, or soon no new one
/// would have a place, and nothing could be revoked any more.
#[test]
fn lost_answers_leave_no_segment_open() {
    let (w, mut service, firsts) = with_segments(SEGMENTS_OPEN + 1);
    let mut most = 0;
    for (n, first) in firsts.iter().enumerate() {
        assert!(service.entry(*first, true, 0).is_ok(), "entry {first}");
        let k = w.client.k.clone();
        common::store::at_the(0, k, is_commit, || Some(Fault::TimeOutAfter));
        let person = 100 + n as u64;
        let lost = new_person(person).submit(&mut service, &REGISTRY);
        assert_eq!(lost, Err(SetError::Unfinished));
        idle(&w, &mut service);
        assert_eq!(service.phase(), Phase::Serving);
        assert!(has_person(&mut service, person));
        most = most.max(w.client.k.mappings());
    }
    // The five files, the state, and the newest segment.
    assert!(most <= 6, "{most} files are mapped");
    // Two more segments, which is all that usual sets have left.
    for n in 0..8 {
        let tries = takes(&w, &mut service, &long_set(1_000 + n), &POLICY);
        assert!(tries < 20, "set {n} took {tries} tries");
    }
    assert!(firsts.iter().all(|n| service.entry(*n, true, 0).is_ok()));
    drop(service);
    w.check_after_faults();
}

/// The storage server closes a segment, and its answer comes too late. The
/// memory is gone then, and the next reader of the segment gets it anew.
#[test]
fn a_late_close_leaves_no_dead_window() {
    for (fault, late) in [
        (Some(Fault::TimeOutAfter), false),
        (Some(Fault::TimeOutBefore), false),
        (Some(Fault::Exit), false),
        (None, true),
    ] {
        let (w, mut service, firsts) = with_segments(4);
        assert!(service.entry(firsts[0], true, 0).is_ok());
        let k = w.client.k.clone();
        if late {
            w.c.takes.set(16_000);
        } else {
            common::store::at_the(0, k.clone(), is_close, move || fault);
        }
        k.take_ops();
        let refused = service.entry(firsts[1], true, 0);
        assert_eq!(refused, Err(aspis_authz::ReadError::NotNow), "{fault:?}");
        assert!(k.take_ops().iter().any(is_close));
        w.c.takes.set(0);
        // Before the service has done anything of its own.
        for first in &firsts {
            let mut tries = 0;
            while service.entry(*first, true, 0).is_err() {
                idle(&w, &mut service);
                tries += 1;
                assert!(tries < 5, "{fault:?}: entry {first}");
            }
        }
        assert_eq!(service.phase(), Phase::Serving);
        takes(&w, &mut service, &new_person(7), &REGISTRY);
        drop(service);
        w.check_after_faults();
    }
}

/// Some calls one after another go wrong, from any one on, while the service
/// starts or serves. Once they go well again, so does the service.
#[test]
fn it_goes_on_after_some_faults_in_a_row() {
    for fault in Fault::ALL {
        for (in_a_row, serving) in [(2, false), (3, false), (6, false), (3, true)] {
            for n in 0.. {
                assert!(n < 100, "there is no end");
                let w = old();
                let mut service = start(&w);
                if serving {
                    idle(&w, &mut service);
                }
                let k = w.client.k.clone();
                k.take_ops();
                let well = (0..n).map(|_| None);
                k.fault(well.chain((0..in_a_row).map(|_| Some(fault))));
                let name = format!("{in_a_row} of {fault:?} from {n} on, serving: {serving}");
                if serving {
                    let _ = new_person(2).submit(&mut service, &REGISTRY);
                    let _ = service.entry(1, true, 0);
                }
                let mut bound = Bound::new(500, 60);
                while service.phase() != Phase::Serving {
                    bound.step();
                    idle(&w, &mut service);
                    w.node.pass(5_000);
                }
                k.no_faults();
                idle(&w, &mut service);
                assert_eq!(service.phase(), Phase::Serving, "{name}");
                assert!(service.entry(1, true, 0).is_ok(), "{name}");
                assert!(has_person(&mut service, 1), "{name}");
                let calls = k.take_ops();
                if calls.iter().filter(|op| matches!(op, Op::Call(_))).count() <= n {
                    break;
                }
            }
        }
    }
}
