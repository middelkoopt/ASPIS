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
    service::{Next, Phase},
    world::*,
};
use aspis_authz_sessions::now;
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
