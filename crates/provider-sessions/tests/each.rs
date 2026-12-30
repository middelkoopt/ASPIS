// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each call of the provider's outside promises, one part for each. **In
//! each, every message gets lost once in every way that the kernel has, and the
//! server starts again before every one.** Whatever happens, the call says no
//! more than is so, and the next one goes well.

mod common;

use std::{cell::Cell, collections::BTreeSet, rc::Rc};

use aspis_crypto::{Zeroizing, composite::PREHASH_LEN};
use aspis_interfaces::aspis::authz::v1::methods::submit;
use aspis_object_id::{Class, ObjectId, Uuid, well_known};
use aspis_provider::{
    actions,
    outside::{
        Change, Clock, Date, NoAnswer, NotConfirmed, NotMade, NotReplaced, NotSigned, Note,
        Outside, Question, Set, Write,
    },
    rows::{SLOT, SLOTS},
};
use aspis_provider_sessions::{LIMIT, NUMBERS, RANDOM};
use aspis_tree::{Key, key::TokenSlot, record::PrincipalKind};
use aspis_tree_replica::{Time, tree::Held};
use common::{
    clock::No,
    desk::hash_of,
    outside::{NEXT_TOKEN_KEY, TOKEN_KEY, ada, person_record, public, token_key, tree},
    town::{DATE, SECOND, Town, Us, authority},
    wrong::{Wrong, each, sent},
};

/// The place of `aspis.authz/1` in its service.
const AUTHZ: u8 = 0;

/// What a call took, and what it gave.
fn timed<T>(town: &Town, call: impl FnOnce() -> T) -> (T, u64) {
    let began = town.now();
    let done = call();
    (done, town.now().since(began))
}

// ---- The tree -------------------------------------------------------------

#[test]
fn nobody_decides_on_a_tree_that_isnt_confirmed() {
    let town = Town::new();
    let mut us = town.outside();
    assert!(us.tree().is_none(), "nothing was read");
    let began = town.now();
    assert!(us.reach(1, town.within(30)));
    let tree = us.tree().unwrap();
    assert_eq!(tree.epoch, 1);
    let held = tree.records.get(&Key::Principal(ada()).path()).unwrap();
    assert!(matches!(held, Held::Record(_)));
    // The moment of the request, and not of the answer.
    let confirmed = tree.confirmed;
    assert!(confirmed >= began && confirmed <= town.now());

    // It stands for the realm's 600 seconds, and not a count longer.
    town.desk().stop();
    let ends = confirmed.after(600 * SECOND).0 / 1_000_000;
    town.node.pass(ends - town.node.now() - 1);
    assert_eq!(us.tree().map(|tree| tree.confirmed), Some(confirmed));
    town.node.pass(1);
    assert!(us.tree().is_none());

    // The service is there again.
    town.desk().starts();
    assert!(us.reach(1, town.within(60)));
    assert!(us.tree().unwrap().confirmed > confirmed);
}

#[test]
fn a_tree_needs_no_date() {
    let town = Town::new();
    town.clock.c.date.set(None);
    let mut us = town.outside();
    assert!(us.reach(1, town.within(30)));
    assert_eq!(us.date(), None);
    // Nor a time service.
    town.clock.stop();
    let mut us = town.outside();
    assert!(us.reach(1, town.within(60)));
}

/// Another program changes the tree while the provider waits.
#[test]
fn reach_reads_meanwhile_and_ends_in_time() {
    let town = Town::new();
    let mut us = town.outside_with_tree();
    let ((), took) = timed(&town, || {
        assert!(!us.reach(2, town.within(7)));
    });
    assert!(took <= 7 * SECOND, "{took}");
    assert_eq!(us.tree().unwrap().epoch, 1);

    let k = town.us.k.clone();
    let other = Rc::new(Cell::new(None));
    let gives = other.clone();
    let mut registry = common::desk::registry(&town);
    town.node.at(town.node.now() + 3_000, move || {
        let (path, record) = person_record(tree::person(77), None, PrincipalKind::SERVICE, &[]);
        gives.set(Some(registry(path, record)));
    });
    assert!(us.reach(2, town.within(30)));
    assert_eq!(other.get(), Some(2));
    assert_eq!(us.tree().unwrap().epoch, 2);
    k.take_ops();

    // Nothing is begun that could last longer than there is.
    town.desk().stop();
    let ((), took) = timed(&town, || assert!(!us.reach(3, town.within(20))));
    assert!(took <= 20 * SECOND, "{took}");
    let ((), took) = timed(&town, || assert!(!us.reach(3, town.now())));
    assert_eq!(took, 0);
}

#[test]
fn a_tree_is_read_whatever_gets_lost() {
    each(5, |wrong| {
        let town = Town::new();
        let mut us = town.outside();
        let desk = town.desk().clone();
        wrong.arm(&town.us.k, move || desk.restart());
        let until = town.within(20);
        let there = us.reach(1, until);
        assert!(town.now() <= until, "{wrong:?}");
        let sent = sent(&town.us.k);
        assert_eq!(there, us.tree().is_some(), "{wrong:?}");
        assert!(us.reach(1, town.within(60)), "{wrong:?}");
        sent
    });
}

// ---- Sets -------------------------------------------------------------------

fn a_person(n: u64, groups: &[ObjectId], next: u64) -> Set {
    let kind = PrincipalKind::PERSON;
    let (path, record) = person_record(tree::person(n), Some("ben"), kind, groups);
    let change = Change::Put {
        path,
        record,
        was: None,
    };
    Set {
        change,
        next,
        actor: Some(ada()),
    }
}

/// The realm's token key gives way to its next one.
fn another_key(next: u64) -> Set {
    let was = Some(hash_of(&token_key(1, TOKEN_KEY).1));
    let (path, record) = token_key(1, NEXT_TOKEN_KEY);
    let change = Change::Put { path, record, was };
    Set {
        change,
        next,
        actor: None,
    }
}

/// Which epoch it made, if the tree has it.
fn has(us: &Us, set: &Set) -> bool {
    let Change::Put { path, record, .. } = &set.change else {
        panic!("another set");
    };
    let tree = us.tree().unwrap();
    matches!(tree.records.get(path).unwrap(), Held::Record(r) if r == &record[..])
}

#[test]
fn a_set_is_made_and_each_refusal_has_its_meaning() {
    let town = Town::new();
    let mut us = town.outside_with_tree();
    let set = a_person(5, &[], 2);
    assert_eq!(us.submit(&set, town.within(10)), Ok(2));
    assert!(us.reach(2, town.within(10)));
    assert!(has(&us, &set));
    // It is of the tree that was there before.
    let set = a_person(6, &[], 2);
    assert_eq!(us.submit(&set, town.within(10)), Err(NotMade::Moved(3)));
    // Somebody is there already.
    let set = a_person(5, &[tree::group(3)], 3);
    assert_eq!(us.submit(&set, town.within(10)), Err(NotMade::Fault));
    // One that is too long for a message goes through the buffer: a key, and a
    // person in as many groups as anybody may be in.
    let groups: Vec<_> = (0..64).map(|n| tree::group(100 + n)).collect();
    for set in [another_key(3), a_person(7, &groups, 4)] {
        assert_eq!(us.submit(&set, town.within(10)), Ok(set.next));
        assert!(us.reach(set.next, town.within(10)));
        assert!(has(&us, &set));
    }
    assert_eq!(town.desk().epoch(), 4);
    // There is no time for it.
    let set = a_person(8, &[], 5);
    assert_eq!(us.submit(&set, town.now()), Err(NotMade::NotNow));
    // Nobody is there. It isn't known whether the set was taken.
    town.desk().stop();
    let (done, took) = timed(&town, || us.submit(&set, town.within(4)));
    assert!(matches!(done, Err(NotMade::NotNow | NotMade::Unknown)));
    assert!(took <= 4 * SECOND);
}

#[test]
fn a_set_is_sent_once_whatever_gets_lost() {
    let mut met = BTreeSet::new();
    for is_long in [false, true] {
        let set = if is_long {
            another_key(2)
        } else {
            a_person(5, &[], 2)
        };
        each(1, |wrong| {
            let town = Town::new();
            let mut us = town.outside_with_tree();
            // Also on a session that is there already.
            let old = matches!(wrong, Wrong::Lost(..));
            if old {
                assert_eq!(
                    us.submit(&a_person(6, &[], 9), town.within(9)),
                    Err(NotMade::Moved(2))
                );
            }
            let before = town.desk().asked(AUTHZ, submit::NUMBER);
            let desk = town.desk().clone();
            wrong.arm(&town.us.k, move || desk.restart());
            let done = us.submit(&set, town.within(10));
            let sent = sent(&town.us.k);
            let came = town.desk().asked(AUTHZ, submit::NUMBER) - before;
            assert!(came <= 1, "{wrong:?}: sent {came} times");
            let made = town.desk().epoch() == 2;
            met.insert(format!("{done:?} {made}"));
            match done {
                Ok(epoch) => assert!(epoch == 2 && made, "{wrong:?}"),
                Err(NotMade::NotNow) => assert!(!made, "{wrong:?}"),
                Err(NotMade::Unknown) => {}
                Err(e) => panic!("{wrong:?}: {e:?}"),
            }
            // Whoever looks sees which it is, and the next one goes well.
            assert!(us.reach(if made { 2 } else { 1 }, town.within(60)));
            assert_eq!(has(&us, &set), made, "{wrong:?}");
            if !made {
                assert_eq!(us.submit(&set, town.within(10)), Ok(2), "{wrong:?}");
            }
            sent
        });
    }
    // Each of these was seen.
    let all = ["Ok(2) true", "Err(NotNow) false", "Err(Unknown) true"];
    assert!(all.iter().all(|one| met.contains(*one)), "{met:?}");
}

// ---- The policy decision point ----------------------------------------------

/// Without somebody's tokens the realm's ceiling says no. `whole.rs` has the
/// same with them.
#[test]
fn nothing_but_an_answer_is_a_yes() {
    let ask = |town: &Town, us: &mut Us, min_epoch, seconds| {
        let question = Question {
            who: ada(),
            action: actions::ME,
            min_epoch,
        };
        us.may(&question, town.within(seconds))
    };
    let town = Town::without_tree();
    let mut us = town.outside();
    assert_eq!(ask(&town, &mut us, 1, 20), Ok(false));
    // It has no older tree than this.
    town.pdp.c.busy.set(true);
    assert_eq!(ask(&town, &mut us, 1, 20), Err(NoAnswer));
    town.pdp.c.busy.set(false);
    town.pdp.c.town.borrow_mut().garbles = true;
    assert_eq!(ask(&town, &mut us, 1, 20), Err(NoAnswer));
    town.pdp.c.town.borrow_mut().garbles = false;
    // There isn't time enough for the longest answer.
    town.pdp.asked();
    assert_eq!(ask(&town, &mut us, 1, 4), Err(NoAnswer));
    assert!(town.pdp.asked().is_empty());
    assert_eq!(ask(&town, &mut us, 1, 20), Ok(false));
    assert_eq!(ask(&town, &mut us, 0, 20), Err(NoAnswer));
    town.pdp.stop();
    let (said, took) = timed(&town, || ask(&town, &mut us, 1, 20));
    assert_eq!(said, Err(NoAnswer));
    assert!(took <= 20 * SECOND);
}

/// The bind, its wait points and the question. `whole.rs` has the same with a
/// yes.
#[test]
fn a_lost_answer_is_no_yes() {
    each(1, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let ask = |us: &mut Us| {
            let question = Question {
                who: ada(),
                action: actions::ME,
                min_epoch: 1,
            };
            us.may(&question, town.within(20))
        };
        if matches!(wrong, Wrong::Restart(..)) {
            // On a session that is there.
            assert_eq!(ask(&mut us), Ok(false));
        }
        let pdp = town.pdp.clone();
        wrong.arm(&town.us.k, move || pdp.restart());
        let (said, took) = timed(&town, || ask(&mut us));
        assert!(matches!(said, Ok(false) | Err(NoAnswer)), "{wrong:?}");
        assert!(took <= 20 * SECOND, "{wrong:?}: {took}");
        let sent = sent(&town.us.k);
        assert_eq!(ask(&mut us), Ok(false), "{wrong:?}");
        sent
    });
}

// ---- The keys ---------------------------------------------------------------

const DIGEST: [u8; PREHASH_LEN] = [0x5a; PREHASH_LEN];

fn is_good(name: &str, signature: &[u8]) -> bool {
    let signature = aspis_crypto::composite::CompositeSignature::from_bytes(signature);
    let key = public(name);
    signature.is_ok_and(|s| key.verify_prehashed(&DIGEST, b"", &s).is_ok())
}

#[test]
fn the_key_service_says_what_there_is() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let until = || town.within(10);
    assert_eq!(us.is_restored(), Ok(false));
    let key = us.token_key(until()).unwrap();
    assert_eq!(key, public(TOKEN_KEY).to_bytes());
    assert!(is_good(TOKEN_KEY, &us.sign(&DIGEST, until()).unwrap()));
    town.keys.c.locked.set(true);
    assert_eq!(us.is_restored(), Ok(true));
    assert_eq!(us.sign(&DIGEST, until()), Err(NotSigned::Locked));
    // Nobody replaces a key that is locked.
    assert_eq!(us.replace_key(&key, until()), Err(NotReplaced::NoAnswer));
    town.keys.c.locked.set(false);
    // It doesn't know yet which node this is.
    town.keys.c.node.set(None);
    assert_eq!(us.is_restored(), Err(NoAnswer));
}

/// Each of the reads, and a signature.
#[test]
fn the_key_services_answers_may_get_lost() {
    for which in 0..3 {
        each(1, |wrong| {
            let town = Town::without_tree();
            let mut us = town.outside();
            if matches!(wrong, Wrong::Restart(..)) {
                // On sessions that are there.
                us.token_key(town.within(10)).unwrap();
                us.is_restored().unwrap();
            }
            let ask = |us: &mut Us, until: Time| match which {
                0 => us.is_restored().map(|is| assert!(!is)).is_ok(),
                1 => us
                    .token_key(until)
                    .map(|key| assert_eq!(key, public(TOKEN_KEY).to_bytes()))
                    .is_ok(),
                _ => match us.sign(&DIGEST, until) {
                    Ok(signature) => {
                        assert!(is_good(TOKEN_KEY, &signature));
                        true
                    }
                    Err(why) => {
                        assert_eq!(why, NotSigned::NoAnswer, "{wrong:?}");
                        false
                    }
                },
            };
            let keys = town.keys.clone();
            wrong.arm(&town.us.k, move || keys.restart());
            let until = town.within(10);
            ask(&mut us, until);
            assert!(town.now() <= until, "{wrong:?}");
            let sent = sent(&town.us.k);
            assert!(ask(&mut us, town.within(10)), "{wrong:?}");
            sent
        });
    }
}

#[test]
fn a_key_is_replaced_by_its_public_half() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let until = || town.within(10);
    let (old, new) = (
        public(TOKEN_KEY).to_bytes(),
        public(NEXT_TOKEN_KEY).to_bytes(),
    );
    town.keys.c.has_spare.set(false);
    assert_eq!(us.replace_key(&old, until()), Err(NotReplaced::NoSpare));
    assert_eq!(town.keys.c.key.get(), 0);
    town.keys.c.has_spare.set(true);
    assert_eq!(us.replace_key(&old, until()).unwrap(), new);
    // It is gone already, so nothing changes.
    town.keys.asked();
    assert_eq!(us.replace_key(&old, until()).unwrap(), new);
    assert!(!town.keys.asked().contains(&"replace"));
    assert_eq!(town.keys.c.key.get(), 1);
    // Every call goes to the new one.
    assert_eq!(us.token_key(until()).unwrap(), new);
    assert!(is_good(NEXT_TOKEN_KEY, &us.sign(&DIGEST, until()).unwrap()));
    // The service couldn't finish, whether it was done or not.
    for done in [true, false] {
        let (key, now) = (town.keys.c.public(), town.keys.c.key.get());
        town.keys.c.breaks.set(Some(done));
        assert_eq!(us.replace_key(&key, until()), Err(NotReplaced::NoAnswer));
        assert_eq!(town.keys.c.key.get(), now + usize::from(done));
        assert_ne!(us.replace_key(&key, until()).unwrap(), key);
        assert_eq!(town.keys.c.key.get(), now + 1);
    }
}

#[test]
fn a_lost_answer_never_costs_a_second_key() {
    let old = public(TOKEN_KEY).to_bytes();
    let new = public(NEXT_TOKEN_KEY).to_bytes();
    each(4, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let keys = town.keys.clone();
        wrong.arm(&town.us.k, move || keys.restart());
        let done = us.replace_key(&old, town.within(10));
        let sent = sent(&town.us.k);
        match done {
            Ok(key) => assert_eq!(key, new, "{wrong:?}"),
            Err(why) => assert_eq!(why, NotReplaced::NoAnswer, "{wrong:?}"),
        }
        assert!(town.keys.c.key.get() <= 1, "{wrong:?}");
        // As often as anybody asks, and in the provider's next run too.
        assert_eq!(us.replace_key(&old, town.within(10)).unwrap(), new);
        let mut us = town.outside();
        assert_eq!(us.replace_key(&old, town.within(10)).unwrap(), new);
        assert_eq!(town.keys.c.key.get(), 1, "{wrong:?}");
        sent
    });
}

// ---- The object -------------------------------------------------------------

/// Three slots in two pages, each full of this octet.
fn writes(octet: u8) -> Vec<Write> {
    let write = |slot| Write {
        slot,
        octets: Zeroizing::new(vec![octet; SLOT]),
    };
    [3, 0, 17].map(write).into()
}

/// What the object is after them.
fn with(mut object: Vec<u8>, writes: &[Write]) -> Vec<u8> {
    for write in writes {
        object[write.slot * SLOT..][..SLOT].copy_from_slice(&write.octets);
    }
    object
}

fn whole(us: &mut Us) -> Result<Vec<u8>, NoAnswer> {
    us.read(0, SLOTS).map(|octets| octets.to_vec())
}

#[test]
fn slots_are_read_and_committed() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let first = town.store.object();
    assert_eq!(whole(&mut us).unwrap(), first);
    for (from, count) in [(0, 1), (7, 2), (5, 40), (SLOTS - 1, 1), (3, 0)] {
        let octets = us.read(from, count).unwrap();
        assert_eq!(octets[..], first[from * SLOT..][..count * SLOT]);
    }
    for (from, count) in [(SLOTS, 1), (1, SLOTS), (usize::MAX, 2)] {
        assert!(us.read(from, count).is_err());
    }
    let set = writes(0xaa);
    us.commit(&set).unwrap();
    let now = with(first, &set);
    assert_eq!(town.store.object(), now, "it is on the disk");
    assert_eq!(whole(&mut us).unwrap(), now);
    // The last slot is in a page that isn't whole.
    let last = Write {
        slot: SLOTS - 1,
        octets: Zeroizing::new(vec![1; SLOT]),
    };
    us.commit(&[last]).unwrap();
    assert_eq!(town.store.object()[(SLOTS - 1) * SLOT..], [1; SLOT]);
    // No slot, or one with too few octets.
    let now = town.store.object();
    for (slot, len) in [(SLOTS, SLOT), (0, SLOT - 1)] {
        let octets = Zeroizing::new(vec![2; len]);
        assert_eq!(us.commit(&[Write { slot, octets }]), Err(NoAnswer));
    }
    us.commit(&[]).unwrap();
    assert_eq!(town.store.object(), now);
}

#[test]
fn a_commit_that_fails_leaves_all_or_nothing() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let mut now = town.store.object();
    let c = town.store.c.clone();
    // Nothing is made of these, and the next read says so.
    let fails: [&dyn Fn(bool); 5] = [
        &|on| c.offline.set(on),
        &|on| c.damaged.set(on.then_some(2)),
        &|on| town.refuses.set(on),
        &|on| c.unfinished.set(if on { 1_000 } else { 0 }),
        &|on| c.breaks.set(on.then_some(false)),
    ];
    for (n, fail) in fails.iter().enumerate() {
        fail(true);
        assert_eq!(us.commit(&writes(n as u8)), Err(NoAnswer), "{n}");
        fail(false);
        assert_eq!(whole(&mut us).unwrap(), now, "{n}");
        assert_eq!(town.store.object(), now, "{n}");
    }
    // This one was made.
    c.breaks.set(Some(true));
    let set = writes(0x77);
    assert_eq!(us.commit(&set), Err(NoAnswer));
    now = with(now, &set);
    assert_eq!(whole(&mut us).unwrap(), now);
    // One that couldn't write everything back at once goes on.
    c.unfinished.set(3);
    let set = writes(0x78);
    us.commit(&set).unwrap();
    assert_eq!(town.store.object(), with(now, &set));
    // A page that can't be read isn't touched.
    c.damaged.set(Some(0));
    assert!(us.read(0, 1).is_err());
    assert!(us.read(8, 8).is_ok());
}

#[test]
fn a_commit_is_whole_whatever_gets_lost() {
    let mut met = BTreeSet::new();
    each(8, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let before = town.store.object();
        let set = writes(0xbb);
        let after = with(before.clone(), &set);
        let store = town.store.clone();
        wrong.arm(&town.us.k, move || store.restart());
        let done = us.commit(&set);
        let sent = sent(&town.us.k);
        let there = town.store.object();
        assert!(there == before || there == after, "{wrong:?}: a part of it");
        if done.is_ok() {
            assert_eq!(there, after, "{wrong:?}: said to be done");
        }
        met.insert((done.is_ok(), there == after));
        // What is read is what is on the disk, also in the next run.
        assert_eq!(whole(&mut us).unwrap(), there, "{wrong:?}");
        assert_eq!(town.store.object(), there, "{wrong:?}: a read changed it");
        us.commit(&writes(0xcc)).unwrap();
        drop(us);
        let mut us = town.outside();
        assert_eq!(whole(&mut us).unwrap(), town.store.object());
        assert_eq!(town.us.k.mappings(), 2, "the provider's two buffers");
        sent
    });
    let all = [(true, true), (false, true), (false, false)];
    assert_eq!(met, BTreeSet::from(all));
}

/// The provider ended in the middle. Its next run doesn't take what was left in
/// the memory for what is stored.
#[test]
fn what_a_run_left_behind_isnt_committed_by_the_next() {
    each(4, |wrong| {
        let town = Town::without_tree();
        let before = town.store.object();
        let mut us = town.outside();
        let store = town.store.clone();
        wrong.arm(&town.us.k, move || store.restart());
        town.store.c.breaks.set(Some(false));
        assert_eq!(us.commit(&writes(0xdd)), Err(NoAnswer), "{wrong:?}");
        let sent = sent(&town.us.k);
        town.store.c.breaks.set(None);
        drop(us);
        let there = town.store.object();
        let mut us = town.outside();
        assert_eq!(whole(&mut us).unwrap(), there, "{wrong:?}");
        let one = Write {
            slot: 40,
            octets: Zeroizing::new(vec![3; SLOT]),
        };
        us.commit(std::slice::from_ref(&one)).unwrap();
        assert_eq!(town.store.object(), with(there, &[one]), "{wrong:?}");
        assert!(
            wrong.never_came() || town.store.object()[..SLOT] != [0xdd; SLOT] || before[0] == 0
        );
        sent
    });
}

#[test]
fn reads_come_again_whatever_gets_lost() {
    each(6, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let store = town.store.clone();
        wrong.arm(&town.us.k, move || store.restart());
        let object = town.store.object();
        if let Ok(octets) = us.read(3, 20) {
            assert_eq!(octets[..], object[3 * SLOT..23 * SLOT], "{wrong:?}");
        }
        let sent = sent(&town.us.k);
        assert_eq!(whole(&mut us).unwrap(), object, "{wrong:?}");
        sent
    });
}

/// A node that gave up its identity keeps the object that it has.
#[test]
fn the_object_is_under_the_last_authority_too() {
    let town = Town::without_tree();
    town.keys.c.former.set(Some(authority()));
    town.keys.c.node.set(Some(Uuid::v8_from_hash(&[1; 16])));
    let mut us = town.outside();
    let set = writes(5);
    us.commit(&set).unwrap();
    assert_eq!(town.store.object()[..SLOT], [5; SLOT]);
    // The disk has another node's.
    let town = Town::without_tree();
    town.keys.c.node.set(Some(Uuid::v8_from_hash(&[1; 16])));
    assert!(town.outside().read(0, 1).is_err());
    // Nobody knows yet which node this is, and then somebody does.
    let town = Town::without_tree();
    town.keys.c.node.set(None);
    let mut us = town.outside();
    assert!(us.read(0, 1).is_err());
    town.keys.c.node.set(Some(authority()));
    assert!(us.read(0, 1).is_ok());
    assert_eq!(well_known::provider_state(authority()), Some(town.state()));
}

// ---- Time -------------------------------------------------------------------

#[test]
fn a_date_and_a_clock_are_there_or_not() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let before = us.now();
    town.node.pass(2_500);
    assert_eq!(us.now().since(before), 2_500_000_000);
    assert_eq!(us.date(), Some(town.date()));
    let clock = us.clock().unwrap();
    let time = Some(Date {
        seconds: town.date(),
        nanos: 0,
    });
    let at = town.node.now();
    assert_eq!(clock, Clock { time, at });
    town.clock.c.date.set(None);
    assert_eq!(us.date(), None);
    // `at` is there also without a clock.
    town.clock.c.hardware.set(None);
    let clock = us.clock().unwrap();
    assert_eq!((clock.time, clock.at), (None, at));
}

const SAID: Date = Date {
    seconds: DATE + 9_000,
    nanos: 7,
};

#[test]
fn a_date_that_somebody_says_is_passed_on() {
    let town = Town::without_tree();
    let mut us = town.outside();
    for (n, back) in [(0, false), (1, true)] {
        assert_eq!(us.confirm(SAID, 40 + n, back, town.within(9)), Ok(()));
        let all = town.clock.c.confirms.borrow();
        assert_eq!(all[n as usize], (DATE + 9_000, 7, 40 + n, back));
    }
    let of = |seconds| Date { seconds, nanos: 0 };
    for (no, means) in [
        (No::BeforeBuild(5), NotConfirmed::BeforeBuild(of(5))),
        (No::BeforeFloor(6), NotConfirmed::BeforeFloor(of(6))),
        (No::BadMoment, NotConfirmed::Moved),
        (No::ClockMoved, NotConfirmed::Moved),
        (No::Loading, NotConfirmed::NotNow),
    ] {
        town.clock.c.refuses.set(Some(no));
        assert_eq!(us.confirm(SAID, 1, false, town.within(9)), Err(means));
    }
    assert_eq!(town.clock.c.confirms.borrow().len(), 2);
}

#[test]
fn a_date_is_said_once_whatever_gets_lost() {
    let mut met = BTreeSet::new();
    each(1, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        if matches!(wrong, Wrong::Restart(..)) {
            us.clock().unwrap();
        }
        let clock = town.clock.clone();
        wrong.arm(&town.us.k, move || clock.restart());
        let done = us.confirm(SAID, 1, true, town.within(10));
        let sent = sent(&town.us.k);
        let said = town.clock.c.confirms.borrow().len();
        match done {
            Ok(()) => assert_eq!(said, 1, "{wrong:?}"),
            Err(NotConfirmed::NotNow) => assert_eq!(said, 0, "{wrong:?}"),
            Err(NotConfirmed::Unknown) => assert!(said <= 1, "{wrong:?}"),
            Err(e) => panic!("{wrong:?}: {e:?}"),
        }
        met.insert((done.is_ok(), said));
        assert_eq!(us.confirm(SAID, 1, false, town.within(10)), Ok(()));
        sent
    });
    assert_eq!(met, BTreeSet::from([(true, 1), (false, 0), (false, 1)]));
}

#[test]
fn a_date_and_a_clock_come_again() {
    for is_date in [true, false] {
        each(1, |wrong| {
            let town = Town::without_tree();
            let mut us = town.outside();
            let ask = |us: &mut Us| match is_date {
                true => us.date().map(|date| assert_eq!(date, town.date())),
                false => us.clock().ok().map(|clock| {
                    assert!(clock.time.is_some());
                }),
            };
            if matches!(wrong, Wrong::Restart(..)) {
                ask(&mut us).unwrap();
            }
            let clock = town.clock.clone();
            wrong.arm(&town.us.k, move || clock.restart());
            ask(&mut us);
            let sent = sent(&town.us.k);
            assert!(ask(&mut us).is_some(), "{wrong:?}");
            sent
        });
    }
}

// ---- Entropy, and numbers -----------------------------------------------------

#[test]
fn random_octets_come_from_the_entropy_service_or_not_at_all() {
    each(1, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let entropy = town.entropy.clone();
        let k = town.entropy.client.k.clone();
        wrong.arm(&k, move || entropy.starts_again());
        let mut octets = [0; 32];
        let done = us.random(&mut octets);
        let sent = sent(&k);
        assert_eq!(done.is_err(), octets == [0; 32], "{wrong:?}");
        let mut more = [0; 32];
        assert_eq!(us.random(&mut more), Ok(()), "{wrong:?}");
        assert_ne!(more, octets, "{wrong:?}");
        assert_ne!(more, [0; 32]);
        sent
    });
}

#[test]
fn an_id_is_never_given_twice() {
    // More than are taken at once, over two runs.
    let town = Town::without_tree();
    let mut all = BTreeSet::new();
    for _ in 0..2 {
        let mut us = town.outside();
        for _ in 0..NUMBERS + 3 {
            let id = us.new_id(Class::PRINCIPAL).unwrap();
            assert_eq!(
                (id.authority(), id.class()),
                (authority(), Class::PRINCIPAL)
            );
            assert!(all.insert(id.sequence()), "{id}");
        }
    }
    // Each was stored before anybody had it.
    let last = town.store.c.counters.borrow()[&authority().octets()];
    assert!(all.iter().all(|number| *number <= last));

    each(1, |wrong| {
        let town = Town::without_tree();
        let mut us = town.outside();
        let store = town.store.clone();
        wrong.arm(&town.us.k, move || store.restart());
        let mut all = BTreeSet::new();
        for _ in 0..3 {
            if let Ok(id) = us.new_id(Class::PRINCIPAL) {
                assert!(all.insert(id.sequence()), "{wrong:?}");
            }
        }
        let sent = sent(&town.us.k);
        // The session for numbers can't be bound again. The next run has
        // another.
        drop(us);
        if matches!(wrong, Wrong::Restart(..)) {
            town.numbers_again();
        }
        let mut us = town.outside();
        for _ in 0..3 {
            let id = us.new_id(Class::GROUP).unwrap();
            assert!(all.insert(id.sequence()), "{wrong:?}: {id}");
        }
        sent
    });
}

#[test]
fn an_id_is_under_the_authority_that_the_node_has_now() {
    let town = Town::without_tree();
    let mut us = town.outside();
    assert_eq!(us.new_id(Class::GROUP).unwrap().authority(), authority());
    // It gave that up. Its counter begins anew.
    let next = Uuid::v8_from_hash(&[4; 16]);
    town.keys.c.former.set(Some(authority()));
    town.keys.c.node.set(Some(next));
    assert!(us.new_id(Class::GROUP).is_err(), "it has no counter");
    let last = ObjectId::FIRST_MINTED - 1;
    let counters = &town.store.c.counters;
    counters.borrow_mut().insert(next.octets(), last);
    let id = us.new_id(Class::GROUP).unwrap();
    assert_eq!((id.authority(), id.sequence()), (next, last + 1));
}

#[test]
fn a_note_goes_to_the_log() {
    let town = Town::without_tree();
    let mut us = town.outside();
    let ((), took) = timed(&town, || us.note(Note::NewKey));
    assert_eq!(took, 0);
    assert_eq!(*town.notes.borrow(), [Note::NewKey]);
}

// ---- Limits -------------------------------------------------------------------

/// A server that doesn't answer costs the time that the call has, whether there
/// is a session or not.
#[test]
fn no_call_takes_longer_than_it_may() {
    type Row = (&'static str, u64, fn(&Town), fn(&Town, &mut Us) -> bool);
    let rows: [Row; 13] = [
        (
            "read",
            LIMIT,
            |t| t.store.stop(),
            |_, us| us.read(0, 9).is_ok(),
        ),
        (
            "commit",
            LIMIT,
            |t| t.store.stop(),
            |_, us| us.commit(&writes(1)).is_ok(),
        ),
        (
            "new_id",
            LIMIT,
            |t| t.store.stop(),
            |_, us| us.new_id(Class::GROUP).is_ok(),
        ),
        (
            "new_id, keys",
            LIMIT,
            |t| t.keys.stop(),
            |_, us| us.new_id(Class::GROUP).is_ok(),
        ),
        (
            "is_restored",
            LIMIT,
            |t| t.keys.stop(),
            |_, us| us.is_restored().is_ok(),
        ),
        (
            "token_key",
            3 * SECOND,
            |t| t.keys.stop(),
            |t, us| us.token_key(t.within(3)).is_ok(),
        ),
        (
            "sign",
            3 * SECOND,
            |t| t.keys.stop(),
            |t, us| us.sign(&DIGEST, t.within(3)).is_ok(),
        ),
        (
            "replace_key",
            3 * SECOND,
            |t| t.keys.stop(),
            |t, us| {
                let old = public(TOKEN_KEY).to_bytes();
                us.replace_key(&old, t.within(3)).is_ok()
            },
        ),
        (
            "date",
            SECOND,
            |t| t.clock.stop(),
            |_, us| us.date().is_some(),
        ),
        (
            "clock",
            LIMIT,
            |t| t.clock.stop(),
            |_, us| us.clock().is_ok(),
        ),
        (
            "confirm",
            3 * SECOND,
            |t| t.clock.stop(),
            |t, us| us.confirm(SAID, 1, false, t.within(3)).is_ok(),
        ),
        (
            "random",
            RANDOM,
            |t| t.entropy.stops(),
            |_, us| {
                // More than what the generator has left.
                us.random(&mut [0; 4_096]).is_ok()
            },
        ),
        (
            "may",
            9 * SECOND,
            |t| t.pdp.stop(),
            |t, us| {
                let question = Question {
                    who: ada(),
                    action: actions::ME,
                    min_epoch: 1,
                };
                us.may(&question, t.within(9)).is_ok()
            },
        ),
    ];
    for (name, limit, stops, call) in rows {
        for used in [false, true] {
            if name == "random" && used {
                // A generator with a seed asks nobody for minutes.
                continue;
            }
            let town = Town::without_tree();
            let mut us = town.outside();
            if used {
                assert!(call(&town, &mut us), "{name}");
            }
            stops(&town);
            let (done, took) = timed(&town, || call(&town, &mut us));
            // IDs come from a block that was taken before.
            let has_more = used && name == "new_id";
            assert_eq!(done, has_more, "{name}, {used}");
            assert!(took <= limit, "{name}, {used}: {took}");
        }
    }
}

/// The token key's path, which the provider writes and nobody else.
#[test]
fn the_registry_may_not_change_the_token_key() {
    let town = Town::new();
    let mut registry = common::desk::registry(&town);
    let slot = TokenSlot::new(2).unwrap();
    let (_, record) = token_key(2, NEXT_TOKEN_KEY);
    assert_eq!(registry(Key::TokenKey(slot).path(), record), 0);
}
