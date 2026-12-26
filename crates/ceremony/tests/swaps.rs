// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another disk is in the place of the ceremony's, from any call of a run on.
//! **What the other one has stays as it is:** it may be the only root key of
//! another realm. And no realm is founded whose root key is on two disks.
//!
//! A disk's driver says that the disk was taken out (`Drive`). The tests also
//! have one that doesn't. Then the run can only look before it writes, and a
//! disk that comes between the look and the write loses.

mod common;
mod node;

use aspis_ceremony::{
    disk::{Area, SECTOR},
    hand_over::{KeyName, PrivateKey},
    questions::Stop as NoPlan,
    run::{End, Known, Step, Stop},
    world::SECOND,
};
use node::{
    Bound, Call, Fate, HOUR, Node, Outcome, Usb,
    person::Person,
    watch::{has_root_key, is_whole, realm, says_the_truth},
};

fn new() -> Node {
    let mut node = Node::new(7);
    node.search = 5 * SECOND;
    node
}

/// A new node whose person has answered everything.
fn ready() -> (Node, Person) {
    let mut node = new();
    let mut person = Person::new();
    person.prepare(&mut node);
    node.idle(node.now() + 60 * SECOND, |_| false);
    (node, person)
}

/// The same, whose person has said when the clock was wrong. Such an answer is
/// taken off the disk before it is used.
fn ready_for_one_use() -> (Node, Person) {
    let mut node = new();
    node.run();
    let now = node.now();
    let wrong = node.time.borrow().truth(now + HOUR as u64 * SECOND);
    let confirmed = node.time.borrow_mut().confirm(wrong, now, false, now);
    confirmed.unwrap();
    node.idle(now + 60 * SECOND, |_| false);
    let mut person = Person::new();
    person.looks_at_the_clock = true;
    person.is_there = false;
    person.prepare(&mut node);
    (node, person)
}

/// The disk of another realm.
fn other() -> Usb {
    let mut node = Node::new(8);
    node.search = 5 * SECOND;
    let mut person = Person::called("other.test");
    // Each founding has a key of its own.
    person.key = Some(*b"TEST key of another, no secret!!");
    let end = person.attend(&mut node);
    assert!(matches!(end, End::Founded { .. }), "{end}");
    node.usb.clone()
}

/// Everything on a disk but the results, which are public and are written
/// again.
fn kept(usb: &Usb) -> &[u8] {
    &usb.written[..Area::Results.first() as usize * SECTOR]
}

/// Another disk comes before each of the first calls of a run.
fn at_every_call(make: impl Fn() -> (Node, Person), other: &Usb, noticed: bool, upto: Call) {
    let calls = {
        let (mut node, _) = make();
        let end = node.run().end();
        assert!(matches!(end, End::Founded { .. }), "{end}");
        node.calls.clone()
    };
    let is_empty = kept(other).iter().all(|octet| *octet == 0);
    let last = calls.iter().rposition(|call| *call == upto).unwrap();
    let mut stops = 0;
    let mut bound = Bound::new(1_000, 120);
    for (n, call) in calls.iter().enumerate().take(last + 1) {
        bound.step();
        let (mut node, mut person) = make();
        let disk = other.clone();
        node.before = Box::new(move |node, i, _| {
            if i == n {
                node.swap_disk(&disk, noticed);
            }
        });
        node.watch.is_root_elsewhere = true;
        let outcome = node.run();
        assert_eq!(node.calls[n], *call, "the runs are alike");
        says_the_truth(&node, &outcome);
        let what = format!("{n}, {call:?}: {outcome:?}\n{}", node.told());

        // It came between the look and the write, and nobody noticed.
        let is_lost = !noticed && matches!(call, Call::Write(first) if *first < 256);
        if !is_empty && !is_lost {
            assert!(kept(&node.usb) == kept(other), "{what}");
        }
        let out = node.taken_out.take().unwrap();
        let there = realm(&node);
        let is_out = there.is_some_and(|realm| has_root_key(&node, &out, &realm));
        let is_in = there.is_some_and(|realm| has_root_key(&node, &node.usb, &realm));
        assert_eq!(is_out ^ is_in, there.is_some(), "{what}");
        stops += usize::from(there.is_none());

        // The person finds the right disk.
        if !is_in {
            node.usb = out;
        }
        node.watch.is_root_elsewhere = false;
        node.boot();
        let end = person.attend(&mut node);
        let (End::Founded { realm, .. } | End::Stands { realm, .. }) = end else {
            panic!("{end}\n{}", node.told());
        };
        assert!(there.is_none_or(|there| there == realm));
        is_whole(&mut node, &realm);
    }
    println!("{stops} of {} runs stopped", last + 1);
    assert!(stops > 0);
}

#[test]
fn another_realms_disk_at_every_call() {
    let other = other();
    for noticed in [true, false] {
        at_every_call(ready, &other, noticed, Call::Flush);
    }
}

#[test]
fn an_empty_disk_at_every_call() {
    for noticed in [true, false] {
        at_every_call(ready, &Usb::new(), noticed, Call::Flush);
    }
}

/// The time that is good for one use is taken off its own disk, and off no
/// other.
#[test]
fn another_disk_while_the_time_is_confirmed() {
    let other = other();
    for noticed in [true, false] {
        at_every_call(ready_for_one_use, &other, noticed, Call::Confirm);
    }
}

/// A yes to question 7 is for the root key that it showed, and not for an empty
/// disk either.
#[test]
fn a_yes_is_for_one_disk() {
    let other = other();
    let empty = Usb::new();
    for (disk, noticed) in [
        (&other, true),
        (&other, false),
        (&empty, true),
        (&empty, false),
    ] {
        let (mut node, mut person) = ready();
        node.fates = Box::new(|_, call| match call {
            Call::Found => Fate::Crash {
                done: false,
                power: true,
            },
            _ => Fate::Well,
        });
        node.run();
        person.asked.clear();
        person.prepare(&mut node);
        assert!(person.asked.contains(&7));
        let disk = disk.clone();
        let before = kept(&disk).to_vec();
        node.before = Box::new(move |node, _, call| {
            if call == Call::Seal && node.taken_out.is_none() {
                node.swap_disk(&disk, noticed);
            }
        });
        let end = node.run().end();
        let End::Stopped {
            step: Step::Save,
            why: Stop::OtherDisk,
            realm: Known::NotMade,
        } = end
        else {
            panic!("{end}");
        };
        assert!(node.logged("Another one may be in its place"));
        assert!(kept(&node.usb) == before);
    }
}

/// Somebody writes other octets to an area while a run goes on.
fn puts(node: &mut Node, area: Area, octets: &[u8]) {
    let from = area.first() as usize * SECTOR;
    node.usb.written[from..][..octets.len()].copy_from_slice(octets);
    node.usb.durable[from..][..octets.len()].copy_from_slice(octets);
}

/// All of an area's sectors.
fn area_of(usb: &Usb, area: Area) -> Vec<u8> {
    let from = area.first() as usize * SECTOR;
    usb.written[from..][..area.sectors() as usize * SECTOR].to_vec()
}

/// The root key's file or the hand-over is replaced just before each call by
/// one that is whole, of another founding for the same person. **There is no
/// realm then,** as long as it comes before the last look, right before the
/// commit.
#[test]
fn another_record_at_every_call() {
    let other = {
        let mut node = Node::new(8);
        node.search = 5 * SECOND;
        // Its root key is another one of the test keys.
        node.idle(20 * SECOND, |_| false);
        node.become_a_copy();
        let end = Person::new().attend(&mut node);
        assert!(matches!(end, End::Founded { .. }), "{end}");
        node.usb.clone()
    };
    let calls = {
        let (mut node, _) = ready();
        node.run();
        node.calls.clone()
    };
    let found = calls.iter().position(|call| *call == Call::Found).unwrap();
    let mut bound = Bound::new(1_000, 120);
    for area in [Area::RootFile, Area::HandOver] {
        let octets = area_of(&other, area);
        let mut stops = 0;
        // Nothing but the commit comes after the two last looks.
        let is_look = |call: &Call| *call == Call::Read(area.first());
        let last_look = calls[..found].iter().rposition(is_look).unwrap();
        assert!(last_look + 2 >= found);
        for (n, call) in calls.iter().enumerate().take(last_look + 1) {
            bound.step();
            let (mut node, mut person) = ready();
            let new = octets.clone();
            node.watch.is_disk_changed = true;
            node.before = Box::new(move |node, i, _| {
                if i == n {
                    puts(node, area, &new);
                }
            });
            let outcome = node.run();
            says_the_truth(&node, &outcome);
            // The run has written over it, or there is no realm. What must
            // hold of a realm was looked at after the run.
            if let Outcome::Over(End::Founded { .. }) = outcome {
                assert!(area_of(&node.usb, area) != octets, "{n}, {call:?}");
                continue;
            }
            assert_eq!(realm(&node), None, "{n}, {call:?}");
            stops += 1;
            node.watch.is_disk_changed = false;
            node.boot();
            let end = person.attend(&mut node);
            let End::Founded { realm, .. } = end else {
                panic!("{end}\n{}", node.told());
            };
            is_whole(&mut node, &realm);
        }
        println!("{area:?}: {stops} of {} runs stopped", last_look + 1);
        assert!(stops > 60);
    }
}

/// Somebody replaces the public key among the answers just before each call.
/// The run reads the answers once, and what it reads half before and half after
/// the change is no answer. **The log always names the key that the
/// secrets are encrypted to,** so whoever asked the person sees another one.
#[test]
fn another_public_key_at_every_call() {
    let own = Person::new().key.unwrap();
    let theirs = *b"TEST key of another, no secret!!";
    let name = |key: &[u8; 32]| {
        let key = PrivateKey::from_bytes(key).unwrap();
        KeyName::of(&key.public_key()).to_string()
    };
    let (own_name, their_name) = (name(&own), name(&theirs));
    let count = {
        let (mut node, _) = ready();
        node.run();
        let is_done = |call: &Call| *call == Call::Found;
        node.calls.iter().position(is_done).unwrap()
    };
    let (mut seen, mut torn) = ([0; 2], 0);
    let mut bound = Bound::new(500, 60);
    for n in 0..count {
        bound.step();
        let (mut node, mut person) = ready();
        person.key = Some(theirs);
        node.before = Box::new(move |node, i, _| {
            if i == n {
                // What the run has written and not flushed stays.
                let written = node.usb.written.clone();
                person.write(node);
                let answers = area_of(&node.usb, Area::Answers);
                node.usb.written = written;
                puts(node, Area::Answers, &answers);
            }
        });
        let realm = match node.run().end() {
            End::Founded { realm, .. } => realm,
            End::Stopped {
                step: Step::Look,
                why: Stop::Answers(_),
                realm: Known::NotMade,
            } => {
                torn += 1;
                continue;
            }
            end => panic!("{end}\n{}", node.told()),
        };
        node.watch.private_keys = [theirs].into();
        let is_theirs = has_root_key(&node, &node.usb, &realm);
        node.watch.private_keys = [own].into();
        assert_ne!(is_theirs, has_root_key(&node, &node.usb, &realm));
        seen[usize::from(is_theirs)] += 1;
        let line = |name: &str| node.logged(&format!("are encrypted to the key {name}"));
        assert_eq!(
            (line(&own_name), line(&their_name)),
            (!is_theirs, is_theirs)
        );
    }
    assert!(seen.iter().all(|times| *times > 0), "{seen:?}");
    assert!(torn <= 3, "{torn} reads of one record");
}

/// Without a public key, or with one that nothing can be encrypted to, there is
/// no realm. The first is found before anything is done.
#[test]
fn a_public_key_that_is_none() {
    let mut weak = {
        let key = PrivateKey::from_bytes(&Person::new().key.unwrap()).unwrap();
        key.public_key().to_bytes()
    };
    // X25519's half is the last 32 octets.
    let at = weak.len() - 32;
    weak[at..].fill(0);
    for (public, step, why) in [
        (None, Step::Ask, Stop::Questions(NoPlan::HandOver(false))),
        (Some(weak), Step::Save, Stop::HandOver),
    ] {
        let (mut node, mut person) = ready();
        let before = node.usb.written.clone();
        (person.key, person.public) = (None, public);
        person.write(&mut node);
        let end = node.run().end();
        let want = End::Stopped {
            step,
            why,
            realm: Known::NotMade,
        };
        assert_eq!(end, want, "{}", node.told());
        if step == Step::Ask {
            assert!(!node.calls.iter().any(|call| call.changes()));
        }
        let from = Area::RootFile.first() as usize * SECTOR;
        assert!(
            node.usb.written[from..] == before[from..],
            "something is saved"
        );
        node.boot();
        (person.key, person.public) = (Person::new().key, None);
        person.write(&mut node);
        let end = person.attend(&mut node);
        assert!(matches!(end, End::Founded { .. }), "{end}");
    }
}

/// A disk that says that it has written, and hasn't, or that gives back
/// something else: the run writes no more to it.
#[test]
fn a_disk_that_loses_what_it_is_given() {
    type Change = fn(&mut [u8], &[u8]);
    let cases: [Change; 2] = [
        |now, before| now.copy_from_slice(before),
        |now, _| now[Area::RootFile.first() as usize * SECTOR + 600] ^= 1,
    ];
    for change in cases {
        let (mut node, _) = ready();
        let before = node.usb.written.clone();
        node.before = Box::new(move |node, _, call| {
            if call == Call::Flush {
                change(&mut node.usb.written, &before);
            }
        });
        let end = node.run().end();
        assert!(
            matches!(
                end,
                End::Stopped {
                    step: Step::Save,
                    why: Stop::OtherDisk,
                    realm: Known::NotMade
                }
            ),
            "{end}"
        );
        assert!(node.logged("belongs to no realm"));
        let flushes = node.calls.iter().filter(|call| **call == Call::Flush);
        assert_eq!(flushes.count(), 1);
    }
}

/// A disk that never answers a write: 3 tries, and no realm.
#[test]
fn a_disk_that_takes_no_root_key() {
    for done in [false, true] {
        let (mut node, _) = ready();
        node.fates = Box::new(move |_, call| match call {
            Call::Write(first) if first >= Area::RootFile.first() => Fate::Lost { done },
            _ => Fate::Well,
        });
        let end = node.run().end();
        assert!(
            matches!(
                end,
                End::Stopped {
                    step: Step::Save,
                    why: Stop::NotKept,
                    realm: Known::NotMade
                }
            ),
            "{end}"
        );
        let seals = node.calls.iter().filter(|call| **call == Call::Seal);
        assert_eq!(seals.count(), 3);
    }
}
