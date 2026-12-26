// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service, as this service asks it.

mod common;

use aspis_authz::world::{Identity, KeyService, NoKey};
use aspis_object_id::Uuid;
use aspis_session::{Kernel, testing::Fault};
use common::keys::World;

fn uuid(n: u8) -> Uuid {
    Uuid::v8_from_hash(&[n; 16])
}

/// All of it arrives as the key service said it, and most of all the one word
/// without which a restored volume would look like a new one.
#[test]
fn the_node_is_who_the_key_service_says() {
    let w = World::new();
    let mut keys = w.keys();
    assert_eq!(keys.identity(w.until()), Err(NoKey), "it doesn't know yet");
    for lost_slot in [false, true] {
        for former in [None, Some(uuid(3))] {
            for incarnation in [1, 7] {
                let said = Identity {
                    node: uuid(9),
                    former,
                    incarnation,
                    lost_slot,
                };
                w.c.identity.set(Some(said));
                assert_eq!(keys.identity(w.until()), Ok(said));
            }
        }
    }
    let lost = w.c.identity.get().unwrap();
    assert!(!lost.is_first());
    drop(keys);
    w.check();
}

#[test]
fn the_key_signs_and_shows_its_public_half() {
    let w = World::new();
    w.c.key.set(Some(0x51));
    let mut keys = w.keys();
    let digest = [0x0f; 64];
    let signature = keys.sign(&digest, w.until()).unwrap();
    assert!(signature.iter().all(|b| *b == 0x51 ^ 0x0f));
    let public = keys.public_key(w.until()).unwrap();
    assert!(public.iter().all(|b| *b == 0x51));
    // An answer that isn't as long as it must be is none.
    w.c.short.set(1);
    assert_eq!(keys.sign(&digest, w.until()), Err(NoKey));
    assert_eq!(keys.public_key(w.until()), Err(NoKey));
    drop(keys);
    w.check();
}

/// The session of a key that is gone gives way to one of the key that is
/// there, once in a call.
#[test]
fn a_new_key_is_found() {
    let w = World::new();
    let mut keys = w.keys();
    assert_eq!(keys.public_key(w.until()), Err(NoKey));
    assert_eq!(w.asked().len(), 1);
    w.c.key.set(Some(1));
    assert_eq!(keys.public_key(w.until()).unwrap()[0], 1);
    w.c.key.set(Some(2));
    w.asked();
    assert_eq!(keys.public_key(w.until()).unwrap()[0], 2);
    assert_eq!(w.asked().len(), 2);
    w.c.key.set(None);
    assert_eq!(keys.sign(&[0; 64], w.until()), Err(NoKey));
    assert_eq!(w.asked().len(), 2);
    drop(keys);
    w.check();
}

#[test]
fn a_new_run_of_the_key_service_is_asked_at_once() {
    let w = World::new();
    w.c.key.set(Some(5));
    let mut keys = w.keys();
    // The room for long answers goes along with each new session.
    for _ in 0..3 {
        assert_eq!(keys.sign(&[0; 64], w.until()).unwrap()[9], 5);
        w.restart();
    }
    drop(keys);
    w.check();
}

/// Whatever goes wrong with a call, there is an answer in time, and the next
/// try is a good one.
#[test]
fn a_lost_answer_is_no_key() {
    for fault in Fault::ALL {
        for n in 0..4 {
            let w = World::new();
            w.c.key.set(Some(5));
            w.c.identity.set(Some(Identity {
                node: uuid(9),
                former: None,
                incarnation: 1,
                lost_slot: true,
            }));
            let mut keys = w.keys();
            let faults = (0..n).map(|_| None).chain([Some(fault)]);
            w.client.k.fault(faults);
            let until = w.until();
            let first = keys.sign(&[0; 64], until);
            assert!(first.is_err() || first.unwrap()[0] == 5);
            let _ = keys.identity(until);
            assert!(aspis_authz_sessions::now(&w.client.caller()) <= until);
            w.client.k.no_faults();
            assert_eq!(keys.sign(&[0; 64], w.until()).unwrap()[0], 5, "{fault:?}");
            assert!(keys.identity(w.until()).unwrap().lost_slot, "{fault:?}");
        }
    }
    // A service that is too slow.
    let w = World::new();
    w.c.key.set(Some(5));
    w.c.takes.set(20_000);
    let mut keys = w.keys();
    assert_eq!(keys.sign(&[0; 64], w.until()), Err(NoKey));
}

/// What the service serves meanwhile has a deadline that is over, and it bounds
/// neither a bind nor a call.
#[test]
fn a_call_has_its_own_limit() {
    let w = World::new();
    w.c.key.set(Some(0x51));
    w.c.identity.set(Some(Identity {
        node: uuid(9),
        former: None,
        incarnation: 1,
        lost_slot: false,
    }));
    let mut keys = w.keys();
    {
        let _serving = w.client.k.serve(Some(w.node.now() + 5));
        w.c.takes.set(10);
        w.node.pass(10);
        let until = w.until();
        assert!(keys.identity(until).is_ok());
        assert!(keys.public_key(until).is_ok());
        assert!(keys.sign(&[1; 64], until).is_ok());
        // 1,000 counts a second.
        let limit = until.0 / 1_000_000;
        assert_eq!(w.c.deadlines.take(), [Some(limit); 3]);
    }
    w.c.takes.set(30_000);
    assert_eq!(keys.sign(&[1; 64], w.until()), Err(NoKey));
}
