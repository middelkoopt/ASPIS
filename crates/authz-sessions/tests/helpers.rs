// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Outside`] itself, the one that the program has, with false services that
//! are slow, or that never answer. `whole.rs` has a stand-in for it.
//!
//! Each false service brings a process of its own for its client. So each test
//! takes the caller of the one that it is about.

mod common;
#[path = "../../random/tests/common/mod.rs"]
mod entropy;
#[allow(dead_code)]
#[path = "../../time/tests/common/service.rs"]
mod time;

use aspis_authz::{
    limits::{PAGE, SMALL_LIMIT},
    world::{Calendar, Entropy, File, Files as _, Identity, KeyService, NoEntropy, Time},
};
use aspis_authz_sessions::{Outside, now};
use aspis_object_id::Uuid;
use aspis_session::{Caller, Kernel, testing::Thread};
use common::{
    keys,
    store::{self, Hands},
};

type Whole =
    Outside<'static, Thread, Hands, entropy::View, entropy::Kept, fn(aspis_authz::world::Note)>;

/// The four services. Each has a clock of its own.
struct World {
    store: store::World,
    keys: keys::World,
    entropy: entropy::World,
    time: &'static time::World,
}

impl World {
    fn new() -> World {
        let w = World {
            store: store::World::new(),
            keys: keys::World::new(),
            entropy: entropy::World::new(),
            // Its client borrows it.
            time: Box::leak(Box::new(time::World::new())),
        };
        w.entropy.c.open();
        w
    }

    fn outside(&self, caller: Caller<'static, Thread>) -> Whole {
        Outside {
            caller,
            files: aspis_authz_sessions::Stored::new(
                &self.store.client.caller(),
                self.store.grants,
                self.store.hands(),
            ),
            keys: self.keys.keys(),
            random: self.entropy.random(&entropy::Kept::new(&self.entropy)),
            time: aspis_time::client::Time::new(&self.time.caller(), self.time.grant),
            changed: self.store.client.k.slot(9),
            tell: |_| {},
        }
    }
}

/// The limit that the service gives these calls.
fn until(caller: &Caller<'static, Thread>) -> Time {
    now(caller).after(SMALL_LIMIT)
}

#[test]
fn random_octets_come_within_the_limit() {
    let w = World::new();
    let caller = w.entropy.client.caller();
    let (node, k) = (&w.entropy.node, &w.entropy.client.k);
    let mut outside = w.outside(caller.clone());
    let mut out = [0; 96];
    {
        // What the service serves has a deadline that is over.
        let hurry = Some(node.now() + 5);
        let _serving = k.serve(hurry);
        node.pass(10);
        w.entropy.c.takes.set(100);
        assert_eq!(outside.generate(&mut out, until(&caller)), Ok(()));
        assert_ne!(out, [0; 96]);
        assert_eq!(k.served_deadline(), hurry);
    }
    // A new generator needs a seed, and the entropy service hangs.
    let mut outside = w.outside(caller.clone());
    w.entropy.stops();
    let by = until(&caller);
    assert_eq!(outside.generate(&mut out, by), Err(NoEntropy));
    let (is, by) = (now(&caller), by);
    assert!(is <= by, "{is:?}, and not by {by:?}");
    w.entropy.answers();
    assert_eq!(outside.generate(&mut out, until(&caller)), Ok(()));
}

#[test]
fn a_date_comes_within_the_limit() {
    let w = World::new();
    let caller = w.time.caller();
    let (node, k) = (&w.time.node, &w.time.client);
    let mut outside = w.outside(caller.clone());
    {
        let hurry = Some(node.now() + 5);
        let _serving = k.serve(hurry);
        node.pass(10);
        w.time.script().takes = [(50, 50)].into();
        let date = outside.date(until(&caller)).expect("a date");
        let is = time::truth(node.now()) / i128::from(aspis_time::SECOND);
        assert_eq!(i128::from(date.seconds()), is);
        assert_eq!(k.served_deadline(), hurry);
    }
    w.time.stop();
    let by = until(&caller);
    assert_eq!(outside.date(by), None);
    assert!(now(&caller) <= by, "it took longer than its limit");
    // A set doesn't fail for that, so the next one asks again.
    w.time.start();
    assert!(outside.date(until(&caller)).is_some());
}

/// The key service names the node, and new files are under it. Without a name
/// none is made.
#[test]
fn new_files_are_under_the_node_that_is_named() {
    let w = World::new();
    let caller = w.store.client.caller();
    let mut outside = w.outside(caller);
    let make =
        |outside: &mut Whole| outside.create(File::State, [1; 5], PAGE as u64, w.store.until());
    outside.revert(w.store.until()).unwrap();
    assert!(make(&mut outside).is_err());
    let node = Uuid::v8_from_hash(&[0x33; 16]);
    w.keys.c.identity.set(Some(Identity {
        node,
        former: None,
        incarnation: 1,
        lost_slot: false,
    }));
    assert_eq!(outside.identity(w.keys.until()).unwrap().node, node);
    assert_eq!(make(&mut outside).unwrap().authority(), node);
}
