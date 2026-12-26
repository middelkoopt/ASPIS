// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first administrator logs in with the code that was handed over. A whole
//! run founds the realm, and the provider's own logic (`aspis-provider`)
//! starts over what the run stored on the node and over the realm's first
//! tree.

mod common;
mod node;
/// The world of the provider's own tests, with a passphrase's weak cost.
#[path = "../../provider/tests/world/mod.rs"]
mod world;

use aspis_ceremony::{
    code::Code,
    disk::{Area, read},
    hand_over::{About, PrivateKey, open},
    run::End,
    world::SECOND,
};
use aspis_object_id::ObjectId;
use aspis_provider::login::Refused;
use aspis_seal::SealCost;
use aspis_tree::{
    Key, Path,
    key::TokenSlot,
    record::{self, Entry, PrincipalKind},
};
use node::{Call, Fate, HOUR, Node, Outcome, person::Person};
use world::{ADAS, NEW, PAD, Stand, World};

/// What they were called when the realm was founded.
const NAME: &str = "test-administrator";

fn ready() -> (Node, Person) {
    let mut node = Node::new(61);
    node.search = 5 * SECOND;
    let mut person = Person::new();
    person.prepare(&mut node);
    node.idle(node.now() + 60 * SECOND, |_| false);
    (node, person)
}

#[track_caller]
fn founds(node: &mut Node, person: &mut Person) -> ObjectId {
    match person.attend(node) {
        End::Founded { realm, .. } => realm,
        end => panic!("{end}\n{}", node.told()),
    }
}

/// The code on the ceremony's disk, as whoever founded the realm reads it.
fn code(node: &Node, person: &Person) -> Code {
    let mut usb = node.usb.clone();
    let mut body = |area| read(&mut usb, area).unwrap().unwrap();
    let (file, sealed, results) = (
        body(Area::RootFile),
        body(Area::HandOver),
        body(Area::Results),
    );
    let results = results.as_results().unwrap();
    let about = About {
        realm: &ObjectId::from_octets(results.realm),
        node: &ObjectId::from_octets(results.node),
        file: file.octets(),
    };
    let key = PrivateKey::from_bytes(&person.key.unwrap()).unwrap();
    open(&key, &about, sealed.octets()).unwrap().code
}

/// The provider on this node, over the realm's first tree and its own object.
/// It adds the program that shows the pad, whose principal the login takes.
fn provider(node: &Node) -> Stand {
    let mut world = World::new(5);
    let [store] = &node.logins.values().collect::<Vec<_>>()[..] else {
        panic!("one node, and one object");
    };
    world.store = store.to_vec();
    let mut tree = world::Flat::default();
    for (path, record) in &node.watch.tree {
        let path = Path::from_octets(path[..].try_into().unwrap()).unwrap();
        tree.put((path, record.clone()));
    }
    // The key service signs with the key whose public half is in the tree.
    let slot = Key::TokenKey(TokenSlot::FIRST).path();
    let Ok(Entry::TokenKey(token)) = record::check(&slot, &tree.records[&slot]) else {
        panic!("no key for tokens");
    };
    let names = [
        "node", "genesis", "root", "rpc-ca", "https-ca", "tree", "spare",
    ];
    let others = ["next-root", "workload"];
    let mut names = names.into_iter().chain(others);
    let is_it = |name: &&str| world::public(name).to_bytes()[..] == token.key[..];
    world.key = names.find(is_it).expect("one of the committed test keys");
    let program = world::person_record(world::program(), None, PrincipalKind::SERVICE, &[]);
    tree.put(program);
    world.flat = tree.into();
    world.date = Some(node::FIRST_BOOT + HOUR);
    Stand::over(world, SealCost::weak_for_tests())
}

fn first(stand: &mut Stand, code: &Code, passphrase: &str) -> Result<(), Refused> {
    let text = code.text().as_str().to_owned();
    let opened = stand.call(|p| p.first_passphrase(&PAD, NAME, &text, passphrase));
    opened.map(drop)
}

#[test]
fn the_code_is_good_once() {
    let (mut node, mut person) = ready();
    founds(&mut node, &mut person);
    let code = code(&node, &person);
    let mut stand = provider(&node);
    let wrong = Code::copied(&[0x55; 16]).unwrap();
    let refused = first(&mut stand, &wrong, NEW);
    assert!(matches!(refused, Err(Refused::Wrong(_))), "{refused:?}");
    stand.wait(world::MINUTE);

    first(&mut stand, &code, ADAS).unwrap();
    for is_new in [false, true] {
        if is_new {
            stand.restart();
            stand.settle();
        }
        stand.wait(world::MINUTE);
        let again = first(&mut stand, &code, NEW);
        assert!(matches!(again, Err(Refused::CodeUsed)), "{again:?}");
    }
    // They log in with their passphrase from now on, and may manage people.
    stand.wait(world::MINUTE);
    stand.call(|p| p.log_in(&PAD, NAME, ADAS)).unwrap();
    let who = stand.world.borrow().named(NAME).unwrap().0;
    assert!(stand.world.borrow().is_administrator(&who));
}

/// A run stores a first login and ends before its realm. **The code of that
/// run is worth nothing** once another one has founded the realm.
#[test]
fn the_code_of_a_run_without_a_realm_is_worth_nothing() {
    for done in [false, true] {
        let (mut node, mut person) = ready();
        node.fates = Box::new(move |_, call| match call {
            Call::FirstLogin if !done => Fate::Crash { done, power: true },
            Call::Found if done => Fate::Crash {
                done: false,
                power: true,
            },
            _ => Fate::Well,
        });
        assert_eq!(node.run(), Outcome::Crashed);
        assert_eq!(node.logins.len(), usize::from(done));
        let old: [u8; 16] = node.secrets.iter().rfind(|s| s.len() == 16).unwrap()[..]
            .try_into()
            .unwrap();
        founds(&mut node, &mut person);
        let code = code(&node, &person);
        assert_ne!(*code.octets(), old);
        let mut stand = provider(&node);
        let refused = first(&mut stand, &Code::copied(&old).unwrap(), NEW);
        assert!(matches!(refused, Err(Refused::Wrong(_))), "{refused:?}");
        stand.wait(world::MINUTE);
        first(&mut stand, &code, ADAS).unwrap();
    }
}

/// The storage server doesn't say whether it has the first login, or refuses
/// it. It is stored again, or there is no realm.
#[test]
fn a_first_login_that_isnt_stored_founds_nothing() {
    use aspis_ceremony::{
        run::{Known, Service, Step, Stop},
        world::StoreError,
    };
    for (fate, times, want) in [
        (Fate::Fails(0), 2, None),
        (Fate::Fails(0), 3, Some(Stop::Store(StoreError::Unfinished))),
        (Fate::Fails(1), 1, Some(Stop::Store(StoreError::NoSpace))),
        (
            Fate::Fails(2),
            1,
            Some(Stop::Store(StoreError::VolumeOffline)),
        ),
        (Fate::Lost { done: true }, 1, None),
        (Fate::Lost { done: false }, 2, None),
        (
            Fate::Lost { done: true },
            3,
            Some(Stop::Silent(Service::Store)),
        ),
    ] {
        let (mut node, mut person) = ready();
        let mut left = times;
        node.fates = Box::new(move |_, call| {
            if call == Call::FirstLogin && left > 0 {
                left -= 1;
                return fate;
            }
            Fate::Well
        });
        let end = node.run().end();
        let Some(why) = want else {
            assert!(matches!(end, End::Founded { .. }), "{fate:?}: {end}");
            let code = code(&node, &person);
            first(&mut provider(&node), &code, ADAS).unwrap();
            continue;
        };
        let want = End::Stopped {
            step: Step::Login,
            why,
            realm: Known::NotMade,
        };
        assert_eq!(end, want);
        assert!(!node.calls.contains(&Call::Found));
        node.boot();
        founds(&mut node, &mut person);
    }
}
