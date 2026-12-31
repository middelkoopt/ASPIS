// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm whose disk boots a second time. What the service says when the
//! client comes tells it which boot it is in.
//!
//! - **Without a realm it is the first.** The client founds one, changes it,
//!   waits for the service to start again, and changes it once more. The
//!   runner ends the machine right after the last answer, with no shutdown.
//! - **With a realm that is served it is the second,** and the realm is as it
//!   was. So it is once more when the storage server has started again, and
//!   with it the key service and this one. Then it takes the next set.
//! - **With a restored realm the disk is in another machine:** the key service
//!   has found another serial number and made a new node of it. Nothing is
//!   served and nothing taken until a new key for the tree is there.
//!
//! What must be the same in both boots is said in lines that
//! `xtask/src/boot_test.rs` compares. **The signature isn't among them:** the
//! service stores none, and has the same body signed anew at each start.

use super::alloc::{string::String, vec, vec::Vec};
use core::fmt::Write as _;

use aspis_interfaces::aspis::authz::v1::{
    errors::Error,
    methods::replace_key,
    types::{Phase, WaitsFor},
};
use aspis_object_id::ObjectId;
use aspis_tree::root::SignedRoot;
#[cfg(feature = "login")]
use aspis_tree::{Key, key::TokenSlot};
use aspis_tree_replica::tree::Held;
use idl_rt::view::{Bytes, Seq};

use super::{
    Client, LOOK_MS, LOOKS, SET, Status, client,
    founding::{self, Keys},
    opts,
    papers::{Papers, need},
    reads::Copy,
    realm::{confirm, object, person, today},
    sets::{self, Change, No, submit},
    status, still, u, until,
};
use crate::{Process, randomness::again, sleep_ms, stay, timed::Reader};

/// The longest request with a new key: two papers and a few changes.
const NEW_KEY: usize = 32_768;

/// The epochs: the realm and two sets, and the one after the service's restart.
const BEFORE: u64 = 3;
const LAST: u64 = BEFORE + 1;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    // Nothing in the boot waits for a realm.
    p.ready();
    let mut registry = client(p, "registry");
    let s = until(&mut registry, "started", |s| s.phase != Phase::STARTING);
    match s.phase {
        Phase::NO_REALM => first(p, registry),
        Phase::SERVING => second(p, registry, &s),
        Phase::RESTORED => moved(p, registry, &s),
        _ => panic!("another phase: {s:?}"),
    }
}

/// A new realm of one epoch, on a day that a person has confirmed.
pub struct New {
    pub ids: aspis_ceremony::ids::Ids,
    pub today: i64,
    /// The first administrator's record.
    #[cfg(feature = "login")]
    pub administrator: Vec<u8>,
    /// The record of the realm's key for tokens.
    #[cfg(feature = "login")]
    pub token_key: Vec<u8>,
}

/// Founds it.
pub fn found(p: &mut Process<'_, '_>) -> New {
    let (new, day) = found_undated(p);
    confirm(p, day);
    new
}

/// The same, but nobody has confirmed the day, which it gives too.
pub fn found_undated(p: &mut Process<'_, '_>) -> (New, aspis_time::Date) {
    let mut keys = Keys::new(p);
    let ids = founding::ids(keys.node());
    let mut dates = Reader::new(p);
    let (day, today) = today(&mut dates);
    let tree_key = keys.make_tree();
    let papers = Papers::signed(&keys.public(Some(tree_key)), today, 1);
    let genesis = founding::genesis(&papers, &ids, &mut keys, today);
    assert_eq!(founding::found(p, &ids, &genesis), 1);
    let new = New {
        ids,
        today,
        #[cfg(feature = "login")]
        administrator: founding::record(&genesis, &Key::Principal(ids.administrator)),
        #[cfg(feature = "login")]
        token_key: founding::record(&genesis, &Key::TokenKey(TokenSlot::FIRST)),
    };
    (new, day)
}

fn first(p: &mut Process<'_, '_>, mut registry: Client<'_, SET>) -> ! {
    let ids = found(p).ids;
    let mut policy = client::<SET>(p, "policy");
    let alice = person(&ids.realm, 1);
    let new = vec![sets::principal(&alice, None)];
    assert_eq!(submit(&mut registry, new, None), Ok(2));
    let shared = sets::shared(&object(&ids.realm, 2), &ids.administrator, &alice, BEFORE);
    assert_eq!(submit(&mut policy, shared, Some(BEFORE)), Ok(BEFORE));
    let was = Known::of(p, &ids.realm);
    assert_eq!(was.epoch, BEFORE);

    say!(p, "the service may start again");
    let mut registry = next_run(p, registry);
    assert!(Known::of(p, &ids.realm) == was, "another realm");
    say!(p, "the service started again, and the realm is the same");
    let new = vec![sets::principal(&person(&ids.realm, 3), None)];
    assert_eq!(submit(&mut registry, new, None), Ok(LAST));
    // The machine ends at the last line of these.
    Known::of(p, &ids.realm).say(p);
    stay()
}

fn second(p: &mut Process<'_, '_>, registry: Client<'_, SET>, s: &Status) -> ! {
    let realm = realm(s);
    let was = Known::of(p, &realm);
    assert_eq!((was.epoch, s.signed), (LAST, LAST));
    was.say(p);
    say!(p, "the storage server may start again");
    let mut registry = next_run(p, registry);
    Known::of(p, &realm).say(p);
    let new = vec![sets::principal(&person(&realm, 4), None)];
    assert_eq!(submit(&mut registry, new, None), Ok(LAST + 1));
    let is = Known::of(p, &realm);
    assert!(is.epoch == LAST + 1 && is.hash != was.hash, "no new root");
    say!(p, "the realm took the next set");
    stay()
}

fn moved(p: &mut Process<'_, '_>, registry: Client<'_, SET>, s: &Status) -> ! {
    let realm = realm(s);
    say!(p, "{REALM}{}", hex(realm.as_octets()));
    say!(p, "{EPOCH}{}", s.epoch);
    let mut copy = Copy::new(p, realm);
    let mut registry = registry;
    nothing_goes(p, &mut registry, &mut copy, &realm);
    say!(p, "the disk is in another machine, and nothing goes");

    // That the old key is this node's too doesn't make the old tree right.
    let mut keys = Keys::new(p);
    let old = keys.locked_tree();
    keys.confirm(old);
    // The service would notice by now, if it looked for that.
    sleep_ms(3_000);
    nothing_goes(p, &mut registry, &mut copy, &realm);
    say!(
        p,
        "the old key is confirmed, and the service may start again"
    );
    let mut registry = next_run(p, registry);
    until(&mut registry, "restored still", |s| {
        s.phase == Phase::RESTORED
    });
    nothing_goes(p, &mut registry, &mut copy, &realm);
    say!(p, "nothing goes after that either");

    keys.destroy(old);
    let new = keys.make_tree();
    let (_, today) = today(&mut Reader::new(p));
    let papers = Papers::signed(&keys.public(Some(new)), today, 2);
    let (grant, unshare) = sets::unshare(&object(&realm, 2));
    let mut ceremony = client::<NEW_KEY>(p, "ceremony");
    replace(&mut ceremony, &papers, vec![unshare], LAST + 1);
    let s = until(&mut ceremony, "served", |s| s.phase == Phase::SERVING);
    assert_eq!((s.epoch, s.signed), (LAST + 1, LAST + 1));
    assert_eq!((s.generation, s.crl_number), (2, 2));
    let tree = copy.follow(p, LAST + 1);
    let held = tree.get(&grant);
    assert!(
        matches!(held, Ok(Held::Revoked { epoch, .. }) if epoch == LAST + 1),
        "{held:?}"
    );
    let is = Known::of(p, &realm);
    assert_eq!((is.epoch, is.generation), (LAST + 1, 2));
    say!(p, "a new key brought a new root, and the grant is revoked");
    let new = vec![sets::principal(&person(&realm, 4), None)];
    assert_eq!(submit(&mut registry, new, None), Ok(LAST + 2));
    copy.follow(p, LAST + 2);
    say!(p, "the realm took the next set");
    stay()
}

/// There is no root, a set has to wait for the new key, and a replica has
/// nothing to decide from.
fn nothing_goes(
    p: &Process<'_, '_>,
    registry: &mut Client<'_, SET>,
    copy: &mut Copy<'_>,
    realm: &ObjectId,
) {
    let s = status(registry);
    assert_eq!((s.phase, s.epoch, s.signed), (Phase::RESTORED, LAST, 0));
    assert_eq!(copy.newest(), None, "a root of a restored tree");
    let new = vec![sets::principal(&person(realm, 5), None)];
    let done = submit(registry, new, None);
    assert_eq!(done, Err(No::NotNow(WaitsFor::NEW_KEY)));
    copy.has_nothing(p);
}

/// Sends the new key's papers with these changes, as the epoch `next`.
#[inline(never)]
fn replace(client: &mut Client<'_, NEW_KEY>, papers: &Papers, changes: Vec<Change>, next: u64) {
    sets::with_changes(changes, |asked, records| {
        let mut options = opts();
        for _ in 0..LOOKS {
            let req = replace_key::Request {
                certificate: Bytes::from(papers.tree.as_der()),
                crl: Bytes::from(papers.crl.as_der()),
                changes: Seq::from(asked),
                records: Bytes::from(records),
                next: Some(next),
                actor: None,
                unknown_: u(),
            };
            let e = match client.replace_key(&options, req) {
                Ok(r) => {
                    assert_eq!(r.epoch, next);
                    return;
                }
                Err(e) => e,
            };
            match e.app() {
                None => options = again(&e),
                Some(Error::NotNow(_)) => {
                    sleep_ms(LOOK_MS);
                    options = opts();
                }
                Some(Error::Unsigned(d)) => {
                    assert_eq!(d.epoch, next);
                    return;
                }
                _ => panic!("no new key: {e:?}"),
            }
        }
        panic!("the service takes no new key");
    });
}

/// Waits for the end of the service's run, and gives a session with the next
/// one, which has read its state.
fn next_run<'p>(p: &mut Process<'p, '_>, mut of: Client<'_, SET>) -> Client<'p, SET> {
    let mut looks = 0;
    while still(&mut of).is_some() {
        looks += 1;
        assert!(looks < LOOKS, "the service doesn't start again");
        sleep_ms(LOOK_MS);
    }
    let mut next = client(p, "registry");
    until(&mut next, "started", |s| s.phase != Phase::STARTING);
    next
}

pub fn realm(s: &Status) -> ObjectId {
    match s.realm {
        Some(realm) => ObjectId::from_octets(realm),
        None => panic!("a realm without an ID"),
    }
}

/// What a start may not change.
#[derive(PartialEq, Eq)]
pub struct Known {
    realm: ObjectId,
    pub epoch: u64,
    generation: u32,
    /// The hash of the newest root's body.
    pub hash: [u8; 32],
}

const REALM: &str = "the realm's ID is ";
const EPOCH: &str = "its newest epoch is ";

impl Known {
    /// Of the newest root, once a new replica has verified its signature and
    /// read the whole tree under it.
    fn of(p: &mut Process<'_, '_>, realm: &ObjectId) -> Self {
        let mut registry = client::<SET>(p, "registry");
        let s = until(&mut registry, "served", |s| s.phase == Phase::SERVING);
        let mut copy = Copy::new(p, *realm);
        let verified = *copy.follow(p, s.epoch).root().hash();
        let is = Self::newest(&mut copy);
        assert_eq!(is.hash, *verified.as_octets(), "the replica has another");
        assert!(is.realm == *realm && is.epoch == s.epoch, "another root");
        is
    }

    /// Of the newest root, as the service serves it.
    pub fn newest(copy: &mut Copy<'_>) -> Self {
        let newest = copy.newest().unwrap_or_default();
        let newest = need("the newest root", SignedRoot::decode(&newest));
        let body = newest.body();
        Self {
            realm: *body.realm(),
            epoch: body.epoch().get(),
            generation: body.generation().get(),
            hash: *body.hash().as_octets(),
        }
    }

    fn say(&self, p: &Process<'_, '_>) {
        say!(p, "{REALM}{}", hex(self.realm.as_octets()));
        say!(p, "{EPOCH}{}", self.epoch);
        say!(p, "its key's generation is {}", self.generation);
        say!(p, "its newest body has the hash {}", hex(&self.hash));
    }
}

/// Lowercase hexadecimal digits.
pub fn hex(octets: &[u8]) -> String {
    let mut s = String::new();
    for o in octets {
        let _ = write!(s, "{o:02x}");
    }
    s
}
