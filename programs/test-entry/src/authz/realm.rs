// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The behavior: a node's authorization service from an empty disk to a realm
//! that has had some changes.
//!
//! 1. Without a realm the service says `no_realm`. It gives no root, takes no
//!    set, and founds no realm for a writer.
//! 2. The realm is founded, on a node that doesn't know the date.
//! 3. Somebody confirms the date.
//! 4. Each of three writers changes its own tree, one of them with a grant.
//!    Each set makes one epoch, and a replica follows to the same root. No
//!    writer may change another's tree.
//! 5. A certificate's status is right before and after it is revoked, and the
//!    replica sees that a grant is.
//! 6. The audit log has each set, by whose grant and on which day, and what
//!    the revocation cleared away.

use super::alloc::{vec, vec::Vec};

use aspis_interfaces::aspis::{
    audit::v1::types::{Kind, Part, Role, Who},
    authz::v1::types::{Attention, Phase, WaitsFor},
};
use aspis_object_id::{Class, ObjectId, Random};
use aspis_time::{Date, SECOND};
use aspis_tree::Key;
use aspis_tree_replica::tree::Held;
use aspis_x509::path::{TreeStatus, TreeStatuses};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use super::{
    Client, LOOK_MS, LOOKS, SET, again, client,
    founding::{self, Keys},
    full,
    papers::{EARLIEST, Papers, Peer, need, public},
    power,
    reads::{Asker, Copy, Log, may_list, names},
    sets::{self, No, submit},
    status, until,
};
use crate::{
    Process, sleep_ms, stay,
    timed::{Control, Reader},
};

/// The variable `part` names another part of the realm's life.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    match p.text("part") {
        "" => {}
        "again" => again::run(p),
        "power" => power::run(p),
        "full" => full::run(p),
        part => panic!("there is no part {part}"),
    }
    // Nothing in the boot waits for a realm.
    p.ready();
    let mut writers = Writers {
        policy: client(p, "policy"),
        registry: client(p, "registry"),
        ca: client(p, "ca"),
    };
    let mut keys = Keys::new(p);
    let node = keys.node();
    let ids = founding::ids(node);
    let mut copy = Copy::new(p, ids.realm);

    let s = until(&mut writers.policy, "without a realm", |s| {
        s.phase == Phase::NO_REALM
    });
    assert_eq!((s.realm, s.epoch, s.signed, s.generation), (None, 0, 0, 0));
    assert_eq!(copy.newest(), None, "a root without a realm");
    let alice = person(&ids.realm, 1);
    let early = submit(
        &mut writers.registry,
        vec![sets::principal(&alice, None)],
        None,
    );
    assert_eq!(early, Err(No::NotNow(WaitsFor::REALM)));
    say!(
        p,
        "there is no realm, no root, and nobody can change anything"
    );

    let mut dates = Reader::new(p);
    let (day, today) = today(&mut dates);
    assert!(dates.now().is_err(), "the node knows the date already");
    let tree_key = keys.make_tree();
    let papers = Papers::signed(&keys.public(Some(tree_key)), today, 1);
    let genesis = founding::genesis(&papers, &ids, &mut keys, today);
    let (began, records) = (now_ms(p), genesis.changes.len());
    let epoch = founding::found(p, &ids, &genesis);
    let took = now_ms(p) - began;
    drop(genesis);
    assert_eq!(epoch, 1);
    let s = until(&mut writers.policy, "served", |s| s.phase == Phase::SERVING);
    assert_eq!(
        (s.realm, s.epoch, s.signed),
        (Some(ids.realm.octets()), 1, 1)
    );
    assert_eq!((s.generation, s.crl_number), (1, 1));
    assert_ne!(s.attention & Attention::UNDATED.0, 0, "it knows the date");
    say!(
        p,
        "founded a realm of {records} records in {took} ms, without a date"
    );
    follows(p, &mut copy, 1);

    confirm(p, day);
    // A set asks for the date itself, and `status` tells it within a minute,
    // which nobody waits for here.

    let peer = Peer::new(&papers);
    let Some(peer_id) = peer.path.lookup().principal.copied() else {
        panic!("the peer's certificate names nobody");
    };
    let mut asker = Asker::new(p, ids.realm);
    let mut ask = |p: &Process<'_, '_>, epoch| asker.ask(p, &peer.path.lookup(), epoch);
    use TreeStatus::{Listed, NotListed, Revoked};
    let both = |ca, leaf| TreeStatuses { ca, leaf };
    // The genesis has the CA's certificate, and the peer's isn't there.
    assert_eq!(ask(p, 1), both(Listed, NotListed));

    let mut times = Vec::new();
    let mut set = |p: &Process<'_, '_>, w: &mut Client<'_, SET>, changes, next, epoch| {
        let began = now_ms(p);
        assert_eq!(submit(w, changes, next), Ok(epoch));
        times.push(now_ms(p) - began);
    };
    let genesis_key = public("genesis").to_bytes();
    let nodes = sets::principal(&peer_id, Some(&genesis_key));
    let people = vec![sets::principal(&alice, None), nodes];
    set(p, &mut writers.registry, people, None, 2);
    follows(p, &mut copy, 2);
    let photo = object(&ids.realm, 2);
    let owner = ids.administrator;
    // The service can't correct a grant that names another epoch.
    let late = submit(
        &mut writers.policy,
        sets::shared(&photo, &owner, &alice, 9),
        Some(9),
    );
    assert_eq!(late, Err(No::Moved(3)));
    let shared = sets::shared(&photo, &owner, &alice, 3);
    set(p, &mut writers.policy, shared, Some(3), 3);
    follows(p, &mut copy, 3);
    let issued = sets::issued(&peer.certificate, &ids.rpc_ca, &peer_id);
    let end = sets::revoked(&issued);
    set(p, &mut writers.ca, vec![issued], None, 4);
    say!(p, "each writer's set made one epoch");
    writers.stay_in_their_trees(&ids.realm);
    say!(p, "no writer may change another's tree");

    assert_eq!(ask(p, 4), both(Listed, Listed));
    set(p, &mut writers.ca, vec![end], None, 5);
    assert_eq!(ask(p, 5), both(Listed, Revoked));
    say!(p, "the certificate was listed, and is revoked");

    let (path, unshare) = sets::unshare(&photo);
    let tree = copy.follow(p, 5);
    assert!(matches!(tree.get(&path), Ok(Held::Record(_))), "no grant");
    set(p, &mut writers.policy, vec![unshare], None, 6);
    let tree = copy.follow(p, 6);
    let held = tree.get(&path);
    assert!(
        matches!(held, Ok(Held::Revoked { epoch: 6, .. })),
        "{held:?}"
    );
    let at = Key::Principal(alice).path();
    assert!(
        matches!(tree.get(&at), Ok(Held::Record(_))),
        "alice is gone"
    );
    follows(p, &mut copy, 6);
    say!(p, "the replica sees that the grant is revoked");
    // The head and the template are still there, and the grant comes last.
    let grant = sets::shared(&photo, &owner, &alice, 7).split_off(2);
    let again = submit(&mut writers.policy, grant, Some(7));
    assert_eq!(again, Err(No::Covered), "a revoked branch grows again");

    assert!(
        !may_list(p, "network", 6),
        "a network server reads the tree"
    );
    assert!(may_list(p, "replica", 6), "a replica doesn't");
    read_the_log(p, &path, &ids.administrator, today);

    let most = times.iter().max().copied().unwrap_or(0);
    let all: u64 = times.iter().sum();
    let sets = times.len();
    say!(p, "{sets} sets took {all} ms, and the longest {most} ms");
    let s = status(&mut writers.policy);
    assert_eq!((s.epoch, s.signed, s.phase), (6, 6, Phase::SERVING));
    say!(p, "the realm is as it should be");
    stay()
}

struct Writers<'p> {
    policy: Client<'p, SET>,
    registry: Client<'p, SET>,
    ca: Client<'p, SET>,
}

impl Writers<'_> {
    /// Each is refused the trees of both others, and nothing changes.
    fn stay_in_their_trees(&mut self, realm: &ObjectId) {
        let (who, what) = (person(realm, 3), object(realm, 4));
        let people = || vec![sets::principal(&who, None)];
        let grants = || sets::shared(&what, &who, &who, 5);
        let certificates = || vec![sets::Change::Revoke(vec![4, 1, 2, 3])];
        let no = Err(No::NotYours);
        assert_eq!(submit(&mut self.policy, people(), None), no);
        assert_eq!(submit(&mut self.policy, certificates(), None), no);
        assert_eq!(submit(&mut self.registry, grants(), Some(5)), no);
        assert_eq!(submit(&mut self.registry, certificates(), None), no);
        assert_eq!(submit(&mut self.ca, people(), None), no);
        assert_eq!(submit(&mut self.ca, grants(), Some(5)), no);
        assert_eq!(status(&mut self.ca).epoch, 4);
    }
}

/// The replica has the epoch, under the very root that the service serves.
fn follows(p: &Process<'_, '_>, copy: &mut Copy<'_>, epoch: u64) {
    let hash = *copy.follow(p, epoch).root().hash();
    let newest = copy.newest().unwrap_or_default();
    let newest = need(
        "the newest root",
        aspis_tree::root::SignedRoot::decode(&newest),
    );
    assert_eq!(newest.body().epoch().get(), epoch);
    assert_eq!(newest.body().hash(), hash, "the replica has another root");
    say!(p, "the replica has the root of epoch {epoch}");
}

/// The log has the genesis and five sets, and what the two revocations cleared
/// away. That comes a little after them.
fn read_the_log(
    p: &mut Process<'_, '_>,
    grant: &aspis_tree::Path,
    administrator: &ObjectId,
    today: i64,
) {
    let mut log = Log::new(p);
    let removed = |log: &mut Log<'_>| {
        let kinds = log.kinds();
        let numbers = (1..).zip(kinds).filter(|(_, k)| *k == Kind::REMOVED);
        let numbers: Vec<u64> = numbers.map(|(n, _)| n).collect();
        let what = |n: &u64| log.part(*n, Part::WHAT);
        numbers.iter().map(what).any(|what| names(&what, grant))
    };
    let mut looks = 0;
    while !removed(&mut log) {
        looks += 1;
        assert!(looks < LOOKS, "the log doesn't say what was removed");
        sleep_ms(LOOK_MS);
    }
    let kinds = log.kinds();
    let sets = kinds.iter().filter(|k| **k == Kind::CHANGE_SET).count();
    assert_eq!((sets, log.newest()), (6, kinds.len() as u64));
    // The founding, on whose behalf it was, and no date. Then a person was
    // registered, on the day that was confirmed.
    let [founding, second] = [1, 2].map(|n| log.part(n, Part::WHO));
    let (founding, second) = (decoded(&founding), decoded(&second));
    let role = |who: &Who<'_>| (*who.label == *"realm").then_some(who.role);
    assert_eq!(role(&founding), Some(Role::CEREMONY), "{founding:?}");
    assert_eq!(role(&second), Some(Role::REGISTRY), "{second:?}");
    assert_eq!(
        (founding.actor, second.actor),
        (Some(administrator.octets()), None)
    );
    assert!(
        founding.at.is_none(),
        "a date that nobody knew: {founding:?}"
    );
    let at = second.at.as_ref().map(|at| at.seconds - today);
    assert!(
        matches!(at, Some(0..3_600)),
        "another date than {today}: {second:?}"
    );
    say!(
        p,
        "the log has the date of the first set after it was confirmed"
    );
    say!(p, "the log has each set, and what was cleared away");
}

/// Who asked for an entry, by its octets.
fn decoded(octets: &[u8]) -> Who<'_> {
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    need("who asked", decode_all(octets, &mut cx, Who::decode))
}

/// A person says which day it is.
pub fn confirm(p: &Process<'_, '_>, day: Date) {
    let mut control = Control::new(p, &["confirm"]);
    use aspis_session::Kernel as _;
    let at = p.caller.kernel.now();
    let done = control.confirm(day, at, false);
    assert!(done.is_ok(), "the date isn't taken: {done:?}");
}

/// The day that the test has, and its seconds since 1970.
pub fn today(dates: &mut Reader<'_>) -> (Date, i64) {
    let day = dates.status().floor.max(seconds(EARLIEST));
    (day, (day.as_nanos() / i128::from(SECOND)) as i64)
}

pub fn seconds(s: i64) -> Date {
    need(
        "a date",
        Date::from_nanos(i128::from(s) * i128::from(SECOND)),
    )
}

pub fn made(realm: &ObjectId, n: u64, class: Class) -> ObjectId {
    let random = Random::from_octets([9; Random::LEN]);
    ObjectId::from_parts(realm.authority(), 0x20_0000 + n, 1, class, random)
}

pub fn person(realm: &ObjectId, n: u64) -> ObjectId {
    made(realm, n, Class::PRINCIPAL)
}

pub fn object(realm: &ObjectId, n: u64) -> ObjectId {
    made(realm, n, Class::GENERAL)
}

pub fn now_ms(p: &Process<'_, '_>) -> u64 {
    use aspis_session::Kernel as _;
    p.caller.timing.nanoseconds(p.caller.kernel.now()) / 1_000_000
}
