// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.pdp/1` says besides decisions, on the model of the kernel:
//! which tree is the newest, what became of paths, the realm's keys for
//! tokens, and where directories are.

mod common;
#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "another workspace's helpers: they parse numbers, and print seeds"
)]
#[path = "../../../crates/tree-replica/tests/common/mod.rs"]
mod replica;
mod site;

use std::{cell::RefCell, rc::Rc};

use aspis_interfaces::aspis::pdp::v1::{
    methods as m,
    types::{Fate, Unplaced},
};
use aspis_object_id::ObjectId;
use aspis_pdp::{Piece, cost, serve::State};
use aspis_policy::limits::DIRECTORIES;
use aspis_policy_load::tree::BOUNDS;
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel as _, Until};
use aspis_tree::{
    Key, Path, Prefix,
    key::TokenSlot,
    record::{Entry, TOKEN_KEY_LEN, TokenKey, decode, encode},
};
use aspis_tree_replica::{Pins, Replica, Roots, Seen, source::Refused};
use aspis_x509::EnterpriseNumber;
use common::*;
use idl_rt::{
    channel::CallOptions,
    view::{Array, Bytes, Seq, Str, Unknown},
};
use serde_json::{Value, json};
use shared::realm::realm_record;
use site::*;

const S: u64 = 1_000;

fn never() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// The realm's keys for tokens, each with its slot.
type Keys = Vec<(u8, Vec<u8>)>;

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

impl Client {
    fn newest(&mut self) -> Result<Newest, Heard> {
        let request = m::newest::Request {
            unknown_: unknown(),
        };
        let answer = self.pdp().newest(&never(), request);
        let r = answer.map_err(|e| heard(&e))?;
        Ok(Newest {
            epoch: r.epoch,
            root: r.root.iter().collect(),
            age: r.age,
            staleness: r.staleness,
            moves: r.moves,
        })
    }

    /// The epoch, whether the rules changed, and what became of each.
    fn fates(&mut self, since: u64, paths: &[[u8; 33]]) -> Result<(u64, bool, Vec<Fate>), Heard> {
        let each: Vec<_> = (paths.iter())
            .map(|path| Array(Seq::from(&path[..])))
            .collect();
        let request = m::fates::Request {
            since,
            paths: Seq::from(&each[..]),
            unknown_: unknown(),
        };
        let answer = self.pdp().fates(&never(), request);
        let r = answer.map_err(|e| heard(&e))?;
        Ok((r.epoch, r.rules, r.fates.iter().collect()))
    }

    fn fate(&mut self, since: u64, path: &Path) -> Fate {
        let (_, _, fates) = self.fates(since, &[path.octets()]).unwrap();
        assert_eq!(fates.len(), 1);
        fates[0]
    }

    /// The epoch, the domain and the keys.
    fn realm(&mut self) -> Result<(u64, String, Keys), Heard> {
        let request = m::realm::Request {
            unknown_: unknown(),
        };
        let answer = self.pdp().realm(&never(), request);
        let r = answer.map_err(|e| heard(&e))?;
        let keys = r.keys.iter().map(|key| (key.slot, key.key.to_vec()));
        Ok((r.epoch, r.domain.to_string(), keys.collect()))
    }

    /// Its own copy of the eventcount.
    fn points(&mut self) -> CSlot {
        let request = m::wait_points::Request {
            unknown_: unknown(),
        };
        let mut got = self.pdp().wait_points(&never(), request).unwrap();
        got.caps.take(got.reply.changed).unwrap()
    }

    fn place(&mut self, id: ObjectId, kind: &str, parent: Option<ObjectId>) -> Result<(), String> {
        let request = m::place::Request {
            directory: id.octets(),
            kind: Str::from(kind),
            parent: parent.map(|id| id.octets()),
            unknown_: unknown(),
        };
        let answer = self.pdp().place(&never(), request);
        answer.map(|_| ()).map_err(|e| unplaced(&heard(&e)))
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), String> {
        let request = m::remove::Request {
            directory: id.octets(),
            unknown_: unknown(),
        };
        let answer = self.pdp().remove(&never(), request);
        answer.map(|_| ()).map_err(|e| unplaced(&heard(&e)))
    }

    fn begin_again(&mut self) {
        let request = m::begin_again::Request {
            unknown_: unknown(),
        };
        self.pdp().begin_again(&never(), request).unwrap();
    }

    fn done(&mut self) {
        let request = m::done::Request {
            unknown_: unknown(),
        };
        self.pdp().done(&never(), request).unwrap();
    }
}

#[derive(Debug)]
struct Newest {
    epoch: u64,
    root: Vec<u8>,
    age: u64,
    staleness: u64,
    moves: u64,
}

/// `Unplaced(3)`, out of the error's name.
fn unplaced(heard: &Heard) -> String {
    match heard.name.split_once("Unplaced(") {
        Some((_, rest)) => format!("Unplaced({})", rest.split(')').next().unwrap()),
        None => heard.name.clone(),
    }
}

fn refused(why: Unplaced) -> Result<(), String> {
    Err(format!("{why:?}"))
}

fn everybody() -> String {
    text("permit", "true")
}

/// The realm of [`Realm::new`], in which everybody may do everything.
fn tree() -> Flat {
    let mut tree = Realm::new(&[]).tree;
    tree.put(policy("all", &everybody()));
    for (n, text) in [shared::committed(), shared::fixtures()]
        .concat()
        .iter()
        .enumerate()
    {
        tree.put(fragment(n, text));
    }
    tree
}

/// The server has this tree next.
fn comes(site: &Site, copied: &Rc<RefCell<Copied>>, tree: &Flat, epoch: u64) {
    copied.borrow_mut().coming = Some((tree.clone(), epoch));
    site.settle();
}

fn revoked(tree: &mut Flat, prefix: Prefix, epoch: u64) {
    tree.revoke(prefix);
    tree.markers.insert(prefix, epoch);
}

// ---- The newest tree --------------------------------------------------------

#[test]
fn the_newest_tree_and_its_age() {
    let (site, copied) = ready(tree(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let first = client.newest().unwrap();
    assert_eq!((first.epoch, first.moves, first.root.len()), (7, 0, 32));
    site.node.pass(9 * S);
    let later = client.newest().unwrap();
    assert_eq!((later.epoch, &later.root), (7, &first.root));
    let passed = later.age - first.age;
    assert!((9_000_000_000..9_100_000_000).contains(&passed), "{passed}");
    // The same epoch with another root.
    comes(&site, &copied, &tree(), 7);
    let fork = client.newest().unwrap();
    assert!(fork.epoch == 7 && fork.root != first.root && fork.age < later.age);
    // How old it may get is the realm's choice.
    assert_eq!(fork.staleness, 600_000_000_000);
    copied.borrow_mut().staleness_s = Some(86_400);
    assert_eq!(client.newest().unwrap().staleness, 86_400_000_000_000);
    // Too old: no answer that reads it.
    copied.borrow_mut().stale = Some(300);
    let no = Heard {
        name: "TreeTooStale".to_owned(),
        after: Some(300),
    };
    assert_eq!(client.newest().unwrap_err(), no);
    assert_eq!(client.fates(7, &[]).unwrap_err(), no);
    assert_eq!(client.realm().unwrap_err(), no);
}

/// It advances for another tree, for a move and for a removal, and for
/// nothing else.
#[test]
fn the_eventcount() {
    let (site, copied) = ready(tree(), 7);
    let mut client = site.client(0);
    let points = client.points();
    let k = client.thread().clone();
    let count = || k.count(points).unwrap();
    assert_eq!(count(), 1);
    // Nobody but the server can advance it.
    assert!(!k.advance(points));
    // A new directory, and the same again.
    for _ in 0..2 {
        client.place(object(20), BOX, None).unwrap();
        client.place(object(21), BOX, None).unwrap();
        site.settle();
        assert_eq!(count(), 1);
    }
    client.place(object(20), BOX, Some(object(21))).unwrap();
    assert_eq!((count(), client.newest().unwrap().moves), (2, 1));
    client.remove(object(20)).unwrap();
    client.remove(object(20)).unwrap();
    assert_eq!((count(), client.newest().unwrap().moves), (3, 2));
    // A refusal tells nothing.
    client.place(object(21), BOX, Some(object(21))).unwrap_err();
    assert_eq!(count(), 3);
    comes(&site, &copied, &tree(), 8);
    assert_eq!(count(), 4);
    // The tree got too old, and is good again.
    copied.borrow_mut().stale = Some(300);
    site.round();
    copied.borrow_mut().stale = None;
    site.settle();
    assert_eq!(count(), 4);
    // A fork with the same epoch.
    comes(&site, &copied, &tree(), 8);
    assert_eq!(count(), 5);
}

/// Whoever waits for the eventcount finds the new tree there.
#[test]
fn an_advance_comes_after_what_it_tells_of() {
    let (site, copied) = ready(tree(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let points = client.points();
    let k = client.thread().clone();
    let mut last = k.count(points).unwrap();
    for epoch in 8..20 {
        let mut tree = tree();
        tree.put(active(person(epoch), &[]));
        copied.borrow_mut().coming = Some((tree, epoch));
        let mut rounds = 0;
        while k.count(points).unwrap() == last {
            rounds += 1;
            assert!(rounds < 20, "it never advances");
            site.round();
        }
        last += 1;
        assert_eq!(k.count(points), Some(last));
        assert_eq!(client.newest().unwrap().epoch, epoch);
    }
}

// ---- What became of paths ---------------------------------------------------

#[test]
fn what_became_of_paths() {
    let mut now = tree();
    let of = |n| path(person(n));
    for n in 10..16 {
        now.put(active(person(n), &[]));
    }
    // Revoked before anybody asked.
    revoked(&mut now, Prefix::whole(&of(15)), 6);
    let (site, copied) = ready(now.clone(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    assert_eq!(client.fate(7, &of(10)), Fate::SAME);
    assert_eq!(client.fate(7, &of(15)), Fate::WAS_REVOKED);
    assert_eq!(client.fate(7, &of(99)), Fate::GONE);

    // 8: one changes, and one goes. 9: one is revoked, and a branch.
    now.put(active(person(11), &[group(1)]));
    now.records.remove(&of(12));
    comes(&site, &copied, &now, 8);
    revoked(&mut now, Prefix::whole(&of(13)), 9);
    let place = Place(1, 1, 0, 0);
    let grant = place.path(&object(1));
    revoked(&mut now, Prefix::new(&grant, 200).unwrap(), 9);
    comes(&site, &copied, &now, 9);

    let all = [of(10), of(11), of(12), of(13), of(15), grant, of(99)];
    let octets = all.map(|path| path.octets());
    use Fate as F;
    let mut told = |since| client.fates(since, &octets).unwrap();
    let was = F::WAS_REVOKED;
    let (no, gone, up) = (F::SAME, F::GONE, F::REVOKED_ABOVE);
    // In the order asked.
    let since_7 = vec![no, F::CHANGED, gone, F::REVOKED, was, up, gone];
    assert_eq!(told(7), (9, false, since_7));
    let since_8 = vec![no, no, gone, F::REVOKED, was, up, gone];
    assert_eq!(told(8), (9, false, since_8));
    assert_eq!(told(9), (9, false, vec![no, no, gone, was, was, was, gone]));
    // From before all that it knows.
    let changed = F::CHANGED;
    let since_6 = vec![changed, changed, gone, F::REVOKED, was, up, gone];
    assert_eq!(told(6), (9, true, since_6));
    let (epoch, rules, each) = told(0);
    assert!(epoch == 9 && rules && !each.contains(&no) && !each.contains(&was));
    // Nothing asked.
    assert_eq!(client.fates(9, &[]).unwrap(), (9, false, vec![]));
}

/// A policy, or a schema's fragment: a new one, another one, one that is gone
/// and one that was revoked.
#[test]
fn the_rules() {
    let mut now = tree();
    let (site, copied) = ready(now.clone(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let mut rules = |now: &Flat, epoch: u64| {
        comes(&site, &copied, now, epoch);
        let (_, before, _) = client.fates(epoch - 1, &[]).unwrap();
        let (_, after, _) = client.fates(epoch, &[]).unwrap();
        assert!(!after);
        before
    };
    now.put(active(person(40), &[]));
    assert!(!rules(&now, 8));
    let one = policy("one", &everybody());
    let at = one.0;
    now.put(one);
    assert!(rules(&now, 9));
    now.put(policy("one", &text("permit", "1 == 1")));
    assert!(rules(&now, 10));
    now.records.remove(&at);
    assert!(rules(&now, 11));
    now.put(policy("one", &everybody()));
    assert!(rules(&now, 12));
    revoked(&mut now, Prefix::whole(&at), 13);
    assert!(rules(&now, 13));
    now.put(fragment(99, "namespace a.b { entity c; }"));
    assert!(rules(&now, 14));
    now.put(active(person(41), &[]));
    assert!(!rules(&now, 15));
}

/// After a fork, or a tree that goes back, everything may be another.
#[test]
fn a_fork() {
    let mut now = tree();
    now.put(active(person(10), &[]));
    revoked(&mut now, Prefix::whole(&path(person(11))), 5);
    let (site, copied) = ready(now.clone(), 20);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    for epoch in [20, 12] {
        comes(&site, &copied, &now, epoch);
        for since in [0, 1, epoch] {
            assert_eq!(client.fate(since, &path(person(10))), Fate::CHANGED);
            assert_eq!(client.fate(since, &path(person(11))), Fate::REVOKED);
            assert!(client.fates(since, &[]).unwrap().1);
        }
    }
    // One that has seen the higher epoch waits, and the replica looks.
    let looks = copied.borrow().changes;
    assert_eq!(client.fates(20, &[]).unwrap_err().name, "TreeTooStale");
    assert_eq!(copied.borrow().changes, looks + 1);
    // Past the old epochs all is as always.
    comes(&site, &copied, &now, 21);
    now.put(active(person(12), &[]));
    comes(&site, &copied, &now, 22);
    assert_eq!(client.fate(21, &path(person(10))), Fate::SAME);
    assert_eq!(client.fate(21, &path(person(11))), Fate::WAS_REVOKED);
}

/// As many as one question holds, which is a long message.
#[test]
fn many_paths_and_what_isnt_one() {
    let (site, _) = ready(tree(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let mut octets: Vec<_> = (0..511).map(|n| path(person(n)).octets()).collect();
    octets.push(Key::Realm.path().octets());
    let (_, _, fates) = client.fates(7, &octets).unwrap();
    assert_eq!(fates.len(), 512);
    let there = fates.iter().filter(|fate| **fate == Fate::SAME).count();
    // The two people of the realm, and no record of the realm's own.
    assert!((1..10).contains(&there), "{there}");
    octets.push(path(person(1)).octets());
    client.fates(7, &octets).unwrap_err();
    // There is no such tree.
    octets.truncate(3);
    octets[1][0] = 0xff;
    let bad = client.fates(7, &octets).unwrap_err();
    assert_eq!(bad.name, format!("bad {}", 2));
}

// ---- The realm --------------------------------------------------------------

fn token_key(slot: u8, octet: u8) -> (Path, Vec<u8>) {
    let key = [octet; TOKEN_KEY_LEN];
    let record = Entry::TokenKey(TokenKey {
        slot,
        key: Bytes::Borrowed(&key),
        unknown_: unknown(),
    });
    let path = Key::TokenKey(TokenSlot::new(slot).unwrap()).path();
    (path, encode(&record).unwrap())
}

#[test]
fn the_realm_and_its_keys() {
    let mut now = tree();
    now.put(realm_record(object(1)));
    now.put(token_key(2, 0xb2));
    let (site, copied) = ready(now.clone(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let (epoch, domain, keys) = client.realm().unwrap();
    let (_, record) = realm_record(object(1));
    let Entry::Realm(record) = decode(&record).unwrap() else {
        panic!("no realm");
    };
    assert_eq!((epoch, domain), (7, record.domain.to_string()));
    let key = |slot, octet| (slot, vec![octet; TOKEN_KEY_LEN]);
    assert_eq!(keys, [key(2, 0xb2)]);
    // All four, which is a long answer.
    for (slot, octet) in [(1, 0xa1), (3, 0xc3), (4, 0xd4)] {
        now.put(token_key(slot, octet));
    }
    comes(&site, &copied, &now, 8);
    let (epoch, _, keys) = client.realm().unwrap();
    let all = [key(1, 0xa1), key(2, 0xb2), key(3, 0xc3), key(4, 0xd4)];
    assert_eq!((epoch, &keys[..]), (8, &all[..]));
    // One is gone, and one can't be read.
    now.records.remove(&token_key(2, 0).0);
    now.put((token_key(3, 0).0, b"nothing".to_vec()));
    comes(&site, &copied, &now, 9);
    let (epoch, _, keys) = client.realm().unwrap();
    assert_eq!((epoch, keys), (9, vec![key(1, 0xa1), key(4, 0xd4)]));
}

// ---- Directories ------------------------------------------------------------

/// A question about an object in this directory.
fn in_directory(n: u64) -> Value {
    let mut request = asked(LOOK);
    request["resource"]["properties"] = json!({ "@parents": [entity(BOX, object(n))] });
    request
}

#[track_caller]
fn permits(client: &mut Client, request: &Value) -> bool {
    client.one(request).unwrap().contains("\"decision\":true")
}

#[test]
fn a_directory_counts_at_once() {
    let (site, _) = ready(tree(), 7);
    let mut names = site.client(0);
    let mut other = site.manager(1).open(Some(&["decide"])).unwrap();
    assert!(permits(&mut other, &asked(LOOK)));
    assert!(!permits(&mut other, &in_directory(20)), "nobody told of it");
    names.begin_again();
    names.place(object(20), BOX, Some(object(21))).unwrap();
    assert!(
        !permits(&mut other, &in_directory(20)),
        "its own is missing"
    );
    names.place(object(21), BOX, None).unwrap();
    assert!(permits(&mut other, &in_directory(20)));
    names.done();
    names.remove(object(21)).unwrap();
    assert!(!permits(&mut other, &in_directory(20)));
    names.place(object(20), BOX, None).unwrap();
    assert!(permits(&mut other, &in_directory(20)));
    // What it said before is worth nothing.
    names.begin_again();
    assert!(!permits(&mut other, &in_directory(20)));
    names.place(object(20), BOX, None).unwrap();
    assert!(permits(&mut other, &in_directory(20)));
    let moves = names.newest().unwrap().moves;
    names.done();
    assert_eq!(names.newest().unwrap().moves, moves);
    names.begin_again();
    names.done();
    assert_eq!(names.newest().unwrap().moves, moves + 1);
}

#[test]
fn what_isnt_placed() {
    let (site, _) = ready(tree(), 7);
    let mut names = site.client(0);
    let other = "org.example.other";
    let no = refused(Unplaced::NOT_YOURS);
    assert_eq!(names.place(object(20), other, None), no);
    names.place(object(20), BOX, None).unwrap();
    // Another role with the right, for its own type.
    let mut others = site.client(2);
    assert_eq!(others.place(object(20), other, None), no);
    assert_eq!(others.remove(object(20)), no);
    others.place(object(30), other, Some(object(20))).unwrap();
    assert_eq!(names.remove(object(30)), no);
    let below = Some(object(30));
    let circle = refused(Unplaced::CIRCLE);
    assert_eq!(names.place(object(20), BOX, below), circle);
    for n in 0..64 {
        let parent = (n > 0).then(|| object(99 + n));
        names.place(object(100 + n), BOX, parent).unwrap();
    }
    let last = Some(object(163));
    let deep = refused(Unplaced::TOO_DEEP);
    assert_eq!(names.place(object(164), BOX, last), deep);
    for n in 66..DIRECTORIES as u64 {
        names.place(object(1_000 + n), BOX, None).unwrap();
    }
    let full = refused(Unplaced::FULL);
    assert_eq!(names.place(object(9_999), BOX, None), full);
    assert_eq!(others.place(object(9_999), other, None), full);
    assert!(permits(&mut names, &in_directory(163)));
}

/// Neither the policies nor a tree are needed.
#[test]
fn directories_before_there_is_a_tree() {
    let (site, copied) = site::site(tree(), 7);
    copied.borrow_mut().stale = Some(300);
    let mut names = site.client(0);
    names.begin_again();
    names.place(object(20), BOX, None).unwrap();
    names.done();
    copied.borrow_mut().stale = None;
    site.settle();
    assert!(permits(&mut names, &in_directory(20)));
}

// ---- Who, and when ----------------------------------------------------------

#[test]
fn who_may_follow_and_who_may_place() {
    let (site, _) = ready(tree(), 7);
    let opens = |grant, groups: &[&str]| site.manager(grant).open(Some(groups)).is_ok();
    // A role that may neither search nor place.
    assert!(opens(1, &["follow"]) && opens(1, &["decide", "follow"]));
    assert!(!opens(1, &["place"]) && !opens(1, &["follow", "place"]));
    assert!(opens(0, &["place"]) && opens(2, &["place", "follow"]));
    // One that the table doesn't have, and none.
    for grant in [3, 4] {
        assert!(!opens(grant, &["follow"]) && !opens(grant, &["place"]));
    }
    // A session has its groups alone.
    let calls = || site.pdp.borrow().counts().calls;
    let before = calls();
    let mut follows = site.manager(1).open(Some(&["follow"])).unwrap();
    follows.one(&asked(LOOK)).unwrap_err();
    follows.place(object(20), BOX, None).unwrap_err();
    let mut decides = site.manager(1).open(Some(&["decide"])).unwrap();
    decides.newest().unwrap_err();
    decides.realm().unwrap_err();
    decides.fates(0, &[]).unwrap_err();
    assert_eq!(calls(), before);
}

/// While the policies of a new tree are read, a manager hears which it is.
#[test]
fn it_doesnt_wait_for_the_policies() {
    let (site, copied) = ready(tree(), 7);
    let mut client = site.client(0);
    let points = client.points();
    let k = client.thread().clone();
    let last = k.count(points).unwrap();
    let mut now = tree();
    now.put(policy("one", &everybody()));
    copied.borrow_mut().coming = Some((now, 8));
    while k.count(points).unwrap() == last {
        site.round();
    }
    assert_eq!(site.pdp.borrow().state(), State::Reading);
    assert_eq!(client.newest().unwrap().epoch, 8);
    // Each call lets the server read a text more.
    if site.pdp.borrow().state() == State::Reading {
        assert_eq!(client.one(&asked(LOOK)).unwrap_err().name, "Overloaded");
    }
    site.settle();
    assert!(permits(&mut client, &asked(LOOK)));
}

/// Whoever used up its time waits here too.
#[test]
fn its_time_counts() {
    let (site, _) = ready(tree(), 7);
    let mut client = site.client(0);
    let cost = cost::QUESTION.as_millis() as u64;
    site.says.borrow_mut().costs.insert(Piece::Static, cost);
    let mut calls = 0;
    while client.one(&asked(LOOK)).is_ok() {
        calls += 1;
        assert!(calls < 10, "it never ends");
    }
    site.says.borrow_mut().costs.clear();
    assert_eq!(client.newest().unwrap_err().name, "Overloaded");
    let placed = client.place(object(20), BOX, None);
    assert_eq!(placed, Err("Overloaded".to_owned()));
    // Another one doesn't.
    let mut other = site.manager(1).open(Some(&["follow"])).unwrap();
    assert_eq!(other.newest().unwrap().epoch, 7);
}

/// After a restore of the machine nothing is answered any more.
#[test]
fn a_restore_ends_this_too() {
    let (site, _) = ready(tree(), 7);
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    client.newest().unwrap();
    site.restores.set(Some(4));
    assert_eq!(client.newest().unwrap_err().name, "Internal");
    assert!(site.ended.get().is_some());
}

// ---- The node's copy of a tree ----------------------------------------------

/// The same with `aspis-tree-replica`, over a model of the tree's service.
#[test]
fn with_a_replica() {
    use replica::authz::{
        papers::{DOMAIN, ROOT_CER},
        records::{Ask as Change, Asks, realm},
    };
    let model = replica::model::Model::new(replica::papers::Papers::first());
    let make = |changes: Vec<Change>| model.at().make(&Asks::new(changes));
    let put = |(path, record), was| Change::put(path, record, was);
    let (ada, bob) = (active(person(60), &[]), active(person(61), &[]));
    make(vec![put(ada.clone(), None), put(bob.clone(), None)]);
    let epoch = model.at().epoch();
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let roots = Roots::new(model.clone(), number, &pins, 1).unwrap();
    model.hook(|_, _, _| replica::model::Fate::Refused(Refused::NotNow));
    let site = Site::new(|_| Replica::new(roots, BOUNDS, 1));
    let rounds = || (0..100).for_each(|_| site.round());
    rounds();
    // There is no tree yet, but the eventcount is there.
    let mut client = site.manager(1).open(Some(&["follow"])).unwrap();
    let points = client.points();
    let k = client.thread().clone();
    assert_eq!(k.count(points), Some(0));
    assert_eq!(client.newest().unwrap_err().name, "TreeTooStale");
    model.all_well();
    site.advance();
    rounds();
    assert_eq!(k.count(points), Some(1));
    let first = client.newest().unwrap();
    // The realm's record says 600 seconds.
    assert_eq!((first.epoch, first.staleness), (epoch, 600_000_000_000));
    assert_eq!(client.realm().unwrap().1, DOMAIN);
    assert_eq!(client.fate(epoch, &ada.0), Fate::SAME);

    let count = k.count(points).unwrap();
    let new = active(person(60), &[group(1)]);
    make(vec![put(new, Some(ada.1.clone()))]);
    site.advance();
    rounds();
    assert_eq!(k.count(points), Some(count + 1));
    let later = client.newest().unwrap();
    assert!(later.epoch == epoch + 1 && later.root != first.root);
    assert_eq!(client.fate(epoch, &ada.0), Fate::CHANGED);
    assert_eq!(client.fate(epoch, &bob.0), Fate::SAME);
    assert_eq!(client.fate(epoch + 1, &ada.0), Fate::SAME);
}
