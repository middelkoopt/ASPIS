// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager's check (`aspis-enforce`, C39a) joined with the real policy
//! decision point, on the model of the kernel: a server of boxes and what is
//! in them, with a client that shows real tokens. The policy that holds tokens
//! to their scopes is the one that ships.
//!
//! What a session's life looks like in every other way is tested in
//! `crates/enforce`, against a stand-in for the policy decision point.

mod common;
mod shop;
mod site;

use std::{cell::RefCell, collections::BTreeMap, rc::Rc, time::Instant};

use aspis_session::{Kernel as _, Until, shown::NotShown};
use aspis_tree::{
    Key, Path, Prefix,
    key::TokenSlot,
    record::{PrincipalKind, PrincipalState},
};
use common::*;
use idl_rt::{rpc::v1::types::SessionEnd, view::Str};
use shop::*;
use site::*;

/// A realm in which Ann has that right on this object, and the grant's place.
fn with_a_right_on(on: u64) -> (Flat, Path) {
    let mut realm = people();
    let looks = looks(&mut realm);
    let at = realm.grant_on(object(on), Place(1, 1, 0, 0), person(ANN), looks, 0, None);
    (realm.tree, at)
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

// ---- The tests --------------------------------------------------------------

/// A right on a box two levels up is enough, for whom it is and for nobody
/// else. A program that shows nobody's token gets nothing, whatever it is
/// given, since the policy that ships holds it to scopes that it has not.
#[test]
fn a_right_on_a_box_above() {
    let (mut tree, _) = with_a_right_on(FAR);
    let everything = text("permit", "principal == aspis::principal::\"SHELL\"");
    let shell = person(SHELL).to_string();
    tree.put(policy("the-shell", &everything.replace("SHELL", &shell)));
    let (site, _) = ready(tree, 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.binds(BOB).err(), Some("no_such_object"));
    assert!(matches!(
        shop.bind(None),
        Err(NotShown::Call {
            error: "no_such_object",
            ..
        })
    ));
    assert_eq!(shop.store.borrow().looked, 1);
}

/// A box moves to where Ann has no right, and back. The session is asked about
/// each time, and nothing is given in between.
#[test]
fn a_box_moves() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree, 7);
    let mut names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    // The same parent under another one: still below.
    moves(&mut names, NEAR, None);
    moves(&mut names, NEAR, Some(FAR));
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().kept, 1);
    moves(&mut names, NEAR, Some(ELSEWHERE));
    let mut late = shop.binds(ANN).err();
    assert_eq!(late.take(), Some("no_such_object"));
    assert_eq!(ann.looks(&shop.k), REVOKED);
    // It is no longer there to come back to.
    moves(&mut names, NEAR, Some(FAR));
    assert_eq!(shop.store.borrow().looked, 2);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    // The thing itself moves, which the manager knows.
    shop.put_into(FAR);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    shop.put_into(ELSEWHERE);
    assert_eq!(ann.looks(&shop.k), REVOKED);
}

/// The policy decision point starts again, and knows no box until the name
/// service has said where they are. Until then nobody gets in. A session that
/// was open goes on if nobody was asked about it before that. Asked sooner, it
/// ends (`the_policy_decision_point_starts_again` in `crates/enforce`).
#[test]
fn a_new_run_knows_no_box() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree.clone(), 7);
    let names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    site.die();
    drop(names);
    let (site, _) = again(&site, tree, 7);
    assert_eq!(shop.binds(ANN).err(), Some("no_such_object"));
    let mut names = site.client(0);
    fill(&mut names, &PLACES);
    let mut again = shop.binds(ANN).unwrap();
    assert_eq!(again.looks(&shop.k), Got::Seen);
    // Nobody used the first one meanwhile.
    assert_eq!(ann.looks(&shop.k), Got::Seen);
}

/// A new tree ends the sessions that rest on what it revokes, and no others.
/// One that only changes something is asked about.
#[test]
fn a_new_tree_ends_the_right_sessions() {
    let mut realm = people();
    let looks = looks(&mut realm);
    let anns = realm.grant_on(object(FAR), Place(1, 1, 0, 0), person(ANN), looks, 0, None);
    realm.grant_on(object(FAR), Place(1, 2, 0, 0), person(BOB), looks, 0, None);
    let mut tree = realm.tree;
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    let mut bob = shop.binds(BOB).unwrap();
    // Somebody else is new. Nobody is asked about.
    let asked = shop.counts().batches;
    tree.put(active(person(70), &[]));
    comes(&site, &copied, &tree, 8);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().batches, asked);
    // Bob is in another group.
    tree.put(active(person(BOB), &[group(1)]));
    comes(&site, &copied, &tree, 9);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!((shop.counts().batches, shop.counts().kept), (asked + 1, 1));
    // Ann's right is revoked, and the idle manager ends her session by itself.
    revoked(&mut tree, Prefix::whole(&anns), 10);
    comes(&site, &copied, &tree, 10);
    shop.idle(2);
    assert_eq!(shop.counts().revoked, 1);
    // The session is gone, so nobody is there to say why.
    assert!(matches!(ann.once().0, Got::Over(_)));
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!(shop.binds(ANN).err(), Some("no_such_object"));
    // The realm has another key for tokens.
    tree.records
        .remove(&Key::TokenKey(TokenSlot::new(1).unwrap()).path());
    comes(&site, &copied, &tree, 11);
    assert_eq!(bob.looks(&shop.k), REVOKED);
    assert_eq!(shop.binds(BOB).err(), Some("token_rejected"));
}

/// The owner of the thing is suspended, and later active again. Nobody else's
/// session ends, whoever else has a right gets in, and the owner has nothing
/// while it lasts (ADR 0085, rules 8 and 13). Removed, he closes nothing to
/// the others either.
#[test]
fn an_owner_is_suspended() {
    let mut realm = people();
    let looks = looks(&mut realm);
    for (n, who) in [(1, ANN), (2, BOB)] {
        realm.grant_on(object(FAR), Place(1, n, 0, 0), person(who), looks, 0, None);
    }
    let bob_is = |state| principal(person(BOB), PrincipalKind::PERSON, state, &[]);
    let mut tree = realm.tree;
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let owner = (object(THING), person(BOB));
    shop.store.borrow_mut().owners = BTreeMap::from([owner]);
    let mut ann = shop.binds(ANN).unwrap();
    let mut bob = shop.binds(BOB).unwrap();
    assert_eq!(bob.looks(&shop.k), Got::Seen);

    tree.put(bob_is(PrincipalState::SUSPENDED));
    comes(&site, &copied, &tree, 8);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), REVOKED);
    let counts = shop.counts();
    assert_eq!((counts.kept, counts.denied, counts.revoked), (1, 1, 0));
    assert_eq!(shop.binds(BOB).err(), Some("no_such_object"));
    let mut late = shop.binds(ANN).unwrap();
    assert_eq!(late.looks(&shop.k), Got::Seen);

    tree.put(bob_is(PrincipalState::ACTIVE));
    comes(&site, &copied, &tree, 9);
    let mut bob = shop.binds(BOB).unwrap();
    for session in [&mut ann, &mut late, &mut bob] {
        assert_eq!(session.looks(&shop.k), Got::Seen);
    }
    assert_eq!((shop.counts().kept, shop.counts().denied), (3, 1));

    revoked(&mut tree, Prefix::whole(&path(person(BOB))), 10);
    comes(&site, &copied, &tree, 10);
    for session in [&mut ann, &mut late] {
        assert_eq!(session.looks(&shop.k), Got::Seen);
    }
    assert_eq!(bob.looks(&shop.k), REVOKED);
    let counts = shop.counts();
    assert_eq!((counts.kept, counts.denied, counts.revoked), (5, 1, 1));
}

/// A policy changes, and all of 64 sessions have to be asked about again. That
/// is one call about all of their paths and one question for each, which the
/// idle manager asks one after another. How long it takes here is for people to
/// read: the model of the kernel is most of it.
#[test]
#[expect(clippy::print_stderr, reason = "a measurement")]
fn many_sessions_are_asked_about_again() {
    const MANY: usize = 64;
    let (mut tree, _) = with_a_right_on(FAR);
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let began = Instant::now();
    let mut all: Vec<_> = (0..MANY).map(|_| shop.binds(ANN).unwrap()).collect();
    let bound = began.elapsed();
    let before = shop.counts();
    tree.put(policy("another", &text("forbid", "1 == 2")));
    comes(&site, &copied, &tree, 8);
    let began = Instant::now();
    shop.idle(5);
    let took = began.elapsed();
    let after = shop.counts();
    assert_eq!(after.kept - before.kept, MANY as u64);
    assert_eq!(after.batches - before.batches, MANY as u64);
    assert_eq!(after.looks - before.looks, 1);
    eprintln!("{MANY} binds took {bound:?}, and asking again about all {took:?}");
    for ann in &mut all {
        assert_eq!(ann.once().0, Got::Seen);
    }
    assert_eq!(shop.counts().batches, after.batches);
}

/// Nobody new gets in without the policy decision point. Who is in goes on
/// until the tree is no longer confirmed.
#[test]
fn a_dead_policy_decision_point() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree, 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    site.die();
    let died = shop.k.now();
    let bind = shop.bind(Some(ANN)).err();
    assert!(
        matches!(bind, Some(NotShown::Call { error, .. }) if error == "overloaded"),
        "{bind:?}"
    );
    let mut last = died;
    let end = loop {
        match ann.once() {
            (Got::Seen, _) => last = shop.k.now(),
            (Got::Later, _) => {}
            (Got::Over(why), _) => break why,
        }
        shop.idle(5);
        assert!(shop.k.now() < died + 700 * S, "it never ends");
    };
    // The idle manager may have ended it before she looked again. Then her
    // capability is gone, and nobody is there to say why. The manager knows.
    assert!(
        [SessionEnd::EXPIRED, SessionEnd::UNKNOWN].contains(&end),
        "{end:?}"
    );
    let counts = shop.counts();
    assert_eq!((counts.late, counts.revoked, counts.denied), (1, 0, 0));
    // Its tokens hold for 600 s, and so does a tree without a word.
    let went_on = (last - died) / S;
    assert!((500..=600).contains(&went_on), "{went_on} s");
}

/// A renewal with new tokens, over the real thing.
#[test]
fn a_session_is_renewed() {
    let (mut tree, _) = with_a_right_on(FAR);
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &PLACES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    let first = ann.lasts;
    // The tree is confirmed by a new epoch now and then.
    for epoch in 8..11 {
        shop.idle(100);
        tree.put(active(person(70 + epoch), &[]));
        comes(&site, &copied, &tree, epoch);
        assert_eq!(ann.looks(&shop.k), Got::Seen);
    }
    let groups = [Str::from("read")];
    let mut by = shop.who(Some(ANN));
    let renewed = ann
        .binder
        .renew(&wanted(&groups), first.number, &mut by, Until::Never)
        .unwrap();
    assert!(renewed.number == first.number && renewed.ends > first.ends + 250 * S);
    for epoch in 11..14 {
        shop.idle(130);
        tree.put(active(person(70 + epoch), &[]));
        comes(&site, &copied, &tree, epoch);
    }
    assert!(shop.k.now() > first.ends);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().renewed, 1);
    shop.idle(1_000);
    assert!(matches!(ann.looks(&shop.k), Got::Over(_)));
}
