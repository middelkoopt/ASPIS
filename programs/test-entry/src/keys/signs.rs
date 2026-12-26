// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that needs the node's operational key (C25). It is ready before
//! the node has one, waits until it has, and lets it sign. Whenever the key
//! service has another run, it does all of that again.
//!
//! **With `refused`** it expects a service that can't open its slot instead: the
//! node has no identity, and the client gets no key ([`refused`]).
//!
//! **What it says of the node and its keys** has to be the same each time, in
//! this boot and in the next one of the disk. `xtask/src/boot_test.rs`
//! compares the lines.

use alloc::vec::Vec;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::keys::manage::v1::{
    methods as managing,
    types::{Phase, Problem, Which, u2},
};
use aspis_object_id::Uuid;
use aspis_rt::time;
use aspis_x509::genesis::verify_genesis;
use aspis_x509::{Certificate, RealmDomain, UnixTime};
use idl_rt::view::Str;

use super::{
    Changes, Manager, Refused, Room, Status, alloc, check, count, hex, manager, public_key, sign,
    signer, status, text, u,
};
use crate::{Process, opts, sleep_ms, stay};

/// The runs of the service that it meets at the most, with two sessions each.
const RUNS: u64 = 5;
const REALM: &str = "realm.example";
/// Any date: this node has no clock yet.
const NOW: i64 = 1_798_000_000;
const MESSAGE: &[u8] = b"signs: the message of the boot test";

/// What must stay the same.
#[derive(PartialEq, Eq)]
struct Known {
    node: Uuid,
    genesis: Vec<u8>,
    operational: Vec<u8>,
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut room = Room::new(p, 2 * RUNS);
    let began = now_ms();
    let mut known: Option<Known> = None;
    // Nothing in the boot waits for a key.
    p.ready();
    let problem = match p.text("refused") {
        "" => None,
        "sealed" => Some(Problem::SEALED),
        "unknown_format" => Some(Problem::UNKNOWN_FORMAT),
        other => panic!("no problem is called {other}"),
    };
    if let Some(problem) = problem {
        refused(p, &mut room, problem);
    }
    loop {
        // None if the service ended meanwhile.
        let Some((is, mut manager)) = once(p, &mut room, began) else {
            sleep_ms(super::EVERY_MS);
            continue;
        };
        if let Some(before) = &known {
            assert!(*before == is, "the node has other keys than before");
            say!(p, "the same keys as before the restart");
        }
        known = Some(is);
        while status(&mut manager).is_some() {
            sleep_ms(super::EVERY_MS);
        }
        say!(p, "the service's run has ended");
    }
}

/// Waits until the service says that it has `problem`, and looks at what it
/// gives then.
fn refused(p: &mut Process<'_, '_>, room: &mut Room, problem: Problem) -> ! {
    let mut manager = manager(p, room);
    let Some(changes) = Changes::of(p.caller, &mut manager) else {
        panic!("no eventcount");
    };
    let s = loop {
        let seen = changes.now();
        match status(&mut manager).zip(seen) {
            Some((s, _)) if s.phase == Phase::FAILED => break s,
            Some((_, seen)) => changes.wait(seen, 60_000),
            None => panic!("the service doesn't answer"),
        }
    };
    assert_eq!(s.problem, Some(problem));
    assert_eq!((s.node, s.boots, s.incarnation), (None, 0, 0));
    assert_eq!(count(&mut manager), Some(0), "it has a key");
    assert_eq!(signer(p, "operational").err(), Some(Refused::NoKey));
    say!(p, "the service has no identity and gives no key");
    stay()
}

/// All of it with one run of the service.
fn once<'p>(p: &mut Process<'p, '_>, room: &mut Room, began: u64) -> Option<(Known, Manager<'p>)> {
    let mut manager = manager(p, room);
    let changes = Changes::of(p.caller, &mut manager)?;
    // Only to be read: on a slow machine the node may have its identity before
    // this client asks (`KEYS_FIRST` in `xtask/src/boot_test.rs`).
    if status(&mut manager)?.node.is_none() {
        say!(p, "is there before the node has an identity");
    }
    // The count is read first, so no change is missed.
    let (s, mut signer) = loop {
        let seen = changes.now()?;
        let s = status(&mut manager)?;
        assert_ne!(s.phase, Phase::FAILED, "the service gave up: {s:?}");
        match signer(p, "operational") {
            Ok(signer) => break (status(&mut manager)?, signer),
            Err(Refused::Gone) => return None,
            Err(Refused::NoKey) => changes.wait(seen, 60_000),
        }
    };
    room.give(&mut signer.channel);
    say!(
        p,
        "there is a key {} ms after this client's start",
        now_ms() - began
    );

    let (genesis, genesis_key) = public_key(&mut manager, None)?;
    let id = {
        let req = aspis_interfaces::aspis::keys::v1::methods::info::Request { unknown_: u() };
        signer.info(&opts(), req).ok()?.key
    };
    let (operational, key) = public_key(&mut manager, Some(id))?;
    assert_ne!(genesis, operational);
    let (before, signature) = (now_ms(), sign(&mut signer, MESSAGE)?);
    let signed = now_ms();
    check(&key, MESSAGE, &signature);
    let (took, checks) = (signed - before, now_ms() - signed);
    say!(
        p,
        "a signature took {took} ms, and its two checks {checks} ms"
    );

    let node = certificate(&mut manager, &genesis_key, &operational)?;
    let Status {
        boots,
        counted,
        incarnation,
        detects,
        ..
    } = s;
    assert_eq!(s.node, Some(node), "the certificate is another node's");
    assert_eq!(incarnation, 1, "the node had another identity before");
    say!(p, "the node is {}", text(node));
    let [genesis_is, operational_is] = [&genesis, &operational].map(|k| hex(&sha3_256(k)));
    say!(p, "its genesis key is {genesis_is}");
    say!(p, "its operational key is {operational_is}");
    say!(
        p,
        "started {boots} times, counted: {counted}, signs: {detects}"
    );
    say!(p, "the key signed, and the genesis key vouches for it");
    let known = Known {
        node,
        genesis,
        operational,
    };
    Some((known, manager))
}

/// Has the genesis key vouch for the operational one, and checks that as a
/// server of the realm would. Returns the node's UUID, which follows from the
/// genesis key.
pub(super) fn certificate(
    manager: &mut Manager<'_>,
    genesis: &CompositeVerifyingKey,
    operational: &[u8],
) -> Option<Uuid> {
    let req = managing::certify_node::Request {
        realm: Str::Borrowed(REALM),
        at: u2::Date {
            seconds: NOW,
            nanos: 0,
        },
        emergency: None,
        which: Which::OPERATIONAL,
        unknown_: u(),
    };
    let der = match manager.certify_node(&opts(), req) {
        Ok(r) => r.certificate.to_vec(),
        Err(e) if e.app().is_some() => panic!("no certificate: {e:?}"),
        Err(_) => return None,
    };
    let certificate = match Certificate::decode(&der) {
        Ok(c) => c,
        Err(e) => panic!("no certificate: {e:?}"),
    };
    let (Ok(realm), Ok(now)) = (RealmDomain::parse(REALM), UnixTime::new(NOW)) else {
        panic!("no realm or no date");
    };
    let says = match verify_genesis(&certificate, genesis, &realm, now) {
        Ok(s) => s,
        Err(e) => panic!("a wrong certificate: {e:?}"),
    };
    assert_eq!(says.key().to_bytes()[..], *operational);
    let late = UnixTime::new(NOW + 8 * 86_400);
    let late = late.map(|at| verify_genesis(&certificate, genesis, &realm, at).is_err());
    assert_eq!(late, Ok(true), "it holds for more than a week");
    Some(says.node())
}

pub(super) fn now_ms() -> u64 {
    let (now, hz) = (time::now().unwrap_or(0), time::frequency().unwrap_or(1));
    now / (hz / 1_000).max(1)
}
