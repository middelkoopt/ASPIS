// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The largest sets that the service takes, on a tree near its limit (the boot
//! test's run `authz-full`). The first boot founds a realm, and the runner ends
//! the machine. `tools/authz-replay` then fills the tree with some 13,000
//! policies and 2,000 certificates (its `fill.rs`), and the second boot sends
//! the sets.
//!
//! Each has to fit into the time that the storage server has for its pages.
//! The service itself says in a test build how long each part took.

use super::alloc::{format, vec, vec::Vec};
use core::num::NonZeroU32;

use aspis_interfaces::aspis::authz::v1::types::Phase;
use aspis_object_id::ObjectId;
use aspis_tree::{
    Key, hash,
    key::IssuerPart,
    record::{Certificate, Date, Entry, StaticPolicy},
};
use idl_rt::view::{Array, Seq};

use super::{
    SET, again, client,
    founding::{self, Keys},
    realm::{now_ms, person},
    sets::{self, Change, encoded, submit},
    status, u, until,
};
use crate::{Process, stay};

/// The longest request: 64 records of 2 KB, and where they go.
const LONG: usize = 163_840;
/// How many changes a set may have.
const MOST: u32 = 64;
/// How many of the certificates that lie deepest one set deletes. On the host 53
/// were taken, with 448 pages, before the writer had used up the free nodes.
const GONE: u32 = 50;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.ready();
    let mut registry = client::<SET>(p, "registry");
    let s = until(&mut registry, "started", |s| s.phase != Phase::STARTING);
    if s.phase == Phase::NO_REALM {
        let ids = again::found(p).ids;
        say!(p, "the realm's ID is {}", again::hex(ids.realm.as_octets()));
        say!(p, "the runner may fill the tree");
        stay();
    }
    assert!(s.phase == Phase::SERVING && s.epoch > 200, "{s:?}");
    let realm = again::realm(&s);
    say!(p, "the tree is full, at epoch {}", s.epoch);

    let mut epoch = s.epoch;
    let mut took = |p: &Process<'_, '_>, what: &str, from: u64, is: Result<u64, sets::No>| {
        epoch += 1;
        assert_eq!(is, Ok(epoch), "{what}");
        say!(p, "{what} took {} ms", now_ms(p) - from);
    };
    let from = now_ms(p);
    let new = vec![sets::principal(&person(&realm, 1), None)];
    took(
        p,
        "a set of one person",
        from,
        submit(&mut registry, new, None),
    );
    let (from, is) = long_records(p);
    took(p, "64 records of 2 KB", from, is);
    let mut ca = client::<SET>(p, "ca");
    let rpc_ca = founding::ids(Keys::new(p).node()).rpc_ca;
    let from = now_ms(p);
    let gone = (0..GONE).map(|week| deepest(&rpc_ca, week)).collect();
    took(p, "50 deep deletions", from, submit(&mut ca, gone, None));
    let from = now_ms(p);
    let new = vec![sets::principal(&person(&realm, 2), None)];
    took(p, "one more person", from, submit(&mut registry, new, None));
    assert_eq!(status(&mut registry).phase, Phase::SERVING);
    say!(p, "the full tree took the largest sets");
    stay()
}

/// The session goes with this function's frame, whose size is the request's.
#[inline(never)]
fn long_records(p: &mut Process<'_, '_>) -> (u64, Result<u64, sets::No>) {
    let mut policy = client::<LONG>(p, "policy");
    let text = "x".repeat(2_000);
    let of = |n: u32| {
        let name = format!("long-{n}");
        let record = encoded(&Entry::Policy(StaticPolicy {
            name: name.as_str().into(),
            text: text.as_str().into(),
            unknown_: u(),
        }));
        Change::Put(Key::policy(&name).path(), record)
    };
    let changes: Vec<_> = (0..MOST).map(of).collect();
    let from = now_ms(p);
    (from, submit(&mut policy, changes, None))
}

/// The deletion of a certificate that `tools/authz-replay/src/fill.rs` put
/// beneath 30 branches. It has to be the same record here.
fn deepest(issuer: &ObjectId, week: u32) -> Change {
    let week = 3_000 + week;
    let mut serial = [3; 16];
    serial[8..].fill(0);
    let date = |seconds| Date { seconds, nanos: 0 };
    let record = encoded(&Entry::Certificate(Certificate {
        issuer: issuer.octets(),
        serial: Array(Seq::Slice(&serial)),
        principal: issuer.octets(),
        key: Array(Seq::Slice(&[5; 32])),
        signed_part: Array(Seq::Slice(&[6; 32])),
        not_before: date(0),
        not_after: date(i64::from(week) * 604_800),
        profile: 1,
        unknown_: u(),
    }));
    let Some(week) = NonZeroU32::new(week) else {
        panic!("week 0");
    };
    let key = Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week,
        serial,
    };
    Change::Delete(key.path(), hash::record(&record).octets())
}
