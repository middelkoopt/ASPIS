// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The largest sets that the service takes, on a tree near its limit (the boot
//! test's run `authz-full`). The first boot founds a realm, and the runner ends
//! the machine. `tools/authz-replay` then fills the tree with some 13,000
//! policies and 2,000 certificates (its `fill.rs`), and the second boot sends
//! the sets.
//!
//! On the machine that this was measured on, each fits into the time that the
//! service has to write it, and the storage server to store it. **On a slower one
//! it may not:** then it is refused, nothing of it is kept, and the same changes
//! go in by halves. That is what record 0091 promises a writer, and how large
//! the sets were is a measurement. The service itself says in a test build how
//! long each part took.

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
    Client, SET, again, client,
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
/// A set of no more than this many changes fits on any machine that a boot test
/// runs on. It takes less than a fifth of the time.
const FITS: u32 = 8;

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

    let epoch = s.epoch + 1;
    let from = now_ms(p);
    let new = vec![sets::principal(&person(&realm, 1), None)];
    assert_eq!(submit(&mut registry, new, None), Ok(epoch));
    say!(p, "a set of one person took {} ms", now_ms(p) - from);
    let epoch = long_records(p, epoch);
    let mut ca = client::<SET>(p, "ca");
    let rpc_ca = founding::ids(Keys::new(p).node()).rpc_ca;
    let gone = |week| deepest(&rpc_ca, week);
    let epoch = by_halves(p, &mut ca, "50 deep deletions", epoch, GONE, gone);
    let from = now_ms(p);
    let new = vec![sets::principal(&person(&realm, 2), None)];
    assert_eq!(submit(&mut registry, new, None), Ok(epoch + 1));
    say!(p, "one more person took {} ms", now_ms(p) - from);
    assert_eq!(status(&mut registry).phase, Phase::SERVING);
    say!(p, "the full tree took the largest sets");
    stay()
}

/// The session goes with this function's frame, whose size is the request's.
#[inline(never)]
fn long_records(p: &mut Process<'_, '_>, epoch: u64) -> u64 {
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
    by_halves(p, &mut policy, "64 records of 2 KB", epoch, MOST, of)
}

/// Makes the first `count` changes in as few sets as the service takes here, and
/// gives the epoch of the last. Each set makes one epoch after the newest, and
/// one that is refused makes none.
fn by_halves<const BUF: usize>(
    p: &Process<'_, '_>,
    client: &mut Client<'_, BUF>,
    what: &str,
    mut epoch: u64,
    count: u32,
    change: impl Fn(u32) -> Change,
) -> u64 {
    let (began, mut sets) = (now_ms(p), 0);
    // Where each part begins and ends, the next one last.
    let mut parts = vec![(0, count)];
    while let Some((start, end)) = parts.pop() {
        let size = end - start;
        let changes: Vec<_> = (start..end).map(&change).collect();
        let from = now_ms(p);
        let done = if size > FITS {
            sets::submit_large(client, changes)
        } else {
            submit(client, changes, None)
        };
        let ms = now_ms(p) - from;
        match done {
            Ok(made) => {
                epoch += 1;
                assert_eq!(made, epoch, "{what}");
                sets += 1;
                say!(p, "a set of {size} of them took {ms} ms");
            }
            Err(sets::No::NotNow(why)) if size > FITS => {
                say!(p, "a set of {size} was refused after {ms} ms: {why:?}");
                let s = status(client);
                assert_eq!((s.phase, s.epoch), (Phase::SERVING, epoch), "{what}");
                let middle = start + size / 2;
                parts.push((middle, end));
                parts.push((start, middle));
            }
            Err(e) => panic!("{what}: {e:?}"),
        }
    }
    say!(p, "{what} took {} ms, in {sets} sets", now_ms(p) - began);
    epoch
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
