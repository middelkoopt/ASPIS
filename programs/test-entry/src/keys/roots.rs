// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a ceremony does with a realm's root key, over sessions of the real
//! service (C35; ADR 0086, rules 16 to 18): the key is made, signs, is saved on
//! the second disk, read back, checked and ended, and is opened again from its
//! file. The script of the boot test `keys-root` is in
//! `xtask/src/boot_test.rs`, and what each step shows is there too.
//!
//! **The recovery key stays in this process.** It is on no disk and in no log,
//! and so are the file's octets in no log. The log has the digest of each
//! root's public key alone.
//!
//! **When all is done, no copy of a recovery key is left here in the open,**
//! as the ceremony's own program has to see to (the boot test
//! `keys-root-memory`):
//!
//! - every key is in a [`Zeroizing`](aspis_crypto::Zeroizing), whose drop
//!   clears it;
//! - each session clears its messages after a call that had one
//!   (`super::root_key`);
//! - the heap clears what it frees (`aspis_rt::heap`);
//! - the calls, the encoders and each move of a key leave copies on the stack.
//!   So all of the work is done in one frame, and the stack below that is
//!   overwritten after it. Copies are left there on purpose, so that the
//!   test fails without this ([`leave_copies`]).
//!
//! What stays is each key's complement, by which the harness knows what to look
//! for ([`keep`]).
//!
//! **While the root key is open there is one copy here, in a place of its own**
//! ([`Held`]), and the stack is cleared too. The last call before the memory is
//! written down gave the service the recovery key once more. So any other copy
//! that is found then is the service's, or of what is under it.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::hint::black_box;

use aspis_ceremony::disk::{self, Area, Body};
use aspis_crypto::composite::{CompositeVerifyingKey, prehash};
use aspis_crypto::hash::sha3_256;
use aspis_crypto::stack;
use aspis_interfaces::aspis::keys::manage::v1::{
    errors::Error,
    methods as managing,
    types::{Which, u1::WaitsFor, u2},
};
use aspis_session::Kernel as _;
use idl_rt::view::Str;

use super::root_key::{Public, Recovery, Refusal, RootKey, realm};
use super::scratch::Scratch;
use super::signs::now_ms;
use super::{Changes, Manager, Room, Status, alloc, check, hex, manager, status, u, until};
use crate::{Process, opts, sleep_ms, stay};

const MESSAGE: &[u8] = b"roots: the message of the boot test";
/// The realm of this client's root key. `leaves` has the first.
const MINE: u64 = 2;
/// How long a search takes at the least (`programs/key-service/src/test_keys.rs`).
const SEARCH_MS: u64 = 2_000;

/// How much of the stack is overwritten at the end. The work goes 65,704 octets
/// deep (measured in QEMU on 2026-12-26), and the thread has 256 KiB.
const WIPED: usize = 192 << 10;
/// The same while the root key is open, within the first.
const WIPED_BEFORE: usize = 128 << 10;
/// The complement of the 16 octets that are before the recovery keys'
/// complements in this process's memory (`xtask/src/root_key.rs`). The marker
/// itself is in no image.
const NOT_MARKER: &[u8; 16] = b"ASPIS-RECOVERY-K";

/// What is right before the recovery key that this process keeps
/// (`xtask/src/root_key.rs`).
const TAG: &[u8; 16] = b"ROOTS KEEPS THIS";

/// The recovery key that opens the file, in one piece with its tag, which
/// doesn't lie on two pages.
#[repr(C, align(64))]
struct Held {
    tag: [u8; 16],
    key: Recovery,
}

/// What there is of a root key outside the service.
struct Saved {
    public: Public,
    file: Vec<u8>,
    recovery: Box<Held>,
}

/// The sessions with one run of the service.
struct With<'p> {
    root: RootKey<'p>,
    manager: Manager<'p>,
    changes: Changes<'p>,
}

impl<'p> With<'p> {
    fn new(p: &Process<'p, '_>, room: &mut Room) -> With<'p> {
        let mut manager = manager(p, room);
        let Some(changes) = Changes::of(p.caller, &mut manager) else {
            panic!("the service ended");
        };
        With {
            root: RootKey::bind(p, room),
            manager,
            changes,
        }
    }

    /// Waits until `status` says `what`.
    fn until(&mut self, what: &str, is_so: impl Fn(&Status) -> bool) -> Status {
        match until(&mut self.manager, &self.changes, what, is_so) {
            Some(s) => s,
            None => panic!("the service ended before {what}"),
        }
    }

    fn status(&mut self) -> Status {
        match status(&mut self.manager) {
            Some(s) => s,
            None => panic!("the service ended"),
        }
    }

    /// No root key is there, and nothing of one can be had.
    fn has_none(&mut self) {
        assert!(!self.status().root_key, "a root key is there");
        let digest = prehash(MESSAGE);
        assert_eq!(self.root.sign(&digest), Err(Refusal::NoRoot));
        assert_eq!(self.root.sealed(), Err(Refusal::NoRoot));
        assert!(matches!(self.root.recovery(), Err(Refusal::NoRoot)));
        assert_eq!(self.root.emergency(), Err(Refusal::NoRoot));
    }

    /// The key signs, and its signature is good for its message alone.
    fn signs(&mut self, public: &Public) {
        let signature = done("a signature", self.root.sign(&prehash(MESSAGE)));
        match CompositeVerifyingKey::from_bytes(&public.key) {
            Ok(key) => check(&key, MESSAGE, &signature),
            Err(e) => panic!("no public key: {e:?}"),
        }
    }

    /// Opens the file, which gives the same key each time.
    fn opens(&mut self, saved: &Saved) {
        self.opens_last(saved);
        assert!(self.status().root_key);
    }

    /// The same, also while the key is open. The service gets no message after
    /// the one with the recovery key.
    fn opens_last(&mut self, saved: &Saved) {
        self.root.stage(&saved.file);
        let is = done("an open", self.root.open(&saved.file, &saved.recovery.key));
        assert!(is == saved.public, "the file gives another root key");
    }
}

fn done<T>(what: &str, r: Result<T, Refusal>) -> T {
    match r {
        Ok(t) => t,
        Err(e) => panic!("{what}: {e:?}"),
    }
}

/// Two answers of which neither may be printed.
fn same<T: PartialEq>(what: &str, a: Result<T, Refusal>, b: Result<T, Refusal>) {
    match (a, b) {
        (Ok(a), Ok(b)) => assert!(a == b, "{what}"),
        (a, b) => panic!("{what}: {:?}, {:?}", a.err(), b.err()),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut room = Room::new(p, 4);
    // Nothing in the boot waits for a key.
    p.ready();
    let began = now_ms();
    stack::wiped::<WIPED, _>(|| session(p, &mut room));
    let took = now_ms() - began;
    say!(p, "all of it is done, after {took} ms");
    stay();
}

/// All that has to do with a root key.
fn session(p: &mut Process<'_, '_>, room: &mut Room) {
    let mut with = With::new(p, room);
    refused(p, &mut with);
    let (saved, node) = stack::wiped::<WIPED_BEFORE, _>(|| {
        let public = made(p, &mut with);
        let saved = saved(p, &mut with, public);
        opened(p, &mut with, &saved);
        let node = with.status().node;
        // From here on the service hears nothing until it is stopped.
        with.opens_last(&saved);
        leave_copies(&saved.recovery.key);
        (saved, node)
    });

    say!(p, "holds its root key, open");
    while with.changes.now().is_some() {
        sleep_ms(super::EVERY_MS);
    }
    say!(p, "the service's run has ended");
    drop(with);
    let mut with = With::new(p, room);
    let s = with.until("a spare key", |s| s.spare);
    assert_eq!((s.node, s.root_key), (node, false));
    with.has_none();
    let staged = with.root.open(&saved.file, &saved.recovery.key).err();
    assert_eq!(staged, Some(Refusal::OutOfOrder(0)), "a piece is there");
    say!(p, "the service's next run has no root key, and no file");
    with.opens(&saved);
    with.signs(&saved.public);
    done("the end", with.root.end());
    with.has_none();

    restored(p, &mut with, &saved);
    assert_eq!(with.status().node, node, "the node has another identity");
    leave_copies(&saved.recovery.key);
}

/// Leaves the key all over 32 KiB of the stack, as a move of it or a library may
/// leave it somewhere. The calls above happen to leave none that later calls
/// don't overwrite, so without this `keys-root-memory` wouldn't miss the
/// clearing of the stack. Closing the sessions overwrites the upper part.
#[inline(never)]
fn leave_copies(key: &[u8; 32]) {
    black_box(&mut [*key; 1_024]);
}

/// Keeps the complement of both seals' recovery keys behind the marker, for as
/// long as the process lives.
fn keep(first: &Recovery, second: &Recovery) {
    let keys = first.iter().chain(second.iter());
    let kept: Vec<u8> = NOT_MARKER
        .iter()
        .chain(keys)
        .map(|o| !black_box(*o))
        .collect();
    black_box(kept.leak());
}

/// While somebody else has the root key.
fn refused(p: &Process<'_, '_>, with: &mut With<'_>) {
    with.until("somebody's root key", |s| s.root_key);
    let nothing = Recovery::new([1; 32]);
    let root = &mut with.root;
    let busy = Some(Refusal::Busy);
    assert_eq!(root.make(realm(MINE), 1).err(), busy);
    // Not even the holder's own realm says more.
    assert_eq!(root.make(realm(1), 1).err(), busy);
    assert_eq!(root.piece(0, &[7; 700]).err(), busy);
    assert_eq!(root.open(&[7; 700], &nothing).err(), busy);
    assert_eq!(root.sign(&prehash(MESSAGE)).err(), busy);
    assert_eq!(root.seal().err(), busy);
    assert_eq!(root.sealed().err(), busy);
    assert_eq!(root.recovery().err(), busy);
    assert_eq!(root.check(&[7; 700], &nothing).err(), busy);
    assert_eq!(root.end().err(), busy);
    assert_eq!(root.emergency().err(), busy);
    let request = managing::certify_node::Request {
        realm: Str::Borrowed("realm.example"),
        at: u2::Date {
            seconds: 1_798_000_000,
            nanos: 0,
        },
        emergency: None,
        which: Which::OPERATIONAL,
        unknown_: u(),
    };
    match with.manager.certify_node(&opts(), request) {
        Err(e) if matches!(e.app(), Some(Error::NotNow(why)) if why.waits_for == WaitsFor::ROOT_KEY) =>
            {}
        r => panic!("a certificate beside a root key: {:?}", r.map(drop)),
    }
    assert!(with.status().root_key);
    say!(p, "is refused everything while somebody has a root key");
}

/// Once the other one's client is dead: this client's own key.
fn made(p: &Process<'_, '_>, with: &mut With<'_>) -> Public {
    with.until("the end of somebody's root key", |s| !s.root_key);
    say!(p, "the root key went with its client");
    with.has_none();
    with.until("a spare key", |s| s.spare);
    let public = done("a root key", with.root.make(realm(MINE), 1));
    say!(p, "its root key is {}", hex(&sha3_256(&public.key)));
    let again = done("the same root key", with.root.make(realm(MINE), 1));
    assert!(again == public, "a repeat made another key");
    let busy = Some(Refusal::Busy);
    assert_eq!(with.root.make(realm(MINE), 2).err(), busy);
    assert_eq!(with.root.make(realm(3), 1).err(), busy);
    with.signs(&public);
    let emergency = done("the emergency key", with.root.emergency());
    assert_eq!(sha3_256(&emergency), public.emergency);
    say!(p, "the root key signs");
    public
}

/// The key is saved, read back and checked. Before that nobody can end it.
fn saved(p: &mut Process<'_, '_>, with: &mut With<'_>, public: Public) -> Saved {
    let root = &mut with.root;
    assert_eq!(root.end(), Err(Refusal::Unchecked));
    assert_eq!(root.sealed().err(), Some(Refusal::NotSealed));
    assert_eq!(root.recovery().err(), Some(Refusal::NotSealed));
    done("a seal", root.seal());
    let first = done("a file", root.sealed());
    let first_recovery = done("a recovery key", root.recovery());
    done("another seal", root.seal());
    let file = done("another file", root.sealed());
    let recovery = done("another recovery key", root.recovery());
    same(
        "sealed gives two files",
        Ok(&file),
        root.sealed().as_ref().map_err(|e| *e),
    );
    assert!(first != file && *first_recovery != *recovery);
    keep(&first_recovery, &recovery);

    let mut to = Scratch::open(p);
    if let Err(e) = disk::write(&mut to, Area::RootFile, &Body::of_file(&file)) {
        panic!("the file isn't written: {e:?}");
    }
    to.flush();
    drop(to);
    // Another session, whose buffer is a new one.
    let mut from = Scratch::open(p);
    let read = match disk::read(&mut from, Area::RootFile) {
        Ok(Some(body)) => body,
        r => panic!("the file isn't there: {r:?}"),
    };
    assert!(read.octets() == file, "the disk has another file");
    root.stage(read.octets());
    // The first seal's recovery key opens the first seal's file alone.
    let bad = root.check(read.octets(), &first_recovery);
    assert_eq!(bad, Err(Refusal::BadFile));
    assert_eq!(
        root.end(),
        Err(Refusal::Unchecked),
        "a failed check saves it"
    );
    done("the check", root.check(read.octets(), &recovery));
    assert_eq!(root.recovery().err(), Some(Refusal::NotSealed));
    assert_eq!(root.sealed().err(), Some(Refusal::NotSealed));
    done("the end", root.end());
    with.has_none();
    let there = disk::digest(&mut from, Area::HandOver);
    assert!(
        matches!(there, Ok(None)),
        "the place for what is handed over is used"
    );
    let octets = file.len();
    say!(
        p,
        "a file of {octets} octets is on the disk, and the root key is closed"
    );
    let held = Held {
        tag: *TAG,
        key: recovery,
    };
    black_box(&held.tag);
    Saved {
        public,
        file,
        recovery: Box::new(held),
    }
}

/// The file is opened again. A wrong recovery key and a changed file give the
/// same answer, and leave nothing.
fn opened(p: &Process<'_, '_>, with: &mut With<'_>, saved: &Saved) {
    let mut wrong = saved.recovery.key.clone();
    wrong[31] ^= 1;
    with.root.stage(&saved.file);
    let wrong = with.root.open(&saved.file, &wrong).err();
    with.has_none();
    let mut changed = saved.file.clone();
    if let Some(last) = changed.last_mut() {
        *last ^= 1;
    }
    with.root.stage(&changed);
    let changed = with.root.open(&changed, &saved.recovery.key).err();
    with.has_none();
    assert_eq!(
        (wrong, changed),
        (Some(Refusal::BadFile), Some(Refusal::BadFile))
    );
    say!(
        p,
        "a wrong recovery key opens nothing, and nor does a changed file"
    );
    with.opens(saved);
    with.signs(&saved.public);
    assert_eq!(with.root.seal(), Err(Refusal::AlreadySaved));
    say!(p, "the file gives the same root key, which signs");
}

/// The machine is resumed while the key is open.
fn restored(p: &Process<'_, '_>, with: &mut With<'_>, saved: &Saved) {
    with.opens(saved);
    with.until("a spare key", |s| s.spare);
    let before = now_ms();
    assert!(p.caller.kernel.advance(p.named("restore")), "no restore");
    let after = with.root.sign(&prehash(MESSAGE));
    assert_eq!(after.err(), Some(Refusal::NoRoot), "after a restore");
    let s = with.status();
    assert!(!s.root_key);
    // The spare key went too: another one takes a search.
    let took = now_ms() - before;
    assert!(
        !s.spare || took >= SEARCH_MS,
        "the same spare after {took} ms"
    );
    say!(p, "the machine was restored, and the root key is gone");
    with.until("another spare key", |s| s.spare);
    with.opens(saved);
    with.signs(&saved.public);
    done("the last end", with.root.end());
    with.has_none();
}
