// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's root key over sessions of `aspis.keys.root/1` (C35): all ten
//! methods and their errors, whose the key is, and what is left of it once
//! its client has gone or a message had a secret in it. What the methods do
//! is in the key service's own tests (`crates/keys/tests/root.rs`).

use aspis_call::limits::{Tables, Timing, check as check_limits};
use aspis_keys::service::{ROOT_PIECE, ROOT_SIGNATURES};
use root::{errors::Error, methods as m};

use super::*;

type Root = root::Client<On>;

/// An ID of class `realm`.
fn realm() -> Id {
    common::about_root().realm.octets()
}

/// The number of the first client's grant.
const ROOTS_GRANT: u32 = 1;

impl Desk {
    /// A service with an operational key and a spare, and two clients that may
    /// have the root key.
    fn with_roots() -> Desk {
        let desk = Desk::with_grants(&[ROOTS, OTHERS, 1]);
        desk.settle();
        cleared();
        desk
    }

    fn settle(&self) {
        settle(&mut self.keys.borrow_mut());
    }

    fn root_key(&self, grant: u64) -> Root {
        let channel = self.try_bind(grant, &Want::all(&root::META, "a client"));
        root::Client {
            channel: channel.unwrap(),
        }
    }

    fn manager_of(&self, grant: u64) -> Manager {
        let channel = self.bind_with(grant, &Want::all(&manage::META, "a client"));
        manage::Client {
            channel: channel.unwrap(),
        }
    }

    /// Whether a root key is there, and whether anybody has its session.
    fn has(&self) -> (bool, bool) {
        let keys = self.keys.borrow();
        (keys.status().root_key, keys.root_client().is_some())
    }

    /// Whether the buffer of the service's answers has these octets.
    fn holds(&self, octets: &[u8]) -> bool {
        let buf = self.buf.borrow();
        buf.windows(octets.len()).any(|w| w == octets)
    }
}

// ---- The methods -----------------------------------------------------------

/// The public key, and the emergency key's digest.
type Public = (Vec<u8>, Vec<u8>);

fn make_as(to: &mut Root, realm: Id, generation: u32) -> Result<Public, String> {
    let req = m::make::Request {
        realm,
        generation,
        unknown_: u(),
    };
    let r = to.make(&opts(), req).map_err(|e| own(&e))?;
    Ok((r.public_key.to_vec(), r.emergency.iter().collect()))
}

fn make(to: &mut Root) -> Result<Public, String> {
    make_as(to, realm(), 1)
}

fn put(to: &mut Root, offset: usize, piece: &[u8]) -> Result<(), String> {
    let req = m::fill::Request {
        offset: offset as u16,
        piece: Bytes::Borrowed(piece),
        unknown_: u(),
    };
    to.fill(&opts(), req).map(drop).map_err(|e| own(&e))
}

/// How many pieces it took.
fn fill(to: &mut Root, file: &[u8]) -> Result<usize, String> {
    let pieces = file.chunks(ROOT_PIECE);
    let all = pieces.len();
    for (n, piece) in pieces.enumerate() {
        put(to, n * ROOT_PIECE, piece)?;
    }
    Ok(all)
}

fn open(to: &mut Root, length: usize, recovery: &[u8; 32]) -> Result<Public, String> {
    let req = m::open::Request {
        length: length as u16,
        recovery: Array(Seq::Slice(recovery)),
        unknown_: u(),
    };
    let r = to.open(&opts(), req).map_err(|e| own(&e))?;
    Ok((r.public_key.to_vec(), r.emergency.iter().collect()))
}

fn sign(to: &mut Root) -> Result<Vec<u8>, String> {
    let req = m::sign::Request {
        digest: Array(Seq::Slice(&DIGEST)),
        unknown_: u(),
    };
    let r = to.sign(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.signature.to_vec())
}

fn seal(to: &mut Root) -> Result<(), String> {
    let done = to.seal(&opts(), m::seal::Request { unknown_: u() });
    done.map(drop).map_err(|e| own(&e))
}

fn sealed(to: &mut Root) -> Result<Vec<u8>, String> {
    let r = to.sealed(&opts(), m::sealed::Request { unknown_: u() });
    r.map(|r| r.file.to_vec()).map_err(|e| own(&e))
}

fn recovery(to: &mut Root) -> Result<[u8; 32], String> {
    let r = to.recovery(&opts(), m::recovery::Request { unknown_: u() });
    let key = r.map_err(|e| own(&e))?.key;
    Ok(key.iter().collect::<Vec<_>>().try_into().unwrap())
}

fn check(to: &mut Root, length: usize, recovery: &[u8; 32]) -> Result<(), String> {
    let req = m::check::Request {
        length: length as u16,
        recovery: Array(Seq::Slice(recovery)),
        unknown_: u(),
    };
    to.check(&opts(), req).map(drop).map_err(|e| own(&e))
}

fn end(to: &mut Root) -> Result<(), String> {
    let done = to.end(&opts(), m::end::Request { unknown_: u() });
    done.map(drop).map_err(|e| own(&e))
}

fn emergency(to: &mut Root) -> Result<Vec<u8>, String> {
    let r = to.emergency(&opts(), m::emergency::Request { unknown_: u() });
    r.map(|r| r.public_key.to_vec()).map_err(|e| own(&e))
}

fn no<T>(why: &str) -> Result<T, String> {
    Err(why.into())
}

/// Seals the key that is there, and stages the file.
fn save(to: &mut Root) -> (Vec<u8>, [u8; 32]) {
    seal(to).unwrap();
    let (file, key) = (sealed(to).unwrap(), recovery(to).unwrap());
    fill(to, &file).unwrap();
    (file, key)
}

/// Seals the key that is there, and ends it.
fn save_and_end(to: &mut Root) -> (Vec<u8>, [u8; 32]) {
    let (file, key) = save(to);
    check(to, file.len(), &key).unwrap();
    end(to).unwrap();
    (file, key)
}

fn wrong(recovery: &[u8; 32]) -> [u8; 32] {
    let mut wrong = *recovery;
    wrong[31] ^= 1;
    wrong
}

// ---- One client --------------------------------------------------------------

/// A root key is made, saved, read back and ended, and opened again from its
/// file. All ten methods answer, and the file comes in four pieces.
#[test]
fn a_root_key_is_saved_and_opened_over_a_session() {
    let desk = Desk::with_roots();
    let mut to = desk.root_key(ROOTS);
    assert_eq!(sign(&mut to), no("NoRoot"));
    let public = make(&mut to).unwrap();
    assert_eq!(make(&mut to).unwrap(), public);
    assert_eq!(desk.has(), (true, true));
    let is_signed = |signature: Vec<u8>| {
        let signature = signature.try_into().unwrap();
        assert!(cheap_verify(&public.0, b"", &DIGEST, &signature).is_some());
    };
    is_signed(sign(&mut to).unwrap());
    let key = emergency(&mut to).unwrap();
    assert!(key.len() > MAX_INLINE);
    assert_eq!(sha3_256(&key)[..], public.1);

    seal(&mut to).unwrap();
    let file = sealed(&mut to).unwrap();
    let recovery = recovery(&mut to).unwrap();
    assert_eq!(end(&mut to), no("Unchecked"));
    assert_eq!(fill(&mut to, &file), Ok(4));
    let bad = wrong(&recovery);
    assert_eq!(check(&mut to, file.len(), &bad), no("BadFile"));
    assert_eq!(end(&mut to), no("Unchecked"));
    check(&mut to, file.len(), &recovery).unwrap();
    end(&mut to).unwrap();
    assert_eq!(desk.has(), (false, false));

    fill(&mut to, &file).unwrap();
    assert_eq!(open(&mut to, file.len(), &bad), no("BadFile"));
    assert_eq!(desk.has(), (false, true), "no key, and what is staged");
    assert_eq!(open(&mut to, file.len(), &recovery).unwrap(), public);
    is_signed(sign(&mut to).unwrap());
    end(&mut to).unwrap();
    assert_eq!(desk.has(), (false, false));
}

/// Each error of the interface comes over the wire by its name.
#[test]
fn each_error_of_a_root_key() {
    let desk = Desk::with_roots();
    let mut to = desk.root_key(ROOTS);
    // No key is there.
    assert_eq!(sign(&mut to), no("NoRoot"));
    assert_eq!(seal(&mut to), no("NoRoot"));
    assert_eq!(sealed(&mut to), no("NoRoot"));
    assert_eq!(recovery(&mut to), no("NoRoot"));
    assert_eq!(emergency(&mut to), no("NoRoot"));
    assert_eq!(check(&mut to, 1, &[1; 32]), no("NoRoot"));
    assert_eq!(end(&mut to), Ok(()));
    // An ID of another class.
    let node = common::id(1, 0x000f).octets();
    assert_eq!(make_as(&mut to, node, 1), no("BadFile"));

    make(&mut to).unwrap();
    assert_eq!(make_as(&mut to, realm(), 2), no("Busy"));
    assert_eq!(sealed(&mut to), no("NotSealed"));
    assert_eq!(recovery(&mut to), no("NotSealed"));
    assert_eq!(check(&mut to, 1, &[1; 32]), no("NotSealed"));
    // How far the file is, and by how much the caller is wrong.
    put(&mut to, 0, &[7; 700]).unwrap();
    let req = m::fill::Request {
        offset: 701,
        piece: Bytes::Borrowed(&[7]),
        unknown_: u(),
    };
    let e = to.fill(&opts(), req).unwrap_err();
    let Some(Error::OutOfOrder(why)) = e.app() else {
        panic!("{e:?}");
    };
    assert_eq!(why.filled, 700);

    let (file, key) = save_and_end(&mut to);
    // Its spare became the root key, and nobody has searched since.
    assert_eq!(make(&mut to), no("NoSpare"));
    assert_eq!(open(&mut to, file.len(), &key), no("OutOfOrder"));
    fill(&mut to, &file).unwrap();
    open(&mut to, file.len(), &key).unwrap();
    assert_eq!(seal(&mut to), no("AlreadySaved"));
    for _ in 0..ROOT_SIGNATURES {
        sign(&mut to).unwrap();
    }
    assert_eq!(sign(&mut to), no("UsedUp"));

    desk.world.sim().entropy_answers = false;
    end(&mut to).unwrap();
    fill(&mut to, &file).unwrap();
    let req = m::open::Request {
        length: file.len() as u16,
        recovery: Array(Seq::Slice(&key)),
        unknown_: u(),
    };
    let e = to.open(&opts(), req).unwrap_err();
    let Some(Error::NotNow(why)) = e.app() else {
        panic!("{e:?}");
    };
    assert_eq!(why.waits_for, root::types::u1::WaitsFor::ENTROPY);

    desk.world.sim().entropy_answers = true;
    open(&mut to, file.len(), &key).unwrap();
    let stop = lifecycle::methods::stop::Request { unknown_: u() };
    desk.root().stop(&opts(), stop).unwrap();
    assert_eq!(sign(&mut to), no("Stopped"));
    assert_eq!(desk.has(), (false, false));
    assert_eq!(end(&mut to), Ok(()));
}

/// The genesis key isn't opened beside the root key. The one who may do both
/// certifies the node after the end, with the emergency key.
#[test]
fn the_node_is_certified_after_the_end() {
    let desk = Desk::with_roots();
    let mut manager = desk.manager_of(ROOTS);
    let mut to = desk.root_key(ROOTS);
    let (_, digest) = make(&mut to).unwrap();
    let certify = |manager: &mut Manager| {
        let req = manage::methods::certify_node::Request {
            realm: Str::Borrowed("example.org"),
            at: manage::types::u2::Date {
                seconds: 1_798_000_000,
                nanos: 0,
            },
            emergency: Some(Array(Seq::Slice(&digest))),
            which: manage::types::Which::OPERATIONAL,
            unknown_: u(),
        };
        match manager.certify_node(&opts(), req) {
            Ok(_) => None,
            Err(e) => Some(match e.app() {
                Some(manage::errors::Error::NotNow(why)) => why.waits_for,
                e => panic!("{e:?}"),
            }),
        }
    };
    let waits_for = manage::types::u1::WaitsFor::ROOT_KEY;
    assert_eq!(certify(&mut manager), Some(waits_for));
    save_and_end(&mut to);
    // `end` closed no session, and the key service still has the public half.
    drop(to);
    assert_eq!(certify(&mut manager), None);
    let req = manage::methods::status::Request { unknown_: u() };
    let is = manager.status(&opts(), req).unwrap().emergency.unwrap();
    assert_eq!(is.iter().collect::<Vec<u8>>(), digest);
}

// ---- Whose the key is --------------------------------------------------------

/// Somebody else is refused by each method, and learns nothing. It changes
/// nothing either.
#[test]
fn a_second_client_is_busy() {
    let desk = Desk::with_roots();
    let (mut to, mut other) = (desk.root_key(ROOTS), desk.root_key(OTHERS));
    let public = make(&mut to).unwrap();
    let (file, key) = save(&mut to);
    assert_eq!(make(&mut other), no("Busy"));
    assert_eq!(fill(&mut other, &file), no("Busy"));
    assert_eq!(open(&mut other, file.len(), &key), no("Busy"));
    assert_eq!(sign(&mut other), no("Busy"));
    assert_eq!(seal(&mut other), no("Busy"));
    assert_eq!(sealed(&mut other), no("Busy"));
    assert_eq!(recovery(&mut other), no("Busy"));
    assert_eq!(check(&mut other, file.len(), &key), no("Busy"));
    assert_eq!(end(&mut other), no("Busy"));
    assert_eq!(emergency(&mut other), no("Busy"));
    // Its sessions aren't the key's.
    drop(other);
    assert_eq!(desk.has(), (true, true));
    assert_eq!(make(&mut to).unwrap(), public);
    check(&mut to, file.len(), &key).unwrap();
    end(&mut to).unwrap();
    // Now it is anybody's.
    let mut other = desk.root_key(OTHERS);
    fill(&mut other, &file).unwrap();
    assert_eq!(open(&mut other, file.len(), &key).unwrap(), public);
    assert_eq!(sign(&mut to), no("Busy"));
}

/// Nothing tells the service that a client's sessions have ended. The key goes
/// all the same, with the last session of the interface: with a file staged or
/// without, and with a file staged alone.
#[test]
fn a_key_goes_with_its_clients_last_session() {
    let desk = Desk::with_roots();
    // The management doesn't hold it.
    let _manager = desk.manager_of(ROOTS);
    for what in ["a key", "a key and a file", "a file"] {
        desk.settle();
        let (mut to, second) = (desk.root_key(ROOTS), desk.root_key(ROOTS));
        if what != "a file" {
            make(&mut to).unwrap();
        }
        if what != "a key" {
            put(&mut to, 0, &[7; 700]).unwrap();
        }
        let is = (what != "a file", true);
        assert_eq!(desk.has(), is, "{what}");
        // Another session of the same client's.
        drop(to);
        assert_eq!(desk.has(), is, "{what}");
        cleared();
        drop(second);
        assert_eq!(desk.has(), (false, false), "{what}");
        assert!(cleared() > 0, "what the key left on the stack");
    }
    assert_eq!(desk.keys.borrow().list().len(), 1, "no other key went");
}

/// A client that dies ends nothing. The root server ends its sessions, and only
/// then does the next run bind, which is on the same account.
#[test]
fn a_new_run_of_a_client_has_nothing_of_the_last() {
    let desk = Desk::with_roots();
    let mut to = desk.root_key(ROOTS);
    make(&mut to).unwrap();
    // It never gets to close it.
    std::mem::forget(to);
    desk.end_sessions(ROOTS_GRANT);
    assert_eq!(desk.has(), (false, false));
    let mut next = desk.root_key(ROOTS);
    assert_eq!(sign(&mut next), no("NoRoot"));
    desk.settle();
    make(&mut next).unwrap();
}

// ---- What is left --------------------------------------------------------------

/// Every method that has a private key or a recovery key has the stack cleared
/// after it, and so has every message once it was answered.
#[test]
fn each_root_call_is_cleared_after() {
    let desk = Desk::with_roots();
    let mut to = desk.root_key(ROOTS);
    let twice = |what: &str| assert_eq!(cleared(), 2, "{what}");
    let once = |what: &str| assert_eq!(cleared(), 1, "{what}");
    cleared();
    make(&mut to).unwrap();
    twice("make");
    sign(&mut to).unwrap();
    twice("sign");
    seal(&mut to).unwrap();
    twice("seal");
    let file = sealed(&mut to).unwrap();
    once("sealed");
    let key = recovery(&mut to).unwrap();
    twice("recovery");
    fill(&mut to, &file).unwrap();
    assert_eq!(cleared(), 4, "fill");
    check(&mut to, file.len(), &wrong(&key)).unwrap_err();
    twice("a check that is refused");
    check(&mut to, file.len(), &key).unwrap();
    twice("check");
    emergency(&mut to).unwrap();
    once("emergency");
    end(&mut to).unwrap();
    twice("end");
    fill(&mut to, &file).unwrap();
    cleared();
    open(&mut to, file.len(), &key).unwrap();
    twice("open");
}

/// The call runtime refuses some messages before any method hears of them, such
/// as one on a session of another interface that has no method of this number.
/// It may have a recovery key too.
#[test]
fn what_no_method_hears_of_is_cleared_after() {
    let desk = Desk::with_roots();
    let mut to = root::Client {
        channel: desk.key(1).unwrap().channel,
    };
    cleared();
    let key = [0x5a; 32];
    let recovery = || Array(Seq::Slice(&key));
    let open = m::open::Request {
        length: 700,
        recovery: recovery(),
        unknown_: u(),
    };
    let check = m::check::Request {
        length: 700,
        recovery: recovery(),
        unknown_: u(),
    };
    let refused = |what: &str, why: String| {
        assert!(why.contains("Rpc("), "{what}: {why}");
        assert_eq!(cleared(), 1, "{what}");
        assert!(desk.buf.borrow().iter().all(|o| *o == 0));
    };
    let why = to.open(&opts(), open).map(drop).unwrap_err();
    refused("open", format!("{why:?}"));
    let why = to.check(&opts(), check).map(drop).unwrap_err();
    refused("check", format!("{why:?}"));
}

/// The recovery key goes out of the buffer in which the answers are written.
#[test]
fn no_recovery_key_stays_in_the_answers_buffer() {
    let desk = Desk::with_roots();
    let mut to = desk.root_key(ROOTS);
    make(&mut to).unwrap();
    seal(&mut to).unwrap();
    // The buffer is the one that the service answers in.
    desk.buf.borrow_mut().fill(0x5a);
    let key = recovery(&mut to).unwrap();
    for half in key.chunks(16) {
        assert!(!desk.holds(half));
    }
    assert!(desk.buf.borrow().iter().all(|o| *o == 0));
}

/// The program's limits, with the interface at the end of what it serves.
#[test]
fn the_limits_hold_with_the_root_keys_interface() {
    assert_eq!(SERVED[SERVED.len() - 1].meta, &root::META);
    assert_eq!(SERVED[usize::from(LIFECYCLE)].meta, &lifecycle::META);
    let tables = Tables::for_limits(&LIMITS).unwrap();
    for hz in [1_000_000, 24_000_000, 62_500_000, 1_000_000_000] {
        let checked = check_limits(&LIMITS, &Timing::at(hz), &tables, &SERVED);
        assert!(checked.is_ok(), "{checked:?}");
    }
}
