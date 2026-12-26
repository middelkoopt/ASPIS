// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What must hold of every run, however it ends, checked while it runs and
//! after it:
//!
//! - There is no realm, or there is a whole one. Its root key's file opens
//!   with the recovery key in the hand-over beside it, which the person's own
//!   key opens. Its node has the emergency key that this file can open copies
//!   for, and what its first administrator logs in with, which is the code in
//!   the same hand-over.
//! - Nothing is changed while a question is open for what is there now.
//! - The node will trust its clock after its next start before a key is made.
//! - No key is destroyed that question 6 didn't show.
//! - A person's time is confirmed as they meant it.
//! - No line of the log and no error has a private key, an emergency secret, a
//!   recovery key or a code. The last three are on neither disk, in no form
//!   ([`super::secrets`]).
//! - The key service has seven keys open at most.

use std::collections::BTreeSet;

use aspis_ceremony::{
    disk::{Area, Body, read},
    genesis::Genesis,
    hand_over::{self, About, PrivateKey, Secrets},
    questions::{self, KeyState, Look, Outcome, Said, Standing},
    run::{End, Known},
    world::FirstLogin,
};
use aspis_interfaces::aspis::people::v1::{MINOR, types as stored};
use aspis_keys::{RootFile, RootSecrets};
use aspis_object_id::ObjectId;
use aspis_provider::rows::{FIRST_PERSON, SLOT};
use aspis_time::Date;
use aspis_tree::{
    Key,
    record::{self, Entry, PrincipalKind},
};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use super::{Call, Node, Usb, rows, scheme, secrets};

/// The most keys that the key service may have open: the node's own, the five
/// that a ceremony makes, and the root key or the genesis key.
const MOST_OPEN: usize = 7;

#[derive(Default)]
pub struct Watch {
    /// The answers as they were when the run began.
    answers: Option<Body>,
    changed: bool,
    /// Somebody took the recovery key away, as they should, or put another
    /// root key there.
    pub is_root_elsewhere: bool,
    /// Somebody writes to the ceremony's disk during a run, so what it asked
    /// about isn't there any more. **What is looked at before the commit stays
    /// the same.**
    pub is_disk_changed: bool,
    /// The person is wrong about the time.
    pub is_time_wrong: bool,
    /// The last tree that was handed in: each path with its record.
    pub tree: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether something was changed after the clock's step.
    is_past_the_clock: bool,
    /// Whether the clock's trust was on the disk at some call of the run.
    was_stored: bool,
    /// The private keys of the public ones that the person ever gave.
    pub private_keys: BTreeSet<[u8; 32]>,
    /// The octets of its call.
    pub message: usize,
}

impl Watch {
    pub fn begin(&mut self) {
        self.changed = false;
        self.is_past_the_clock = false;
        self.was_stored = false;
    }

    /// At each call.
    pub fn sees(&mut self, clock: &aspis_ceremony::world::Shown) {
        self.was_stored |= clock.trust_stored;
    }

    /// What is confirmed for a moment of which this is the truth.
    pub fn confirmed(&self, time: Date, truth: Date) {
        let off = (time.seconds() - truth.seconds()).abs();
        assert!(
            self.is_time_wrong || off <= 2,
            "a time that is {off} s off is confirmed"
        );
    }
}

/// The realm on the disk of the authorization service.
pub fn realm(node: &Node) -> Option<ObjectId> {
    let state = node.files.look().durable_state()?;
    state.realm.map(|realm| realm.id)
}

/// Before each call that changes something.
pub fn before_change(node: &mut Node, call: Call) {
    // A service that is starting again refuses everything, and nobody can say
    // what there is.
    let serves = node.keys.borrow().phase() == aspis_keys::service::Phase::Serving
        && node.authz.phase() != aspis_authz::service::Phase::Starting;
    let is_first = !std::mem::replace(&mut node.watch.changed, true);
    if is_first && serves && !node.watch.is_disk_changed {
        node.watch.answers = {
            let mut usb = node.ceremonys_disk().clone();
            read(&mut usb, Area::Answers).ok().flatten()
        };
        let is_asked = asks(node);
        assert!(
            !is_asked,
            "{call:?} while a question is open:\n{}",
            node.told()
        );
    }
    let is_before = matches!(call, Call::Confirm | Call::Write(_));
    if !is_before && !std::mem::replace(&mut node.watch.is_past_the_clock, true) {
        // Otherwise a node with a realm could start without a time. What
        // becomes of the clock later is another matter, as when public time
        // servers confirm the time again.
        let clock = node.time.borrow().shown(node.now());
        assert!(
            clock.trust_stored || clock.confirmed > clock.by_person,
            "{call:?} before the clock's trust is stored"
        );
    }
    let shown = |line: String| {
        let all = node.all_logs.iter().chain(&node.log);
        let mut all = all.filter(|l| l.contains("  - Row "));
        assert!(all.any(|l| l.contains(&line)), "{line} wasn't shown");
    };
    match call {
        Call::Destroy(key) => shown(format!(": {key}")),
        Call::DestroyRow(row) => shown(format!("- Row {row}: ")),
        _ => {}
    }
}

/// Whether anything is asked for what is really there now.
fn asks(node: &Node) -> bool {
    let status = node.keys.borrow().status();
    let authz = node.authz.status();
    let standing = match (authz.phase, authz.realm) {
        (_, Some(realm)) => Standing::Realm(realm),
        (aspis_authz::service::Phase::NoRealm, None) => Standing::NoRealm,
        _ => Standing::NotKnown,
    };
    let shown = node.time.borrow().shown(node.now());
    // They may have agreed once more just now.
    let vouched = node.settings.network_time
        && (shown.trusted && node.watch.was_stored && shown.confirmed > 0 && shown.by_person == 0);
    let mut usb = node.ceremonys_disk().clone();
    let look = Look {
        node: status.node.expect("a node"),
        former: status.former,
        standing,
        bound: status.realm,
        trusted: shown.trusted,
        rows: &rows(node),
        root_file: aspis_ceremony::disk::digest(&mut usb, Area::RootFile).unwrap(),
        hand_over: aspis_ceremony::disk::digest(&mut usb, Area::HandOver).unwrap(),
        said: if vouched {
            Said::Vouches
        } else {
            Said::NotAsked
        },
    };
    let answers = node.watch.answers.as_ref().and_then(Body::as_answers);
    match questions::ask(&look, answers.as_ref()) {
        Ok(Outcome::Ready(_)) => false,
        Ok(Outcome::Open(_)) | Err(_) => true,
    }
}

/// Before the first login is stored. **What opens the root key is on the disk
/// already, and the code beside it is this one.**
pub fn before_first_login(node: &mut Node, first: &FirstLogin<'_>) {
    assert_eq!(realm(node), None, "a realm has its logins");
    assert_eq!(node.keys.borrow().root_client(), None);
    // It doesn't say while it starts again. The run asks before the commit.
    let own = node.keys.borrow().status().node;
    assert!(own.is_none_or(|own| own == *first.node), "another node's");
    if node.watch.is_disk_changed {
        return;
    }
    // It may have been written to the disk that took the other's place.
    let saved = saved_on(node, &node.usb).or_else(|| saved_on(node, node.ceremonys_disk()));
    let (.., handed) = saved.expect("nothing is saved");
    assert_eq!(handed.code.octets(), first.code.octets(), "another code");
}

/// Before the realm is handed in.
pub fn before_found(node: &mut Node, realm: &ObjectId, genesis: &Genesis) {
    assert_eq!(
        node.keys.borrow().root_client(),
        None,
        "the root key is there"
    );
    let mut rest = &genesis.records[..];
    let tree = genesis.changes.iter().map(|put| {
        let (record, later) = rest.split_at(put.length as usize);
        rest = later;
        (put.path.octets().to_vec(), record.to_vec())
    });
    node.watch.tree = tree.collect();
    opens(node, realm);
    can_log_in(node, realm);
    node.watch.message = 33 * genesis.changes.len() + genesis.records.len() + genesis.octets.len();
}

/// What a run said of the realm is what the disk has.
#[track_caller]
pub fn says_the_truth(node: &Node, outcome: &super::Outcome) {
    let there = realm(node);
    use super::Outcome;
    match outcome {
        Outcome::Crashed => {}
        Outcome::Over(End::Open(_)) => assert_eq!(there, None),
        Outcome::Over(
            End::Founded { realm, .. }
            | End::Stands { realm, .. }
            | End::Renewed { realm, .. }
            | End::Unsigned { realm },
        ) => assert_eq!(there, Some(*realm)),
        Outcome::Over(End::Stopped { realm, why, .. }) => match realm {
            Known::NotMade => assert_eq!(there, None, "{why}"),
            Known::There(realm) => assert_eq!(there, Some(*realm), "{why}"),
            Known::InDoubt(realm) => assert!(there.is_none_or(|there| there == *realm)),
        },
    }
}

/// Whether this disk has a root key of the realm's, with the hand-over that has
/// its recovery key.
pub fn has_root_key(node: &Node, usb: &Usb, realm: &ObjectId) -> bool {
    saved_on(node, usb).is_some_and(|(file, ..)| file.about().realm == *realm)
}

type SavedKey = (RootFile, RootSecrets, Secrets);

/// The root key that is on this disk, opened with the recovery key from the
/// hand-over beside it, which one of the person's own keys opens.
fn saved_on(node: &Node, usb: &Usb) -> Option<SavedKey> {
    let mut usb = usb.clone();
    let mut body = |area| read(&mut usb, area).ok().flatten();
    let (file, sealed) = (body(Area::RootFile)?, body(Area::HandOver)?);
    let record = sealed.as_hand_over().unwrap();
    let (realm, own) = (
        ObjectId::from_octets(record.realm),
        ObjectId::from_octets(record.node),
    );
    let about = About {
        realm: &realm,
        node: &own,
        file: file.octets(),
    };
    let handed = node.watch.private_keys.iter().find_map(|key| {
        let key = PrivateKey::from_bytes(key).unwrap();
        hand_over::open(&key, &about, sealed.octets()).ok()
    })?;
    let recovery = aspis_keys::RecoveryKey::new(handed.recovery.octets()).unwrap();
    let file = RootFile::read(file.octets()).ok()?;
    assert_eq!(file.about().realm, realm, "of another realm");
    let secrets = file.open(&recovery).ok()?;
    Some((file, secrets, handed))
}

/// The root key's file on the ceremony's disk opens with the recovery key that
/// was handed over, and is this realm's. It gives the root's public key.
pub fn opens(node: &Node, realm: &ObjectId) -> Vec<u8> {
    saved(node, realm).0.public_key().to_vec()
}

/// The node of a realm has the emergency key whose secret is in the realm's
/// file, whatever went wrong. So an administrator can open its copies.
fn opens_copies(node: &mut Node, realm: &ObjectId) {
    let emergency = saved(node, realm).1.emergency;
    let slot = node.machine.see().disk.slot().expect("a node's identity");
    let has = slot.emergency.expect("the node has no emergency key");
    let of_the_file = emergency.public_key().unwrap();
    assert_eq!(has.key.digest(), of_the_file.digest(), "it opens no copy");
    // Every other node takes it from the realm's record.
    let path = Key::Realm.path();
    let epoch = node.authz.status().epoch;
    if node.authz.phase() == aspis_authz::service::Phase::Serving {
        let record = node.turn(|authz| authz.record(&super::CEREMONY, epoch, path.octets(), 0));
        let record = record.unwrap();
        assert_eq!(record.part.len(), record.length as usize);
        let Ok(Entry::Realm(realm)) = record::check(&path, &record.part) else {
            panic!("the realm's record");
        };
        assert_eq!(realm.emergency_key.as_deref(), Some(of_the_file.octets()));
        assert!(realm.founding_node.is_some());
    }
    node.secrets.push(emergency.octets().to_vec());
}

fn saved(node: &Node, realm: &ObjectId) -> SavedKey {
    // It may have been written to the disk that took the other's place.
    let usb = if has_root_key(node, &node.usb, realm) {
        &node.usb
    } else {
        node.ceremonys_disk()
    };
    let saved = saved_on(node, usb).expect("its root key opens with what was handed over");
    assert_eq!(saved.0.about().realm, *realm, "another realm's root key");
    saved
}

/// What the person types when they are asked for the recovery key, if the
/// realm's root key is on the disk that is there.
pub fn typed(node: &Node) -> Option<[u8; 32]> {
    let realm = realm(node)?;
    let (file, _, handed) = saved_on(node, &node.usb)?;
    (file.about().realm == realm).then(|| *handed.recovery.octets())
}

/// The first administrator of the realm can log in on its node with the code
/// that was handed over, and with nothing else. The row is read here by the
/// interface's binding, and not by the library.
fn can_log_in(node: &Node, realm: &ObjectId) {
    let people = node.watch.tree.iter().filter_map(|(_, record)| {
        let Ok(Entry::Principal(principal)) = record::decode(record) else {
            return None;
        };
        (principal.kind == PrincipalKind::PERSON).then_some(principal.principal)
    });
    let people: Vec<_> = people.collect();
    let [person] = people[..] else {
        panic!("a new realm has one person");
    };
    let node_of = |record: &[u8]| match record::decode(record) {
        Ok(Entry::Realm(realm)) => realm.founding_node.map(ObjectId::from_octets),
        _ => None,
    };
    let mut records = node.watch.tree.iter().map(|(_, record)| record);
    let own = records.find_map(|record| node_of(record)).unwrap();
    let object = node.logins.get(&own.authority()).expect("no first login");
    let slot = &object[FIRST_PERSON * SLOT..][..SLOT];
    let (len, record) = slot.split_first_chunk::<4>().unwrap();
    let record = &record[..u32::from_be_bytes(*len) as usize];
    let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
    let row = decode_all(record, &mut cx, stored::StoredPerson::decode).unwrap();
    let person = ObjectId::from_octets(person);
    assert_eq!(row.person, person.octets(), "somebody else can log in");
    assert!(!row.pending && row.credential.is_none());
    let code = row.code.expect("they have no code");
    assert!(!code.used && code.ends.is_none() && code.by.is_none());
    let handed = saved(node, realm).2.code;
    let hash: Vec<_> = code.hash.iter().collect();
    assert_eq!(hash, handed.hash(&person), "with another code");
}

/// The realm is whole, and everything of it is where it should be: the
/// newest epoch is signed, its five keys are there and no others, the root
/// key's file opens, somebody can log in, and the results are its own.
pub fn is_whole(node: &mut Node, realm: &ObjectId) {
    node.idle(node.now() + 5 * super::MINUTE, |node| {
        node.authz.phase() == aspis_authz::service::Phase::Serving
            && node.keys.borrow().phase() == aspis_keys::service::Phase::Serving
    });
    let status = node.authz.status();
    assert_eq!(status.realm, Some(*realm));
    assert_eq!(status.signed_epoch, status.epoch, "it isn't signed");
    let mut purposes: Vec<_> = rows(node)
        .iter()
        // An earlier identity's own key stays, and signs nothing.
        .filter(|row| row.state != KeyState::FORMER)
        .map(|row| {
            assert_eq!(row.state, KeyState::LIVE, "{row:?}");
            row.purpose.unwrap().0
        })
        .collect();
    purposes.sort();
    assert_eq!(
        purposes,
        [1, 2, 3, 4, 5, 6],
        "the realm's keys, and the node's own"
    );
    let root = opens(node, realm);
    opens_copies(node, realm);
    can_log_in(node, realm);

    let mut usb = node.usb.clone();
    let body = read(&mut usb, Area::Results).unwrap();
    let body = body.unwrap_or_else(|| panic!("no results:\n{}", node.all_logs.join("\n")));
    let results = body.as_results().unwrap();
    assert_eq!(results.realm, realm.octets());
    assert_eq!(results.crl_number, status.crl_number);
    let newest = node.authz.newest(&super::CEREMONY).unwrap();
    let signed = results.root.to_vec();
    assert_eq!(newest.root, Some(&signed[..]));
    // The files are the service's, octet for octet.
    let octets = results.octets.to_vec();
    let mut rest = &octets[..];
    for file in results.files.iter() {
        let (own, later) = rest.split_at(file.length as usize);
        rest = later;
        let theirs = node.public(file.kind.0);
        assert!(own == theirs, "file {}", file.kind.0);
        if file.kind.0 == 1 {
            let certificate = aspis_x509::Certificate::decode(own).unwrap();
            assert_eq!(certificate.public_key().unwrap().to_bytes()[..], root[..]);
        }
    }
    assert_eq!(results.files.iter().count(), 8);
}

impl Node {
    /// A public file of the realm.
    pub fn public(&mut self, kind: u8) -> Vec<u8> {
        let kind = aspis_interfaces::aspis::tree::v1::types::FileKind(kind);
        let mut out = Vec::new();
        loop {
            let from = out.len() as u32;
            let part = self.turn(|authz| authz.file(&super::CEREMONY, kind, from));
            let part = part.unwrap();
            out.extend(part.part);
            if out.len() == part.length as usize {
                return out;
            }
        }
    }

    /// After each run.
    pub fn check(&mut self, outcome: &super::Outcome) {
        if let Some(realm) = realm(self)
            && !self.watch.is_root_elsewhere
        {
            let root = opens(self, &realm);
            assert!(scheme::PUBLIC.contains(&root));
            opens_copies(self, &realm);
            can_log_in(self, &realm);
        }
        secrets::are_in_no_line(self, outcome);
        secrets::are_on_no_disk(self);
        let open = scheme::most_open();
        assert!(open <= MOST_OPEN, "{open} keys are open");
    }
}
