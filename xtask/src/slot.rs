// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The genesis slot on a disk, as somebody with its passphrase finds it (C25;
//! ADR 0086, rules 2 and 6). After each boot of a node with the key service,
//! the boot test opens the slot, and then looks for what was inside in the
//! whole partition of the store ([`sealed`]): no private key, no wrapping key
//! and no slot key may be there in the open.
//!
//! **It reads the records by itself,** from their declarations in
//! `interfaces/aspis/keys/record/v1.idl`, as `crates/keys/tests/data/golden.py`
//! does, and without `aspis-keys`. So a mistake that the key service makes both
//! when it writes and when it reads shows here. And `cargo xtask idl` has to
//! work when an interface is broken, so xtask can't have the generated bindings.
//! The seal itself is opened with `aspis-seal`, which a second encoder checks.

use std::path::Path;

use aspis_object_id::Uuid;
use aspis_seal::slot::{IV_LEN, OVERHEAD, SlotKey, open};
use aspis_store::KEY_LEN;

use crate::phrase::Secrets;
use crate::store_disk::{self, Unlocked};

/// The records of `aspis-keys`' tests, which `golden.py` makes too. Those named
/// `open-slot-*` are as test builds wrote them before the slot was sealed.
const GOLDEN: &str = include_str!("../../crates/keys/tests/data/golden.txt");

/// The octets of a private and of a public key (`aspis_crypto::composite`, which
/// this tool is built without).
const PRIVATE_KEY_LEN: usize = 416;
const PUBLIC_KEY_LEN: usize = 2_350;

/// What the two root records have as the genesis slot.
pub type Slots = [Vec<u8>; 2];

/// What a sealed slot has inside, as far as the boot test looks at it.
pub struct Inside {
    /// The node's authority.
    pub node: Uuid,
    private_key: Vec<u8>,
    wrapping_keys: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Inside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the slot of the node {}", self.node)
    }
}

/// What is left to read of a record. Integers are big-endian, and what may have
/// any length has it in front (ADR 0064).
struct Rest<'o>(&'o [u8]);

impl<'o> Rest<'o> {
    fn take(&mut self, len: usize) -> Option<&'o [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }

    fn number(&mut self, len: usize) -> Option<usize> {
        let octets = self.take(len)?;
        Some(octets.iter().fold(0, |n, o| n << 8 | usize::from(*o)))
    }

    fn long(&mut self) -> Option<&'o [u8]> {
        let len = self.number(4)?;
        self.take(len)
    }
}

/// Opens a slot with its key: the same way as the key service, by other code.
pub fn inside(slot: &[u8], key: &[u8; KEY_LEN]) -> Result<Inside, String> {
    const HEAD: usize = 3;
    let mut rest = Rest(slot);
    let head = (rest.number(2), rest.number(1));
    match head {
        (Some(1), Some(1)) => {}
        (Some(1), Some(0)) => return Err("the slot isn't sealed".into()),
        _ => return Err(format!("the slot begins with {head:?}")),
    }
    let short = "the slot is no whole record";
    let iv = rest.take(IV_LEN).ok_or(short)?;
    let body = rest.long().ok_or(short)?;
    // The emergency key, or no field.
    let tail = rest.0;
    let open_part = [&slot[..HEAD], &[0; IV_LEN], &[0; 4], tail].concat();
    let mut plain = vec![0; body.len().checked_sub(OVERHEAD).ok_or(short)?];
    let key = SlotKey::new(key).map_err(|e| format!("the slot's key: {e:?}"))?;
    let iv = iv.try_into().map_err(|_| short)?;
    open(key, iv, &open_part, body, &mut plain)
        .map_err(|e| format!("the slot doesn't open: {e:?}"))?;
    read(&plain).ok_or_else(|| "the slot opens, and has no record inside".into())
}

/// Reads a `genesis_record`, up to the wrapping keys.
fn read(plain: &[u8]) -> Option<Inside> {
    let mut rest = Rest(plain);
    // The version, and the algorithm.
    if (rest.number(2)?, rest.number(2)?) != (1, 1) {
        return None;
    }
    let node = Uuid::from_octets(rest.take(Uuid::LEN)?.try_into().ok()?);
    let private_key = rest.long()?.to_vec();
    let public_key = rest.long()?;
    if (private_key.len(), public_key.len()) != (PRIVATE_KEY_LEN, PUBLIC_KEY_LEN) {
        return None;
    }
    let count = rest.number(4)?;
    let mut key = || {
        rest.take(1)?;
        Some(rest.take(KEY_LEN)?.to_vec())
    };
    let wrapping_keys = (0..count.min(256)).map(|_| key()).collect::<Option<_>>()?;
    Some(Inside {
        node,
        private_key,
        wrapping_keys,
    })
}

/// Adds a private key: ML-DSA's seed, and RSA's two primes (ADR 0069, rule 4).
/// Half of each part counts.
fn private_key(secrets: &mut Secrets, what: &'static str, key: &[u8]) {
    const SEED: usize = 32;
    let (seed, primes) = key.split_at(SEED);
    secrets.octets(what, seed);
    for prime in primes.chunks(primes.len() / 2) {
        secrets.octets(what, prime);
    }
}

pub const GENESIS_KEY: &str = "the genesis key";
pub const WRAPPING_KEY: &str = "a row's wrapping key";
pub const TEST_KEY: &str = "a private key of the tests' stock";

impl Inside {
    /// Adds the wrapping keys alone.
    pub fn wrapping_keys(&self, secrets: &mut Secrets) {
        for key in &self.wrapping_keys {
            secrets.octets(WRAPPING_KEY, key);
        }
    }
}

/// Opens the slot in both root records on `disk`, and looks in every octet of
/// the store's partition for the keys inside, for those that opened it, and for
/// the private keys of the stock, from which a test build takes every key. It
/// looks for the last two also if the slot doesn't open. Gives what is inside.
pub fn sealed(disk: &Path, keys: &Unlocked) -> Result<Inside, String> {
    sealed_in(&store_disk::partition(disk)?, keys)
}

fn sealed_in(partition: &[u8], keys: &Unlocked) -> Result<Inside, String> {
    let [first, second] = store_disk::slots(partition, &keys.key)?;
    if first != second {
        return Err("the root records have two slots".into());
    }
    none_in_the_open(partition, keys, &[first])
}

/// The same after QEMU was ended while the storage server may have been
/// writing: one root record may be torn, or have the slot from before.
pub fn sealed_after_a_stop(disk: &Path, keys: &Unlocked) -> Result<Inside, String> {
    sealed_in_what_is_left(&store_disk::partition(disk)?, keys)
}

fn sealed_in_what_is_left(partition: &[u8], keys: &Unlocked) -> Result<Inside, String> {
    let mut slots = store_disk::slots_after_a_stop(partition, &keys.key)?;
    // Before a node had its first identity there was nothing.
    if slots.last().is_some_and(Vec::is_empty) && slots.len() > 1 {
        slots.pop();
    }
    none_in_the_open(partition, keys, &slots)
}

/// Opens these slots, and looks for the keys of each. Gives what the first one
/// has inside.
fn none_in_the_open(
    partition: &[u8],
    keys: &Unlocked,
    slots: &[Vec<u8>],
) -> Result<Inside, String> {
    let opened = slots.iter().map(|s| inside(s, &keys.slot_key));
    let opened: Vec<_> = opened.collect();
    let mut secrets = Secrets::new();
    // The first name of what is found counts.
    for inside in opened.iter().flatten() {
        private_key(&mut secrets, GENESIS_KEY, &inside.private_key);
        inside.wrapping_keys(&mut secrets);
    }
    for key in stock() {
        private_key(&mut secrets, TEST_KEY, &key);
    }
    for (what, key) in keys.each() {
        secrets.octets(what, key);
    }
    let found = secrets.find(partition).map_err(|e| e.to_string())?;
    match found.first() {
        Some((what, at)) => Err(format!("{what} can be read on the disk, at {at:#x}")),
        None => {
            let all: Result<Vec<_>, _> = opened.into_iter().collect();
            all?.into_iter().next().ok_or("no slot is left".into())
        }
    }
}

/// The private halves of the committed test keys, of which a test build of the
/// key service takes the first twelve (`programs/key-service/build.rs`).
fn stock() -> Vec<Vec<u8>> {
    let keys = crate::X509_TEST_KEYS.split("\"private\": \"").skip(1);
    keys.map(|text| octets(text.split('"').next().unwrap_or_default()))
        .collect()
}

fn octets(digits: &str) -> Vec<u8> {
    let pair = |i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hexadecimal digits");
    (0..digits.len()).step_by(2).map(pair).collect()
}

/// A record of [`GOLDEN`].
fn golden(name: &str) -> Vec<u8> {
    let mut lines = GOLDEN.lines();
    let found = lines.find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    octets(found.expect("a golden record"))
}

/// What a row puts in the place of a disk's slot, before it boots again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Other {
    /// One in the open, as an earlier test build wrote it.
    InTheOpen,
    /// The disk's own, with one bit changed in the middle.
    Changed,
}

impl Other {
    /// That slot, for a disk that has `own`.
    fn slot(self, own: &[u8]) -> Vec<u8> {
        match self {
            Other::InTheOpen => golden("open-slot-full"),
            Other::Changed => {
                let mut slot = own.to_vec();
                slot[own.len() / 2] ^= 1;
                slot
            }
        }
    }

    /// Puts it in both root records on `disk`, whose tags are right again: the
    /// disk's key does that. `own` is the slot that the node wrote. Gives what
    /// is there now.
    pub fn put(self, disk: &Path, key: &[u8; KEY_LEN], own: &[u8]) -> Result<Slots, String> {
        let partition = store_disk::partition(disk)?;
        let partition = crate::power::with_genesis(partition, key, &self.slot(own))?;
        store_disk::put(disk, &partition)?;
        store_disk::slots(&partition, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erase_node::tests::{Disk, KEY};

    /// The key of the golden slots (`crates/keys/tests/common/model.rs`).
    fn slot_key() -> [u8; KEY_LEN] {
        std::array::from_fn(|i| 0x21 + 3 * i as u8)
    }

    /// The four golden slots open, each with the keys that it was made with. No
    /// other key opens one, and none with a bit changed.
    #[test]
    fn a_sealed_slot_opens_and_a_changed_one_does_not() {
        let genesis = |inside: &Inside| {
            let is = stock().iter().position(|k| *k == inside.private_key);
            is.expect("one of the test keys")
        };
        for (name, rows) in [
            ("slot-first", 0),
            ("slot-full", 8),
            ("slot-emergency", 8),
            ("slot-next", 8),
        ] {
            let slot = golden(name);
            let inside_it = inside(&slot, &slot_key()).unwrap();
            assert_eq!(genesis(&inside_it), 4, "{name}");
            assert_eq!(inside_it.wrapping_keys.len(), rows);
            let node = inside_it.node.octets();
            assert_eq!(node[..], octets("c8f8b3c6002085f7b2a534fafd6f6118"));
            for (row, key) in (0u8..).zip(&inside_it.wrapping_keys) {
                assert_eq!(key[0], 0x40 + 0x10 * row);
            }
            let mut other = slot_key();
            other[31] ^= 1;
            assert!(inside(&slot, &other).is_err());
            for at in (0..slot.len()).step_by(61).chain([slot.len() - 1]) {
                let mut slot = slot.clone();
                slot[at] ^= 1;
                assert!(inside(&slot, &slot_key()).is_err(), "{name} at {at}");
            }
            assert!(inside(&slot[..slot.len() - 1], &slot_key()).is_err());
        }
        assert_eq!(
            inside(&golden("open-slot-full"), &slot_key()).unwrap_err(),
            "the slot isn't sealed"
        );
        assert_eq!(stock().len(), 14);
    }

    fn unlocked() -> Unlocked {
        Unlocked::for_test(KEY, slot_key())
    }

    /// The search passes a disk whose slot is sealed, and finds half of any key
    /// that lies anywhere in the partition, the ones of a slot in the open
    /// among them.
    #[test]
    fn a_key_in_the_open_is_found_wherever_it_is() {
        let disk = Disk::encrypted("slot");
        let partition = store_disk::partition(&disk.0).unwrap();
        let empty = sealed_in(&partition, &unlocked()).unwrap_err();
        assert!(empty.starts_with("the slot begins with"), "{empty}");
        let put = |slot: &[u8]| {
            let partition = partition.clone();
            crate::power::with_genesis(partition, &KEY, slot).unwrap()
        };
        let mut good = put(&golden("slot-full"));
        let is = sealed_in(&good, &unlocked()).unwrap();

        let genesis = &is.private_key;
        let keys = unlocked();
        // Half of ML-DSA's seed, of a prime, and so on; each on its own.
        let planted = [
            (&genesis[..16], GENESIS_KEY),
            (&genesis[32 + 96..224], GENESIS_KEY),
            (&genesis[416 - 96..], GENESIS_KEY),
            (&is.wrapping_keys[7][16..], WRAPPING_KEY),
            (&stock()[5][16..32], TEST_KEY),
            (&keys.slot_key[..16], "the slot's key"),
            (&keys.key[..16], "the volume's key"),
        ];
        let blocks = good.len() / aspis_store::BLOCK_SIZE;
        for (part, what) in planted {
            // Behind the root records, in the last octets, and across two
            // blocks.
            for at in [
                90 * aspis_store::BLOCK_SIZE + 5,
                (blocks - 7) * aspis_store::BLOCK_SIZE - 9,
                good.len() - part.len(),
            ] {
                let place = at..at + part.len();
                let was = good[place.clone()].to_vec();
                good[place.clone()].copy_from_slice(part);
                let e = sealed_in(&good, &unlocked()).unwrap_err();
                assert_eq!(e, format!("{what} can be read on the disk, at {at:#x}"));
                good[place].copy_from_slice(&was);
            }
        }
        assert!(sealed_in(&good, &unlocked()).is_ok());

        // The whole of a slot in the open, beside the sealed one.
        let open = golden("open-slot-full");
        let at = 100 * aspis_store::BLOCK_SIZE;
        good[at..at + open.len()].copy_from_slice(&open);
        let e = sealed_in(&good, &unlocked()).unwrap_err();
        assert!(e.starts_with(GENESIS_KEY), "{e}");
        // And as the slot.
        let e = sealed_in(&put(&open), &unlocked()).unwrap_err();
        assert!(e.starts_with(TEST_KEY), "{e}");
    }

    /// After a hard stop a torn root record is passed over, and the slot of the
    /// other one is read. Of two slots the newer one says which node it is, and
    /// the keys of both are looked for.
    #[test]
    fn a_hard_stop_leaves_one_slot_or_two() {
        use aspis_store::BLOCK_SIZE;
        use aspis_store::format::root::{ROOT_LEN, SLOTS};

        let disk = Disk::encrypted("slot-stop");
        let partition = store_disk::partition(&disk.0).unwrap();
        let put =
            |of: &[u8], slot: &[u8]| crate::power::with_genesis(of.to_vec(), &KEY, slot).unwrap();
        let first = put(&partition, &golden("slot-first"));
        let later = put(&first, &golden("slot-full"));
        let rows = |octets: &[u8]| {
            let left = sealed_in_what_is_left(octets, &unlocked());
            left.map(|inside| inside.wrapping_keys.len())
        };
        assert_eq!(rows(&later), Ok(8));
        for slot in SLOTS {
            let at = slot as usize * BLOCK_SIZE;
            let record = at..at + ROOT_LEN;
            // Torn, with either slot in the other record.
            for (of, is) in [(&first, 0), (&later, 8)] {
                let mut torn = of.clone();
                torn[at + BLOCK_SIZE + 100] ^= 1;
                assert!(sealed_in(&torn, &unlocked()).is_err());
                assert_eq!(rows(&torn), Ok(is));
            }
            // Written before the other one, over a slot or over nothing.
            for before in [&first, &partition] {
                let mut half = before.clone();
                half[record.clone()].copy_from_slice(&later[record.clone()]);
                assert!(sealed_in(&half, &unlocked()).is_err());
                assert_eq!(rows(&half), Ok(8));
            }
        }
        // What was in the older slot isn't in the open either.
        let mut half = later.clone();
        let place = 90 * BLOCK_SIZE..90 * BLOCK_SIZE + 16;
        half[place].copy_from_slice(&unlocked().slot_key[..16]);
        assert!(rows(&half).is_err());
    }

    /// The root records with another slot are as whole as before, and only the
    /// slot is another one.
    #[test]
    fn another_slot_has_right_tags_around_it() {
        let disk = Disk::encrypted("other-slot");
        let own = golden("slot-next");
        let partition = store_disk::partition(&disk.0).unwrap();
        let partition = crate::power::with_genesis(partition, &KEY, &own).unwrap();
        store_disk::put(&disk.0, &partition).unwrap();
        for (other, why) in [
            (
                Other::InTheOpen,
                "a private key of the tests' stock can be read",
            ),
            (Other::Changed, "the slot doesn't open: Refused"),
        ] {
            let [a, b] = other.put(&disk.0, &KEY, &own).unwrap();
            assert_eq!(a, b);
            assert_eq!(a, other.slot(&own));
            let e = sealed(&disk.0, &unlocked()).unwrap_err();
            assert!(e.starts_with(why), "{e}");
        }
    }
}
