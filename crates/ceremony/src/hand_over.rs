// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the founding node hands over its two secrets to the person who founds
//! the realm: the recovery key of the root key's file, and the first
//! administrator's code.
//!
//! **Neither is ever on a disk in the open.** Whoever asks the person makes a
//! pair of X-Wing keys for this one founding, keeps the private half in
//! memory, and puts the public one among the answers. The node encrypts both
//! secrets to it ([`seal`]), and the other side opens them ([`open`]). Both
//! sides use this module.
//!
//! **The record** is `hand_over` of `aspis.ceremony.record/1`:
//!
//! 1. X-Wing makes a shared secret from 64 random octets, and the ciphertext
//!    that carries it.
//! 2. The *associated data* is a label, the realm, the node, the SHA3-256 of
//!    the root key's file as it was saved, and that of the public key.
//! 3. The *key* is the SHA3-256 of another label, the shared secret, and the
//!    SHA3-256 of the associated data.
//! 4. The body is the recovery key and the code, encrypted with
//!    ChaCha20-Poly1305 under that key and the associated data. The nonce is
//!    zeros, since each key is used once.
//!
//! So a record opens only with its own file, realm and node, and never what
//! was made for another founding.
//!
//! **It doesn't say who made it.** Everybody may encrypt to a public key. So
//! somebody who can write to the ceremony's disk while the realm is founded
//! can put a record of their own there, together with a root key's file of
//! their own. They can also put their own public key in the place of the
//! person's. The node logs the start of the digest of the key that it used
//! ([`KeyName`]), and whoever has the private half compares it with their own
//! before they show anything.
//!
//! **X-Wing isn't a standard yet** (`aspis_crypto::xwing`), so the record
//! names its form, and a later one can have another method.
//!
//! The work leaves copies of the secrets on the stack (`aspis_crypto`'s
//! documentation). A program that must not leave any calls this inside
//! `aspis_crypto::stack::wiped`.

use alloc::boxed::Box;
use core::fmt;

pub use aspis_crypto::xwing::{
    PUBLIC_KEY_LEN, RANDOMNESS_LEN, XWingPublicKey, XWingSecretKey as PrivateKey,
};
use aspis_crypto::{
    Zeroizing,
    aead::{ChaCha20Poly1305Key, KEY_LEN, NONCE_LEN, TAG_LEN},
    hash::{Sha3_256, sha3_256},
    xwing::XWingCiphertext,
};
use aspis_object_id::ObjectId;
use idl_rt::view::{Array, Seq};

use crate::{
    code::{CODE, Code},
    disk::{Body, decode},
    types,
};

/// The version of the record's form and of its method.
pub const FORMAT: u16 = 1;
/// The octets of a recovery key.
pub const RECOVERY_KEY: usize = 32;

/// The two secrets.
const SECRETS: usize = RECOVERY_KEY + CODE;
/// The body: the secrets, and their tag.
const SEALED: usize = SECRETS + TAG_LEN;

// Neither label begins with the other, and each names the version.
const ABOUT: &[u8] = b"aspis.ceremony.hand-over/1 about";
const KEY: &[u8] = b"aspis.ceremony.hand-over/1 key";

/// Each key encrypts one record.
const NONCE: [u8; NONCE_LEN] = [0; NONCE_LEN];

// The record's fields have these lengths.
const _: () = {
    assert!(PUBLIC_KEY_LEN == crate::consts::HAND_OVER_KEY_LEN as usize);
    assert!(
        aspis_crypto::xwing::CIPHERTEXT_LEN == crate::consts::HAND_OVER_CIPHERTEXT_LEN as usize
    );
    assert!(SEALED == 64);
};

/// The key that the root key's file is encrypted under: 32 random octets,
/// which clear themselves and never print themselves.
pub struct RecoveryKey(Box<Zeroizing<[u8; RECOVERY_KEY]>>);

impl RecoveryKey {
    /// A copy of `octets`. Zeros are refused, so that a buffer that nobody
    /// filled can't become a key (ADR 0069, rule 3).
    pub fn copied(octets: &[u8; RECOVERY_KEY]) -> Option<Self> {
        let mut key = Self(Box::new(Zeroizing::new([0; RECOVERY_KEY])));
        key.0.copy_from_slice(octets);
        let is_drawn = key.octets().iter().fold(0, |all, octet| all | octet) != 0;
        is_drawn.then_some(key)
    }

    /// The octets, for the key service, and for the person.
    pub fn octets(&self) -> &[u8; RECOVERY_KEY] {
        &self.0
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

/// What a record belongs to, beside its public key.
#[derive(Clone, Copy, Debug)]
pub struct About<'a> {
    /// The realm.
    pub realm: &'a ObjectId,
    /// The founding node's own object.
    pub node: &'a ObjectId,
    /// The root key's file, octet for octet as it is on the disk.
    pub file: &'a [u8],
}

/// The associated data.
struct Associated {
    octets: [u8; ABOUT.len() + 4 * 32],
}

impl Associated {
    fn of(about: &About<'_>, to: &XWingPublicKey) -> Self {
        let mut octets = [0; ABOUT.len() + 4 * 32];
        let parts = [
            ABOUT,
            about.realm.as_octets(),
            about.node.as_octets(),
            &sha3_256(about.file),
            &digest(to),
        ];
        // The parts have as many octets as there is room for.
        let from = parts.into_iter().flatten();
        octets
            .iter_mut()
            .zip(from)
            .for_each(|(to, from)| *to = *from);
        Self { octets }
    }

    /// The key of the body.
    fn key(&self, shared: &[u8; KEY_LEN]) -> ChaCha20Poly1305Key {
        let mut hash = Sha3_256::new();
        hash.update(KEY);
        hash.update(shared);
        hash.update(&sha3_256(&self.octets));
        ChaCha20Poly1305Key::from_bytes(&Zeroizing::new(hash.finalize()))
    }
}

fn digest(key: &XWingPublicKey) -> [u8; 32] {
    sha3_256(&key.to_bytes())
}

/// The first half of a public key's SHA3-256, by which two people or programs
/// see that they mean the same key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyName(pub [u8; 16]);

impl KeyName {
    /// This key's.
    pub fn of(key: &XWingPublicKey) -> Self {
        let mut name = [0; 16];
        name.iter_mut()
            .zip(digest(key))
            .for_each(|(to, octet)| *to = octet);
        Self(name)
    }
}

impl fmt::Display for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
    }
}

/// Encrypts both secrets to `to`. `random` is fresh from the entropy service,
/// and is used for this record alone. None if half of it is zeros, or if `to`
/// is a key that nothing can be encrypted to.
pub fn seal(
    to: &XWingPublicKey,
    about: &About<'_>,
    recovery: &RecoveryKey,
    code: &Code,
    random: &[u8; RANDOMNESS_LEN],
) -> Option<Body> {
    let (ciphertext, shared) = to.encapsulate(random).ok()?;
    let associated = Associated::of(about, to);
    let mut plain = Zeroizing::new([0; SECRETS]);
    let secrets = recovery.octets().iter().chain(code.octets());
    plain
        .iter_mut()
        .zip(secrets)
        .for_each(|(to, from)| *to = *from);
    let mut body = [0; SEALED];
    associated
        .key(shared.as_bytes())
        .seal(&NONCE, &associated.octets, &plain[..], &mut body)
        .ok()?;
    let ciphertext = ciphertext.to_bytes();
    Body::of_hand_over(&types::HandOver {
        format: FORMAT,
        realm: about.realm.octets(),
        node: about.node.octets(),
        ciphertext: Array(Seq::Slice(&ciphertext)),
        body: Array(Seq::Slice(&body)),
    })
}

/// Why a record gives nothing. **It says no more than this,** and nothing of
/// what was decrypted is left.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unopened {
    /// The record isn't whole.
    NotWhole,
    /// Its form is one that this version doesn't know.
    OtherFormat(u16),
    /// It is about something else, or was made for another key, or was
    /// changed.
    DoesNotOpen,
}

/// The two secrets of a founding.
#[derive(Debug)]
pub struct Secrets {
    /// What opens the root key's file.
    pub recovery: RecoveryKey,
    /// What the first administrator starts with.
    pub code: Code,
}

/// Opens `record`, the body of its area, with the private half of the key that
/// the answers had. `about` is what the caller knows of the founding from
/// elsewhere, and a record of any other doesn't open.
pub fn open(with: &PrivateKey, about: &About<'_>, record: &[u8]) -> Result<Secrets, Unopened> {
    let Some(record) = decode(record, types::HandOver::decode) else {
        return Err(Unopened::NotWhole);
    };
    if record.format != FORMAT {
        return Err(Unopened::OtherFormat(record.format));
    }
    if record.realm != about.realm.octets() || record.node != about.node.octets() {
        return Err(Unopened::DoesNotOpen);
    }
    opened(with, about, &record).ok_or(Unopened::DoesNotOpen)
}

fn opened(with: &PrivateKey, about: &About<'_>, record: &types::HandOver<'_>) -> Option<Secrets> {
    let mut ciphertext = [0; aspis_crypto::xwing::CIPHERTEXT_LEN];
    copy(&mut ciphertext, record.ciphertext.iter());
    let ciphertext = XWingCiphertext::from_bytes(&ciphertext).ok()?;
    let shared = with.decapsulate(&ciphertext).ok()?;
    let associated = Associated::of(about, &with.public_key());
    let mut body = [0; SEALED];
    copy(&mut body, record.body.iter());
    // It is zeroed if the tag doesn't fit.
    let mut plain = Zeroizing::new([0; SECRETS]);
    associated
        .key(shared.as_bytes())
        .open(&NONCE, &associated.octets, &body, &mut plain[..])
        .ok()?;
    Some(Secrets {
        recovery: RecoveryKey::copied(plain.first_chunk()?)?,
        code: Code::copied(plain.last_chunk()?)?,
    })
}

/// Both have the same length, by the record's type.
fn copy(to: &mut [u8], from: impl Iterator<Item = u8>) {
    to.iter_mut().zip(from).for_each(|(to, octet)| *to = octet);
}
