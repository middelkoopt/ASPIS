// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the founding node hands over: that the right key opens it, that
//! nothing else does, and that it is what the module says. **Every key and
//! code here is a TEST value,** which protects nothing.

mod common;

use aspis_ceremony::{
    code::Code,
    hand_over::{
        About, KeyName, PUBLIC_KEY_LEN, PrivateKey, RANDOMNESS_LEN, RecoveryKey, Unopened,
        XWingPublicKey, open, seal,
    },
};
use aspis_crypto::hash::sha3_256;
use common::ids;

/// A record's length.
const RECORD: usize = 2 + 2 * 32 + 1_120 + 64;
/// Where its body begins.
const BODY: usize = RECORD - 64;

const RECOVERY: [u8; 32] = *b"TEST recovery key, not a secret!";
const CODE: [u8; 16] = *b"TEST code, known";
const FILE: &[u8] = b"a root key's file, which is octets here";

fn person() -> PrivateKey {
    PrivateKey::from_bytes(b"TEST key of a person, no secret!").unwrap()
}

/// 64 octets that nobody drew.
fn random() -> [u8; RANDOMNESS_LEN] {
    std::array::from_fn(|i| i as u8 + 1)
}

fn with(file: &[u8], then: impl FnOnce(&About<'_>)) {
    let ids = ids();
    then(&About {
        realm: &ids.realm,
        node: &ids.node,
        file,
    });
}

fn sealed(to: &XWingPublicKey, about: &About<'_>, random: &[u8; RANDOMNESS_LEN]) -> Vec<u8> {
    let recovery = RecoveryKey::copied(&RECOVERY).unwrap();
    let code = Code::copied(&CODE).unwrap();
    let body = seal(to, about, &recovery, &code, random).expect("it can be encrypted");
    body.octets().to_vec()
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

#[test]
fn the_persons_key_opens_it() {
    with(FILE, |about| {
        let record = sealed(&person().public_key(), about, &random());
        assert_eq!(record.len(), RECORD);
        let secrets = open(&person(), about, &record).unwrap();
        assert_eq!(*secrets.recovery.octets(), RECOVERY);
        assert_eq!(*secrets.code.octets(), CODE);
        // Neither is in it in the open.
        for half in RECOVERY.chunks(16).chain(CODE.chunks(8)) {
            assert!(!record.windows(half.len()).any(|window| window == half));
        }
    });
}

/// **These values were computed apart from the library,** by
/// `tests/data/hand-over-golden.py`, which says how to run it. A record that
/// was written before a change couldn't be opened after it. So a change here
/// is another format, with a number of its own.
#[test]
fn the_record_is_what_another_program_computes() {
    with(FILE, |about| {
        let to = person().public_key();
        let record = sealed(&to, about, &random());
        let body = "8d8a60468a5f10f7facde689697f618d6116360e38a96fdfc3cac185f6668578\
                    176baacb111fc3d78f4c5562e2d2c607be5a64f1e9df3075a14302c8e0484d09";
        assert_eq!(hex(&record[BODY..]), body);
        let whole = "277367fd03ed0f665e71471635513934524e5221b8f61a14de2c8863e9054577";
        assert_eq!(hex(&sha3_256(&record)), whole);
        let name = "b5fd51d1d702630841b3725a83f44b27";
        assert_eq!(KeyName::of(&to).to_string(), name);
    });
}

/// What `tests/data/hand-over-golden.py` reads.
#[test]
#[ignore = "writes the file that INPUTS names"]
fn write_the_inputs() {
    with(FILE, |about| {
        let key = person();
        let (ciphertext, shared) = key.public_key().encapsulate(&random()).unwrap();
        let inputs = [
            ("realm", about.realm.octets().to_vec()),
            ("node", about.node.octets().to_vec()),
            ("file", FILE.to_vec()),
            ("public_key", key.public_key().to_bytes().to_vec()),
            ("recovery_key", RECOVERY.to_vec()),
            ("code", CODE.to_vec()),
            ("ciphertext", ciphertext.to_bytes().to_vec()),
            ("shared", shared.as_bytes().to_vec()),
        ];
        let lines = inputs.map(|(name, octets)| format!("{name} {}\n", hex(&octets)));
        let file = std::env::var_os("INPUTS").expect("INPUTS names a file");
        std::fs::write(file, lines.concat()).unwrap();
    });
}

#[test]
fn each_flipped_octet_is_refused() {
    with(FILE, |about| {
        let good = sealed(&person().public_key(), about, &random());
        for at in 0..good.len() {
            for flip in [1, 0x80, 0xff] {
                let mut record = good.clone();
                record[at] ^= flip;
                let want = match at {
                    0..2 => Unopened::OtherFormat(u16::from_be_bytes([record[0], record[1]])),
                    _ => Unopened::DoesNotOpen,
                };
                let found = open(&person(), about, &record);
                assert_eq!(found.err(), Some(want), "octet {at}");
            }
        }
    });
}

#[test]
fn a_cut_record_is_not_whole() {
    with(FILE, |about| {
        let good = sealed(&person().public_key(), about, &random());
        for length in 0..good.len() {
            let found = open(&person(), about, &good[..length]);
            assert_eq!(found.err(), Some(Unopened::NotWhole), "{length} octets");
        }
        let longer = [&good[..], &[0]].concat();
        let found = open(&person(), about, &longer);
        assert_eq!(found.err(), Some(Unopened::NotWhole));
    });
}

/// Another person's key, another realm, node or file.
#[test]
fn it_opens_for_its_own_founding_alone() {
    with(FILE, |about| {
        let record = sealed(&person().public_key(), about, &random());
        let refused = |key: &PrivateKey, about: &About<'_>, record: &[u8]| {
            let found = open(key, about, record);
            assert_eq!(found.err(), Some(Unopened::DoesNotOpen));
        };
        let other = PrivateKey::from_bytes(b"TEST key of another, no secret!!").unwrap();
        refused(&other, about, &record);

        let ids = ids();
        let of_another_realm = About {
            realm: &ids.rpc_ca,
            ..*about
        };
        let of_another_node = About {
            node: &ids.administrator,
            ..*about
        };
        let with_another_file = About {
            file: b"another root key's file",
            ..*about
        };
        let with_a_longer_file = About {
            file: &[FILE, b"!"].concat(),
            ..*about
        };
        for other in [
            of_another_realm,
            of_another_node,
            with_another_file,
            with_a_longer_file,
        ] {
            refused(&person(), &other, &record);
            // Nor does it if the record says what the reader expects.
            let mut said = record.clone();
            said[2..34].copy_from_slice(&other.realm.octets());
            said[34..66].copy_from_slice(&other.node.octets());
            refused(&person(), &other, &said);
        }
        // Two records can't be mixed.
        let second = sealed(&person().public_key(), about, &[0x77; RANDOMNESS_LEN]);
        let mixed = [&record[..BODY], &second[BODY..]].concat();
        refused(&person(), about, &mixed);
        assert!(open(&person(), about, &second).is_ok());
    });
}

/// Octets that nobody drew, or a public key whose shared secret everybody
/// knows, make no record.
#[test]
fn nothing_is_encrypted_with_zeros() {
    with(FILE, |about| {
        let recovery = RecoveryKey::copied(&RECOVERY).unwrap();
        let code = Code::copied(&CODE).unwrap();
        let to = person().public_key();
        for zeros in [0..64, 0..32, 32..64] {
            let mut random = random();
            random[zeros.clone()].fill(0);
            let found = seal(&to, about, &recovery, &code, &random);
            assert!(found.is_none(), "{zeros:?}");
        }
        // X25519's half is the last 32 octets.
        let mut weak = to.to_bytes();
        weak[PUBLIC_KEY_LEN - 32..].fill(0);
        let weak = XWingPublicKey::from_bytes(&weak).unwrap();
        assert!(seal(&weak, about, &recovery, &code, &random()).is_none());
    });
    assert!(RecoveryKey::copied(&[0; 32]).is_none());
}

#[test]
fn nothing_prints_the_secrets() {
    with(FILE, |about| {
        let record = sealed(&person().public_key(), about, &random());
        let secrets = open(&person(), about, &record).unwrap();
        let printed = format!("{secrets:?}");
        assert_eq!(
            printed,
            "Secrets { recovery: RecoveryKey(..), code: Code(..) }"
        );
        let secrets = open(&person(), about, &record[1..]);
        assert_eq!(format!("{secrets:?}"), "Err(NotWhole)");
    });
}
