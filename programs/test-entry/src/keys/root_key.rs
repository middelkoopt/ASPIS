// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session of `aspis.keys.root`, the realm's root key (C35). It clears each
//! message that had a recovery key in it, and nothing here logs a file or a
//! recovery key.

use alloc::vec::Vec;

use aspis_crypto::Zeroizing;
use aspis_interfaces::aspis::keys::root::v1::{
    self as root, consts::MAX_PIECE, errors::Error, methods, types::u1::WaitsFor,
};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_session::{Rt, Session, Want};
use idl_rt::error::CallError;
use idl_rt::view::{Array, Bytes, Seq};

use super::{Room, alloc, bind, u};
use crate::{Process, opts, sleep_ms};

/// How often a call is asked again at the most.
const ASKS: u32 = 60;

/// What somebody who opens a file needs beside it.
pub(super) type Recovery = Zeroizing<[u8; 32]>;

/// Why the service didn't do it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    NotNow(WaitsFor),
    Stopped,
    NoSpare,
    Busy,
    NoRoot,
    NotSealed,
    AlreadySaved,
    OutOfOrder(u16),
    BadFile,
    Unchecked,
    UsedUp,
}

/// What the service said. Without an answer of its own the test is over.
fn no(e: &CallError<'_, Error<'_>>) -> Refusal {
    match e.app() {
        Some(Error::NotNow(why)) => Refusal::NotNow(why.waits_for),
        Some(Error::Stopped(_)) => Refusal::Stopped,
        Some(Error::NoSpare(_)) => Refusal::NoSpare,
        Some(Error::Busy(_)) => Refusal::Busy,
        Some(Error::NoRoot(_)) => Refusal::NoRoot,
        Some(Error::NotSealed(_)) => Refusal::NotSealed,
        Some(Error::AlreadySaved(_)) => Refusal::AlreadySaved,
        Some(Error::OutOfOrder(why)) => Refusal::OutOfOrder(why.filled),
        Some(Error::BadFile(_)) => Refusal::BadFile,
        Some(Error::Unchecked(_)) => Refusal::Unchecked,
        Some(Error::UsedUp(_)) => Refusal::UsedUp,
        _ => panic!("no answer about the root key: {e:?}"),
    }
}

/// The answer of a call that is asked again, once a second, while the service
/// waits for something: `make` and `seal` need new physical entropy, and after a
/// resume every call does. Such a call has done nothing.
fn patient<T>(mut call: impl FnMut() -> Result<T, Refusal>) -> Result<T, Refusal> {
    for _ in 0..ASKS {
        match call() {
            Err(Refusal::NotNow(_)) => sleep_ms(1_000),
            answer => return answer,
        }
    }
    call()
}

/// What `make` and `open` give: the root's public key, and the digest of the
/// emergency one.
#[derive(PartialEq, Eq)]
pub(super) struct Public {
    pub key: Vec<u8>,
    pub emergency: [u8; 32],
}

/// The ID of the realm number `n` of this test, which exists nowhere.
pub(super) fn realm(n: u64) -> ObjectId {
    // The form of a node's authority, UUID version 8.
    let node = Uuid::from_octets([0x85; 16]);
    ObjectId::from_parts(
        node,
        ObjectId::FIRST_MINTED + n,
        1,
        Class::REALM,
        Random::from_octets([7; 5]),
    )
}

fn digest(from: &Array<'_, u8, 32>) -> [u8; 32] {
    let mut out = [0; 32];
    for (to, octet) in out.iter_mut().zip(from.iter()) {
        *to = octet;
    }
    out
}

pub(super) struct RootKey<'p>(root::Client<Session<'p, Rt>>);

impl<'p> RootKey<'p> {
    /// A session through the client's one grant. The service is there.
    pub fn bind(p: &Process<'p, '_>, room: &mut Room) -> RootKey<'p> {
        let want = Want::all(&root::META, "test-keys");
        match bind(p.caller, p.named("manage"), &want) {
            Ok(mut channel) => {
                room.give(&mut channel);
                RootKey(root::Client { channel })
            }
            Err(e) => panic!("no session for the root key: {e:?}"),
        }
    }

    pub fn make(&mut self, realm: ObjectId, generation: u32) -> Result<Public, Refusal> {
        patient(|| {
            let req = methods::make::Request {
                realm: realm.octets(),
                generation,
                unknown_: u(),
            };
            let r = self.0.make(&opts(), req).map_err(|e| no(&e))?;
            Ok(Public {
                key: r.public_key.to_vec(),
                emergency: digest(&r.emergency),
            })
        })
    }

    pub fn piece(&mut self, offset: u16, piece: &[u8]) -> Result<(), Refusal> {
        patient(|| {
            let req = methods::fill::Request {
                offset,
                piece: Bytes::Borrowed(piece),
                unknown_: u(),
            };
            self.0.fill(&opts(), req).map(drop).map_err(|e| no(&e))
        })
    }

    /// Stages a whole file, in pieces.
    pub fn stage(&mut self, file: &[u8]) {
        let mut offset = 0;
        for piece in file.chunks(MAX_PIECE as usize) {
            if let Err(e) = self.piece(offset, piece) {
                panic!("no room for a piece at {offset}: {e:?}");
            }
            offset += piece.len() as u16;
        }
    }

    pub fn open(&mut self, file: &[u8], recovery: &[u8; 32]) -> Result<Public, Refusal> {
        patient(|| {
            let req = methods::open::Request {
                length: file.len() as u16,
                recovery: Array(Seq::Slice(&recovery[..])),
                unknown_: u(),
            };
            let r = match self.0.open(&opts(), req) {
                Ok(r) => Ok(Public {
                    key: r.public_key.to_vec(),
                    emergency: digest(&r.emergency),
                }),
                Err(e) => Err(no(&e)),
            };
            self.0.channel.clear_messages();
            r
        })
    }

    pub fn sign(&mut self, digest: &[u8; 64]) -> Result<Vec<u8>, Refusal> {
        patient(|| {
            let req = methods::sign::Request {
                digest: Array(Seq::Slice(digest)),
                unknown_: u(),
            };
            let r = self.0.sign(&opts(), req).map_err(|e| no(&e))?;
            Ok(r.signature.to_vec())
        })
    }

    pub fn seal(&mut self) -> Result<(), Refusal> {
        patient(|| {
            let r = self
                .0
                .seal(&opts(), methods::seal::Request { unknown_: u() });
            r.map(drop).map_err(|e| no(&e))
        })
    }

    pub fn sealed(&mut self) -> Result<Vec<u8>, Refusal> {
        patient(|| {
            let req = methods::sealed::Request { unknown_: u() };
            let r = self.0.sealed(&opts(), req).map_err(|e| no(&e))?;
            Ok(r.file.to_vec())
        })
    }

    pub fn recovery(&mut self) -> Result<Recovery, Refusal> {
        patient(|| {
            let req = methods::recovery::Request { unknown_: u() };
            let r = match self.0.recovery(&opts(), req) {
                Ok(r) => {
                    let mut key = Recovery::new([0; 32]);
                    for (to, octet) in key.iter_mut().zip(r.key.iter()) {
                        *to = octet;
                    }
                    Ok(key)
                }
                Err(e) => Err(no(&e)),
            };
            self.0.channel.clear_messages();
            r
        })
    }

    pub fn check(&mut self, file: &[u8], recovery: &[u8; 32]) -> Result<(), Refusal> {
        patient(|| {
            let req = methods::check::Request {
                length: file.len() as u16,
                recovery: Array(Seq::Slice(&recovery[..])),
                unknown_: u(),
            };
            let r = self.0.check(&opts(), req).map(drop).map_err(|e| no(&e));
            self.0.channel.clear_messages();
            r
        })
    }

    pub fn end(&mut self) -> Result<(), Refusal> {
        patient(|| {
            let r = self.0.end(&opts(), methods::end::Request { unknown_: u() });
            r.map(drop).map_err(|e| no(&e))
        })
    }

    pub fn emergency(&mut self) -> Result<Vec<u8>, Refusal> {
        patient(|| {
            let req = methods::emergency::Request { unknown_: u() };
            let r = self.0.emergency(&opts(), req).map_err(|e| no(&e))?;
            Ok(r.public_key.to_vec())
        })
    }
}
