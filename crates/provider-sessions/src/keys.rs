// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service, as the provider uses it: the realm's key for tokens, and
//! who the node is.
//!
//! **One grant, whose role is the token key's purpose.** It is for `aspis.keys`
//! and for `aspis.keys.manage` with the groups `watch` and `replace`, and the
//! service replaces no key of another purpose for it.
//!
//! A session of `aspis.keys` is that of one key. Once the key is gone the
//! session says so, and a new one is bound, which may be another key's.

use alloc::vec::Vec;

use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_interfaces::aspis::keys::{
    manage::v1::{self as manage, methods as managing},
    v1::{self as keys, errors::Error, methods as signing},
};
use aspis_object_id::Uuid;
use aspis_provider::outside::{NoAnswer, NotReplaced, NotSigned};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Long, Session};
use aspis_tree_replica::Time;
use idl_rt::{
    error::CallError,
    meta::InterfaceMeta,
    view::{Array, Seq, Str, Unknown},
    wire::Id,
};

use crate::link::{Kind, Link, Undone, Why};

/// The longest answer about the key, in octets: the room that a [`Keys`]
/// needs.
pub const ROOM: usize = longest(&keys::META);
/// The pages that its copier needs addresses for.
pub const ROOM_PAGES: u64 = (ROOM as u64).div_ceil(4096) + 1;

const fn longest(meta: &InterfaceMeta) -> usize {
    let mut most = 0;
    let mut rest = meta.methods;
    while let [method, more @ ..] = rest {
        if let Some(reply) = &method.reply
            && reply.max > most
        {
            most = reply.max;
        }
        rest = more;
    }
    most as usize
}

/// The groups of the management that the grant allows.
const GROUPS: &[Str<'static>] = &[Str::Borrowed("watch"), Str::Borrowed("replace")];

type Signer<'a, K> = keys::Client<Session<'a, K>>;
type Manager<'a, K> = manage::Client<Session<'a, K>>;

/// What the key service says of the node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// The node's authority.
    pub node: Uuid,
    /// The one that it had before, if somebody gave that up.
    pub former: Option<Uuid>,
    /// Some keys are the realm's, and locked since the node was restored.
    pub is_locked: bool,
}

/// The key service (module docs).
pub struct Keys<'a, K: Kernel> {
    signer: Link<'a, K, Signer<'a, K>>,
    manager: Link<'a, K, Manager<'a, K>>,
}

impl<K: Kernel> core::fmt::Debug for Keys<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys").finish_non_exhaustive()
    }
}

fn unknown<'u>() -> Unknown<'u> {
    Unknown::default()
}

/// A session of a key that is gone is of no use, and another may be there.
fn undone(e: &CallError<'_, Error<'_>>) -> Undone {
    let mut undone = Undone::of(e, |_| Why::Refused);
    undone.over |= matches!(e.app(), Some(Error::NoKey(_)));
    undone
}

/// The octets of an answer, if there are as many as there must be.
fn exactly(octets: &[u8], len: usize) -> Result<Vec<u8>, Undone> {
    if octets.len() == len {
        Ok(octets.to_vec())
    } else {
        Err(Undone::UNUSABLE)
    }
}

/// Why the service didn't replace the key, as far as it matters here.
enum Not {
    NoSpare,
    /// There is no such key any more.
    Gone,
}

impl<'a, K: Kernel> Keys<'a, K> {
    /// Over the bind grant in this slot, which stays the caller's. Nothing is
    /// called yet. `room` is for long answers: [`ROOM`] octets, and a copier
    /// for [`ROOM_PAGES`].
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        copier: K::Copier,
        room: &'a mut [u8],
    ) -> Self {
        let signer = Kind {
            meta: &keys::META,
            groups: None,
            client: |channel| keys::Client { channel },
            channel: |client: &mut Signer<'a, K>| &mut client.channel,
        };
        let manager = Kind {
            meta: &manage::META,
            groups: Some(GROUPS),
            client: |channel| manage::Client { channel },
            channel: |client: &mut Manager<'a, K>| &mut client.channel,
        };
        Keys {
            signer: Link::new(caller, grant, signer).with_long(Long {
                copier,
                answer: room,
                out: None,
            }),
            manager: Link::new(caller, grant, manager),
        }
    }

    /// Who the node is. No answer before the service knows that.
    pub fn status(&mut self, until: Time) -> Result<Status, NoAnswer> {
        let status = self.manager.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = managing::status::Request { unknown_ };
            let reply = client
                .status(opts, request)
                .map_err(|e| Undone::of(&e, |_| Why::Refused))?;
            // Without a node nothing else of it says anything.
            Ok(reply.node.map(|node| Status {
                node: Uuid::from_octets(node),
                former: reply.former.map(Uuid::from_octets),
                is_locked: reply.locked > 0,
            }))
        });
        status.ok().flatten().ok_or(NoAnswer)
    }

    /// The key's public half.
    pub fn public_key(&mut self, until: Time) -> Result<Vec<u8>, NoAnswer> {
        let key = self.signer.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = signing::public_key::Request { unknown_ };
            let reply = client.public_key(opts, request);
            exactly(&reply.map_err(|e| undone(&e))?.key, PUBLIC_KEY_LEN)
        });
        key.map_err(|_| NoAnswer)
    }

    /// The key's signature under a digest. **What the messages had of it is
    /// cleared.**
    pub fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NotSigned> {
        let signature = self.signer.ask(until, |client, opts| {
            let request = signing::sign::Request {
                digest: Array(Seq::Slice(digest)),
                unknown_: unknown(),
            };
            match client.sign(opts, request) {
                Ok(reply) => exactly(&reply.signature, SIGNATURE_LEN).map(Some),
                Err(e) if matches!(e.app(), Some(Error::Locked(_))) => Ok(None),
                Err(e) => Err(undone(&e)),
            }
        });
        self.signer.clear();
        match signature {
            Ok(Some(signature)) => Ok(signature),
            Ok(None) => Err(NotSigned::Locked),
            Err(_) => Err(NotSigned::NoAnswer),
        }
    }

    /// The key's public half and its ID, both on one session, so of one key.
    fn key(&mut self, until: Time) -> Result<(Vec<u8>, Id), NoAnswer> {
        let key = self.signer.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = signing::public_key::Request { unknown_ };
            let reply = client.public_key(opts, request);
            let public = exactly(&reply.map_err(|e| undone(&e))?.key, PUBLIC_KEY_LEN)?;
            let unknown_ = unknown();
            let request = signing::info::Request { unknown_ };
            let info = client.info(opts, request).map_err(|e| undone(&e))?;
            Ok((public, info.key))
        });
        key.map_err(|_| NoAnswer)
    }

    /// Has another key take the place of the one with the public half `old`.
    ///
    /// **The change names the key by its ID, and is sent once.** The service
    /// refuses it if that key is gone, so an answer that got lost can't cost a
    /// second key: whoever asks again with the same `old` gets the new one.
    pub fn replace(&mut self, old: &[u8], until: Time) -> Result<Vec<u8>, NotReplaced> {
        let no_answer = |NoAnswer| NotReplaced::NoAnswer;
        let (public, id) = self.key(until).map_err(no_answer)?;
        if public != old {
            return Ok(public);
        }
        let replaced = self.manager.change(until, |client, opts| {
            use manage::errors::Error;
            let unknown_ = unknown();
            let request = managing::replace::Request { old: id, unknown_ };
            match client.replace(opts, request) {
                Ok(_) => Ok(Ok(())),
                Err(e) => match e.app() {
                    Some(Error::NoSpare(_)) => Ok(Err(Not::NoSpare)),
                    Some(Error::NoSuchKey(_)) => Ok(Err(Not::Gone)),
                    // Of `unfinished` nobody knows whether it was done.
                    _ => Err(Undone::of(&e, |_| Why::Unknown)),
                },
            }
        });
        match replaced {
            Ok(Ok(()) | Err(Not::Gone)) => {}
            Ok(Err(Not::NoSpare)) => return Err(NotReplaced::NoSpare),
            Err(_) => return Err(NotReplaced::NoAnswer),
        }
        // The session was the old key's.
        self.signer.forget();
        let public = self.public_key(until).map_err(no_answer)?;
        if public == old {
            return Err(NotReplaced::NoAnswer);
        }
        Ok(public)
    }
}
