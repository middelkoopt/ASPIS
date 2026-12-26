// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service, as this service uses it: who the node is, and the key
//! that signs roots.
//!
//! **Two grants, and one of them signs.** The one for the tree's key names no
//! other key. The one for the management has the group `watch` alone, which
//! gives nothing that signs or changes.
//!
//! A session of the tree's key is that one key's. The service gives none
//! while there is no such key, and once the key is destroyed its session says
//! so. Then the next one may be another key's, so it is bound anew.

use alloc::boxed::Box;

use aspis_authz::world::{Identity, KeyService, NoKey, Time};
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_interfaces::aspis::keys::{
    manage::v1::{self as manage, methods as managing},
    v1::{self as keys, errors::Error, methods as signing},
};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Long, Session};
use idl_rt::{
    error::CallError,
    meta::InterfaceMeta,
    view::{Array, Seq, Str, Unknown},
};

use crate::link::{Kind, Link, Undone, Why};

/// The longest answer about the tree's key, in octets: the room that a
/// [`Keys`] needs.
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

/// What the program has of the key service. All of it stays the program's.
#[derive(Clone, Copy, Debug)]
pub struct KeyGrants {
    /// The bind grant for `aspis.keys`, whose role is the tree's key.
    pub tree: CSlot,
    /// The one for `aspis.keys.manage`, with the group `watch`.
    pub watch: CSlot,
}

/// What the grant for the management allows.
const WATCH: &[Str<'static>] = &[Str::Borrowed("watch")];

type Signer<'a, K> = keys::Client<Session<'a, K>>;
type Manager<'a, K> = manage::Client<Session<'a, K>>;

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
fn exactly<const N: usize>(octets: &[u8]) -> Result<Box<[u8; N]>, Undone> {
    let octets: Box<[u8]> = octets.into();
    octets.try_into().map_err(|_| Undone::UNUSABLE)
}

impl<'a, K: Kernel> Keys<'a, K> {
    /// It does nothing yet. `room` is for long answers: [`ROOM`] octets, and
    /// a copier for [`ROOM_PAGES`].
    pub fn new(
        caller: &Caller<'a, K>,
        grants: KeyGrants,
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
            groups: Some(WATCH),
            client: |channel| manage::Client { channel },
            channel: |client: &mut Manager<'a, K>| &mut client.channel,
        };
        Keys {
            signer: Link::new(caller, grants.tree, signer).with_long(Long {
                copier,
                answer: room,
                out: None,
            }),
            manager: Link::new(caller, grants.watch, manager),
        }
    }
}

impl<K: Kernel> KeyService for Keys<'_, K> {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        let status = self.manager.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = managing::status::Request { unknown_ };
            let reply = client
                .status(opts, request)
                .map_err(|e| Undone::of(&e, |_| Why::Refused))?;
            // Without a node nothing else of it says anything.
            Ok(reply.node.map(|node| Identity {
                node: Uuid::from_octets(node),
                former: reply.former.map(Uuid::from_octets),
                incarnation: reply.incarnation,
                lost_slot: reply.lost_slot,
            }))
        });
        status.ok().flatten().ok_or(NoKey)
    }

    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        let key = self.signer.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = signing::public_key::Request { unknown_ };
            let reply = client.public_key(opts, request);
            exactly(&reply.map_err(|e| undone(&e))?.key)
        });
        key.map_err(|_| NoKey)
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        let signature = self.signer.ask(until, |client, opts| {
            let request = signing::sign::Request {
                digest: Array(Seq::Slice(digest)),
                unknown_: unknown(),
            };
            let reply = client.sign(opts, request);
            exactly(&reply.map_err(|e| undone(&e))?.signature)
        });
        signature.map_err(|_| NoKey)
    }
}
