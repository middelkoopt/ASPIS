// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node whose realm a person founded (C36), after a start of the image
//! without the ceremony. This only looks, and says what is there:
//!
//! - the realm and its newest signed root, from the authorization service;
//! - whose node it is, and which of its keys are there, from the key service;
//! - the object that the realm's provider starts with, by its size and its
//!   hash: nobody but its manager may read it, and nothing of it is a line
//!   here.
//!
//! `xtask/src/boot_test.rs` compares the realm's and the node's IDs with those
//! of the founding.

use aspis_crypto::hash::Sha3_256;
use aspis_interfaces::aspis::{
    authz::v1::types::Phase,
    keys::manage::v1::{self as manage, methods as managing, types::KeyState},
    store::v1::{self as store, methods as stored},
    tree::v1 as tree,
};
use aspis_object_id::{Uuid, well_known};
use aspis_session::{Rt, Session};
use aspis_tree::root::SignedRoot;
use idl_rt::view::Str;

use super::{SET, again::hex, bound, client, opts, papers::need, u, until};
use crate::Process;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut authz = client::<SET>(p, "ceremony");
    let s = until(&mut authz, "served", |s| s.phase == Phase::SERVING);
    let realm = need("a realm's ID", s.realm.ok_or("none"));
    say!(p, "the realm's ID is {}", hex(&realm));
    let signed = (s.epoch, s.signed, s.generation, s.crl_number);
    assert_eq!(signed, (1, 1, 1, 1), "somebody changed the tree");
    let channel: Session<'_, Rt> = bound(p, "ceremony", &tree::META, None);
    let mut tree = tree::Client { channel };
    let req = tree::methods::newest::Request { unknown_: u() };
    let newest = need("the newest root", tree.newest(&opts(), req));
    let root = need("a root", newest.root.ok_or("none"));
    let root = need("the newest root", SignedRoot::decode(&root));
    assert_eq!(root.body().realm().octets(), realm, "another realm's root");
    say!(
        p,
        "its root is signed at epoch {}",
        root.body().epoch().get()
    );

    let node = keys(p);
    object(p, node);
    say!(p, "the realm is as it was founded");
    0
}

/// Says whose node this is and what keys it has, and returns its ID.
fn keys(p: &mut Process<'_, '_>) -> Uuid {
    let groups = [Str::Borrowed("watch")];
    let channel: Session<'_, Rt> = bound(p, "keys", &manage::META, Some(&groups));
    let mut keys = manage::Client { channel };
    let req = managing::status::Request { unknown_: u() };
    let status = need("the key service's status", keys.status(&opts(), req));
    let node = need("the node's ID", status.node.ok_or("none"));
    let domain = need("the realm's name", status.realm.ok_or("none"));
    say!(
        p,
        "this is the node {} of the realm {}",
        hex(&node),
        &*domain
    );
    let req = managing::list::Request { unknown_: u() };
    let rows = need("the keys", keys.list(&opts(), req)).rows;
    let live = rows.iter().filter(|row| row.state == KeyState::LIVE);
    let mut purposes: super::alloc::vec::Vec<_> =
        live.filter_map(|row| Some(row.purpose?.0)).collect();
    purposes.sort_unstable();
    say!(p, "its live keys are for the purposes {purposes:?}");
    let mut ids = Sha3_256::new();
    for row in rows.iter().filter(|row| row.state == KeyState::LIVE) {
        ids.update(&need("a live key's ID", row.key.ok_or("none")));
    }
    say!(
        p,
        "its live keys' IDs have the hash {}",
        hex(&ids.finalize())
    );
    Uuid::from_octets(node)
}

/// Says how long the provider's first object is, and its hash.
fn object(p: &mut Process<'_, '_>, node: Uuid) {
    let id = well_known::provider_state(node);
    let object = need("the object's ID", id.ok_or("none")).octets();
    let channel: Session<'_, Rt> = bound(p, "store", &store::META, None);
    let mut store = store::Client { channel };
    let mut hash = Sha3_256::new();
    let mut seen = 0;
    loop {
        let req = stored::read_page::Request {
            object,
            page: seen / super::PAGE as u64,
            unknown_: u(),
        };
        let read = need("a page of the object", store.read_page(&opts(), req));
        let left = (read.size - seen).min(super::PAGE as u64);
        // What an answer leaves out is zero.
        let mut page = [0; super::PAGE as usize];
        page[..read.data.len()].copy_from_slice(&read.data);
        hash.update(&page[..left as usize]);
        seen += left;
        if seen == read.size {
            break;
        }
    }
    say!(
        p,
        "the provider's object has {seen} octets, and their hash is {}",
        hex(&hash.finalize())
    );
}
