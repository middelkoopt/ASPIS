// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the realm ceremony's program (ADR 0094; C35), and that of the
//! disk's driver that it uses alone.
//!
//! **Neither is in production's table, nor in any everyday one.** They are in
//! the image with which `cargo xtask found` founds a realm, whose tables
//! `crate::test_ceremony` has.
//!
//! **It is a task,** which runs to its end once in a boot. If it fails the node
//! goes on, without a realm. It isn't started again by itself, since a person
//! has to look first.
//!
//! **The second disk is its own,** since the realm's root key goes there, though
//! encrypted. The program takes the disk with the right serial number and no
//! other, so that a wrong order of two disks can't end in the wrong one's
//! sectors being written.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::{
    authz::v1::{self as authz, types::Role},
    block::v1 as block,
    entropy::v1 as entropy,
    keys::{manage::v1 as manage, record::v1::types::Purpose, root::v1 as root, v1 as keys},
    sequence::v1 as sequence,
    store::v1 as store,
    time::{control::v1 as control, v1 as time},
    tree::v1 as tree,
};
use aspis_object_id::well_known;

use super::{
    authz::{AUTHZ, ENDPOINT as AUTHZ_ENDPOINT},
    devices,
    entropy::{ENTROPY, MAIN},
    keys::{ENDPOINT as KEYS_ENDPOINT, KEYS},
    names::SEQUENCE,
    storage::{STORAGE, STORE},
    time::TIME,
};
use crate::table::{Allowed, Class, Entry, Resource, Thread, allows, ready};

/// The entry's name, which its lines in the log begin with.
pub const CEREMONY: &str = "founding";
/// The executable's.
pub const PROGRAM: &str = "ceremony";
/// The second disk's driver.
pub const DRIVE: &str = "virtio-blk-1";
/// The second disk's serial number, which `cargo xtask found` gives it.
pub const DISK_SERIAL: &str = "ASPIS-ROOT-KEY-1";
/// The variable that names it to the program.
const SERIAL: &str = "DISK_SERIAL";

/// The provider's number at the storage server, whose first object the
/// ceremony writes (`aspis_provider::rows::MANAGER`).
pub const PROVIDER: u32 = well_known::LOGIN as u32;

/// Its pages: the heap has 384, the stack 512, and the rest is the program
/// and its messages.
const PAGES: u32 = 1_412;

/// The program that founds a realm. It is ready at once, and says in the log
/// what it does.
pub fn ceremony() -> Entry {
    let one = |id, major| vec![allows(id, major, None)];
    let some = |id, major, group: &'static str| vec![allows(id, major, Some(&[group]))];
    let e = Entry::server(CEREMONY, PROGRAM)
        .class(Class::Once)
        // All that a table with every one of these servers leaves of one core.
        .thread(Thread::on(1).budget_us(3_600, 40_000))
        .pages(PAGES, PAGES)
        .table_bits(9)
        .never_debug()
        .ready_within_ms(60_000)
        .may_be_late()
        .route("log", Resource::LogWrite)
        .env(SERIAL, DISK_SERIAL);
    // The realm's root key is the management's session too (ADR 0086).
    let manages = vec![
        allows(
            manage::ID,
            manage::META.major,
            Some(&["watch", "make", "certify"]),
        ),
        allows(root::ID, root::META.major, None),
    ];
    let signs = |purpose: Purpose| Some(purpose.0.into());
    let tree = vec![
        allows(authz::ID, authz::META.major, None),
        allows(tree::ID, tree::META.major, None),
    ];
    let e = [
        ("manage", None, manages),
        (
            "rpc_ca",
            signs(Purpose::RPC_CA),
            one(keys::ID, keys::META.major),
        ),
        (
            "https_ca",
            signs(Purpose::HTTPS_CA),
            one(keys::ID, keys::META.major),
        ),
    ]
    .into_iter()
    .fold(e, |e, (name, role, all): (_, _, Vec<Allowed<'static>>)| {
        e.grant(name, KEYS, KEYS_ENDPOINT, role, all)
    });
    let clock = aspis_time::service::ENDPOINT;
    e.grant("authz", AUTHZ, AUTHZ_ENDPOINT, Some(Role::CEREMONY.0), tree)
        .grant(
            "time",
            TIME,
            clock,
            None,
            some(time::ID, time::META.major, "read"),
        )
        .grant(
            "clock",
            TIME,
            clock,
            None,
            some(control::ID, control::META.major, "confirm"),
        )
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(PROVIDER),
            one(store::ID, store::META.major),
        )
        .offered(
            "numbers",
            STORAGE,
            SEQUENCE,
            sequence::ID,
            sequence::META.major,
        )
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            some(entropy::ID, entropy::META.major, "draw"),
        )
        .waits_for(ready(DRIVE))
        .grant(
            devices::BLOCK,
            DRIVE,
            devices::BLOCK,
            None,
            one(block::ID, block::META.major),
        )
}

/// The second disk's driver. What goes through it is encrypted, and the
/// questions and answers are no secrets, but nobody has to read its memory.
pub fn drive() -> Entry {
    devices::virtio_blk(DRIVE, role::BLK_1).never_debug()
}
