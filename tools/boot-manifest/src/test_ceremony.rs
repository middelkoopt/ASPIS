// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tables of a node that founds its realm (C36), for `cargo xtask found`
//! and for the boot test, whose runs are in `xtask/src/boot_test.rs`:
//!
//! - [`founding`] has the servers that hold a realm on one node, the program
//!   that founds it, and the second disk's driver;
//! - [`founded`] is the same without those two: **the everyday image** of a
//!   realm that was founded so;
//! - [`founded_asked`] is that with a client, `programs/test-entry`'s
//!   `authz/asked.rs`, which looks at the realm after a start.
//!
//! **They are test builds' tables only.** A realm needs an enterprise number,
//! which production doesn't have (ADR 0083, rule 9).
//!
//! **The clock keeps its record here,** since a founding ends only once the
//! confirmed time is on the disk. A test build's time service does that under an
//! ID that all test builds share (`programs/time-service/src/identity.rs`).
//!
//! **Each fits on one core.** The root server has 34% with its monitor, the
//! entropy service 4%, the drivers 15% with the second disk's, the storage
//! server 10%, the key service 16%, the authorization service 10%, the time
//! service 1.2%, the hardware clock's driver 0.5%, and the ceremony 9%.

use aspis_interfaces::aspis::{
    authz::v1::{self as authz, types::Role},
    keys::manage::v1 as manage,
    store::v1 as store,
    tree::v1 as tree,
};

use crate::{
    entries::{
        authz::{AUTHZ, ENDPOINT, server},
        ceremony, keys,
        storage::{STORAGE, STORE},
        time,
    },
    table::{Class, Entry, Resource, Thread, allows},
    test_entries::PROGRAM,
    test_keys,
};

/// The table of an image that founds a realm.
pub fn founding() -> Vec<Entry> {
    // The hardware clock and its service come before whoever reads them.
    let mut all = founded();
    all.extend([ceremony::drive(), ceremony::ceremony()]);
    all
}

/// The everyday table of a node with a realm.
pub fn founded() -> Vec<Entry> {
    let servers = [
        (time::TIME, time::kept()),
        ("pl031", time::pl031()),
        (AUTHZ, server()),
    ];
    test_keys::table(servers.into_iter().collect())
}

/// The same with the client [`asked`].
pub fn founded_asked() -> Vec<Entry> {
    let mut all = founded();
    all.extend(asked().into_iter().map(|(_, e)| e));
    all
}

/// The client: it says which realm, keys, tree and first object it finds, and
/// changes nothing. It ends then.
pub fn asked() -> Vec<(&'static str, Entry)> {
    const ASKED: &str = "asked";
    let one = |id, major| vec![allows(id, major, None)];
    let client = Entry::server(ASKED, PROGRAM)
        .class(Class::Once)
        .thread(Thread::on(1).budget_us(3_600, 40_000))
        .pages(1_024, 1_024)
        .route("log", Resource::LogWrite)
        .ready_within_ms(120_000)
        .env("BEHAVIOR", format!("authz/{ASKED}"))
        .grant(
            "ceremony",
            AUTHZ,
            ENDPOINT,
            Some(Role::CEREMONY.0),
            vec![
                allows(authz::ID, authz::META.major, None),
                allows(tree::ID, tree::META.major, None),
            ],
        )
        .grant(
            "keys",
            keys::KEYS,
            keys::ENDPOINT,
            None,
            vec![allows(manage::ID, manage::META.major, Some(&["watch"]))],
        )
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(ceremony::PROVIDER),
            one(store::ID, store::META.major),
        );
    vec![(ASKED, client)]
}
