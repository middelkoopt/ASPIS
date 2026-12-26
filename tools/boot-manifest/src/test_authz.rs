// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table of the authorization service (C30a): the servers of
//! the key service's table (`crate::test_keys`), the time service, the
//! authorization service as [`crate::entries::authz`] has it, and one client,
//! which is `programs/test-entry/src/authz/`. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! **The client is everybody whom the service knows:** the realm ceremony,
//! three writers, a replica and a network server, each by a grant of its own
//! with one role. So the service tells them apart by that alone.
//!
//! **Nobody knows the date at first:** the machine has no hardware clock. The
//! realm is founded without one, and then the client confirms it.
//!
//! **It fits on one core.** The root server has 34% with its monitor, the
//! entropy service 4%, the drivers 10%, the storage server 10%, the key service
//! 16%, the authorization service 10%, the time service 1% and the client 12%.

use aspis_interfaces::aspis::{
    audit::v1 as audit,
    authz::v1::{self as authz, types::Role},
    keys::manage::v1 as manage,
    time::{control::v1 as control, v1 as time},
    tree::v1 as tree,
};

use crate::{
    entries::{
        authz::{AUTHZ, ENDPOINT, server},
        keys, time as dates,
    },
    table::{Allowed, Entry, Resource, Thread, allows},
    test_entries::PROGRAM,
    test_keys,
};

/// The client's entry.
const REALM: &str = "realm";
/// Its pages: the heap has 384 and the stack 256, and the genesis is sent from
/// a memory object of 32 or so.
const PAGES: u32 = 1_024;

/// The client, which founds the realm and does all else.
pub fn clients() -> Vec<(&'static str, Entry)> {
    let changes = || allows(authz::ID, authz::META.major, None);
    let reads = || allows(tree::ID, tree::META.major, None);
    let log = allows(audit::ID, audit::META.major, Some(&["read"]));
    let some = [
        ("ceremony", Role::CEREMONY, vec![changes(), log]),
        ("policy", Role::POLICY, vec![changes()]),
        ("registry", Role::REGISTRY, vec![changes()]),
        ("ca", Role::CA, vec![changes()]),
        ("replica", Role::REPLICA, vec![changes(), reads()]),
        ("network", Role::NETWORK, vec![reads()]),
    ];
    let client = Entry::server(REALM, PROGRAM)
        .thread(Thread::on(1).budget_us(4_800, 40_000))
        .pages(PAGES, PAGES)
        .route("log", Resource::LogWrite)
        .ready_within_ms(120_000)
        .env("BEHAVIOR", format!("authz/{REALM}"));
    let client = some.into_iter().fold(client, |e, (name, role, all)| {
        e.grant(name, AUTHZ, ENDPOINT, Some(role.0), all)
    });
    let groups = ["watch", "make", "certify"];
    let manages = allows(manage::ID, manage::META.major, Some(&groups));
    let client = client.grant("keys", keys::KEYS, keys::ENDPOINT, None, vec![manages]);
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let confirm = allows(control::ID, control::META.major, Some(&["confirm"]));
    vec![(
        REALM,
        knows_dates(knows_dates(client, "time", read), "control", confirm),
    )]
}

fn knows_dates(client: Entry, name: &str, what: Allowed<'static>) -> Entry {
    let endpoint = aspis_time::service::ENDPOINT;
    client.grant(name, dates::TIME, endpoint, None, vec![what])
}

/// The whole table.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let servers = [(dates::TIME, dates::time()), (AUTHZ, server())];
    test_keys::table(servers.into_iter().chain(clients).collect())
}
