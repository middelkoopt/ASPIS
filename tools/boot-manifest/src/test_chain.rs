// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `chain`: the policy decision point with the **real**
//! authorization service, which signs with the key service's key and keeps the
//! tree with the storage server. The servers are those of
//! [`crate::test_authz`], then the decision point as its own row has it
//! ([`crate::entries::pdp`]), and three clients, which are
//! `programs/test-entry`:
//!
//! - `founder` founds the realm in the first boot of a disk, and changes the
//!   tree when `c-buys` asks for it. It is the realm ceremony, the policy
//!   service, the provider and the registry to the authorization service.
//! - `c-shop` is an object's manager. It checks its clients' tokens, and asks
//!   the decision point.
//! - `c-buys` binds the manager's object with tokens, and is the name service
//!   to the decision point.
//!
//! **The decision point needs three cores here** ([`CORES`]), and so do those
//! who call it. A node with fewer leaves the three out and says so in its log
//! (ADR 0073, rule 2). The founder starts on one core too. That is this table's
//! choice: the row of the decision point says nothing of cores, and the tables
//! with the stand-in run it on one.
//!
//! The founder holds four grants on the authorization service and the decision
//! point one, of the six that the service has room for.
//!
//! The runs that boot it are in `xtask/src/boot_test.rs`.

use aspis_interfaces::aspis::{
    authz::v1::{self as authz, types::Role},
    entropy::v1 as randomness,
    keys::manage::v1 as manage,
    pdp::v1 as pdp,
    time::{control::v1 as control, v1 as time},
};

use crate::{
    entries::{
        authz::{AUTHZ, ENDPOINT},
        entropy, keys, pdp as decides, time as dates,
    },
    table::{Entry, Resource, Thread, allows},
    test_authz,
    test_entries::{PROGRAM, id},
    test_pdp::{MAY_PLACE, SHELF_ID, client},
};

/// Whoever founds the realm and changes it: its entry, and its endpoint.
pub const FOUNDER: &str = "founder";
/// Its interface `org.example.founder`.
pub const FOUNDER_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca5-01-0006-ca11ca11ca";
/// The manager that checks tokens, and its client.
pub const SHOP: &str = "c-shop";
pub const BUYS: &str = "c-buys";

/// The fewest cores of a node that starts the decision point here. With one
/// core the servers alone have most of it. With two, core 0 has the root
/// server's share, the drivers' and all that is on core 2, which is more than
/// there is.
pub const CORES: u8 = 3;

/// The priority of the founder: the manager calls it, and it calls the
/// authorization service.
const FOUNDER_AT: u8 = 129;
const SHOP_AT: u8 = 128;

/// The founder's pages: the heap has 512 and the stack 256, and the genesis is
/// sent from a memory object of 32 or so.
const PAGES: u32 = 1_280;

pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![(FOUNDER, founder()), shop(), buys()]
}

/// The whole table. The clients of the decision point come after it.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let mut clients = clients.into_iter();
    let founder = clients.next();
    let pdp = decides::pdp(AUTHZ, ENDPOINT).fewest_cores(CORES);
    let behind = founder.into_iter().chain([(decides::PDP, pdp)]);
    test_authz::table(behind.chain(clients).collect())
}

pub(crate) fn founder() -> Entry {
    let founder = Entry::server(FOUNDER, PROGRAM)
        .thread(Thread::on(1).priority(FOUNDER_AT).budget_us(4_800, 40_000))
        .pages(PAGES, PAGES)
        .serves(FOUNDER, FOUNDER_AT)
        .route("log", Resource::LogWrite)
        // It is ready once the realm is founded, which took 17 to 21 s here.
        .ready_within_ms(240_000)
        .env("BEHAVIOR", format!("authz/{FOUNDER}"));
    let roles = [
        ("ceremony", Role::CEREMONY),
        ("policy", Role::POLICY),
        ("provider", Role::PROVIDER),
        ("registry", Role::REGISTRY),
    ];
    let founder = roles.into_iter().fold(founder, |e, (name, role)| {
        let changes = vec![allows(authz::ID, authz::META.major, None)];
        e.grant(name, AUTHZ, ENDPOINT, Some(role.0), changes)
    });
    let groups = ["watch", "make", "certify", "confirm"];
    let manages = allows(manage::ID, manage::META.major, Some(&groups));
    let confirms = allows(control::ID, control::META.major, Some(&["confirm"]));
    let endpoint = aspis_time::service::ENDPOINT;
    knows_dates(founder)
        .grant("control", dates::TIME, endpoint, None, vec![confirms])
        .grant("keys", keys::KEYS, keys::ENDPOINT, None, vec![manages])
}

pub(crate) fn shop() -> (&'static str, Entry) {
    let draw = allows(randomness::ID, randomness::META.major, Some(&["draw"]));
    client(SHOP, |e| {
        let e = asks(knows_dates(e), "pdp", &["decide", "follow"]);
        knows_the_realm(e)
            .grant("entropy", entropy::ENTROPY, entropy::MAIN, None, vec![draw])
            .thread(Thread::on(3).priority(SHOP_AT).budget_us(2_800, 20_000))
            .pages(1_024, 1_024)
            .serves("shop", SHOP_AT)
            .fewest_cores(CORES)
    })
}

/// It signs all the tokens, which is the slowest thing here.
fn buys() -> (&'static str, Entry) {
    let shelf = vec![allows(id(SHELF_ID), 1, None)];
    client(BUYS, |e| {
        let e = asks(knows_dates(e), "names", &["follow", "place"]);
        knows_the_realm(e)
            .grant("shop", SHOP, "shop", None, shelf)
            .thread(Thread::on(1).budget_us(6_000, 20_000))
            .pages(1_024, 1_024)
            .fewest_cores(CORES)
    })
}

pub(crate) fn knows_dates(e: Entry) -> Entry {
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let endpoint = aspis_time::service::ENDPOINT;
    e.grant("time", dates::TIME, endpoint, None, vec![read])
}

/// May ask the founder which realm it is, and for changes.
pub(crate) fn knows_the_realm(e: Entry) -> Entry {
    let all = vec![allows(id(FOUNDER_ID), 1, None)];
    e.grant(FOUNDER, FOUNDER, FOUNDER, None, all)
}

/// May ask the decision point, with the role that the managers of these tests
/// have.
pub(crate) fn asks(e: Entry, name: &str, groups: &[&str]) -> Entry {
    let all = vec![allows(pdp::ID, pdp::META.major, Some(groups))];
    e.grant(name, decides::PDP, decides::PDP, Some(MAY_PLACE), all)
}
