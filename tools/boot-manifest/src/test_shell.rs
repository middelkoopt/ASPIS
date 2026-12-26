// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `shell` (C87, step dm 5): the name service, the shell
//! as its own row has it, and `programs/test-dm` twice, for the node manager and
//! for dm with a person at the keyboard. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! **dm's grants are those of two people:** `node` is what an administrator may
//! do with the node, and `guest` what somebody may who sees the realm's people
//! and nothing else.

use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, node::v1 as node,
    people::v1 as people,
};
use idl_rt::wire::Id;

use crate::entries::{names, shell::shell};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The program of both stand-ins, and their entries.
pub const PROGRAM: &str = "test-dm";
pub const DM: &str = "dm";
pub const NODE: &str = "node";
/// Their endpoints.
const MAIN: &str = "main";

/// `org.example.arranges`, with which one tells the other what to say
/// (`programs/test-dm/interfaces/`).
const ARRANGES: Id = [
    0x0e, 0x8a, 0x3c, 0x1f, 0x5b, 0x7d, 0x8e, 0x2a, 0x9c, 0x4f, 0x6d, 0x1b, 0x3a, 0x5e, 0x7c, 0x90,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0c, 0xa5, 0x01, 0x00, 0x06, 0xca, 0x11, 0xca, 0x11, 0xca,
];

/// The two stand-ins. Both are there before the shell, and the node's before
/// dm's.
fn stand_ins() -> [(&'static str, Entry); 2] {
    let node = Entry::server(NODE, PROGRAM)
        .thread(Thread::on(2).priority(130).budget_us(5_000, 50_000))
        .serves(MAIN, 130)
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", "node")
        .table_bits(10)
        .pages(3_072, 3_584)
        .ready_within_ms(60_000)
        .stops(StopPhase::Workload);
    let own = allows(directory::ID, directory::META.major, None);
    let lists = allows(collection::ID, collection::META.major, None);
    let describes = allows(base::ID, base::META.major, None);
    let of_node = allows(node::ID, node::META.major, None);
    let of_people = || allows(people::ID, people::META.major, None);
    let (names, at) = (names::NAMES, names::ENDPOINT);
    let dm = Entry::server(DM, PROGRAM)
        .thread(Thread::on(2).priority(110).budget_us(2_000, 20_000))
        .serves_on_another_thread(MAIN, 110)
        .grant("names", names, at, None, vec![own, lists])
        .grant("service", names, at, None, vec![describes])
        .grant("node", NODE, MAIN, None, vec![of_node, of_people()])
        .grant("guest", NODE, MAIN, None, vec![of_people()])
        .grant(
            "arranges",
            NODE,
            MAIN,
            None,
            vec![allows(ARRANGES, 1, None)],
        )
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", "dm")
        .table_bits(10)
        .pages(3_072, 4_096)
        .ready_within_ms(60_000)
        .stops(StopPhase::Workload);
    [(NODE, node), (DM, dm)]
}

/// The two, and the shell.
pub fn clients() -> Vec<(&'static str, Entry)> {
    stand_ins().into()
}

/// The whole table. The name service has 5% of its core, since one that asks
/// for each word of a list would wait long with 1%.
pub fn table() -> Vec<Entry> {
    let names = names::server().thread(
        Thread::on(names::CORE)
            .priority(names::NAMES_AT)
            .budget_us(1_000, 20_000),
    );
    let mut all = vec![names];
    all.extend(stand_ins().map(|(_, e)| e));
    all.push(shell(DM, MAIN));
    all
}
