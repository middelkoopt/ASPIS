// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `shell` (C87, step dm 5): the name service, the shell
//! as its own row has it, and `programs/test-dm` twice, for the node manager and
//! for dm with a person at the keyboard. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! And `shell-node`: the same with the real node manager and all that it asks,
//! as [`crate::test_node`] has them. dm's stand-in shows it the tokens of two
//! people of the realm that the ceremony founds. It is built with keys for that
//! (`programs/test-dm/src/tokens.rs`), under a name of its own.
//!
//! **In `shell`, dm's grants are those of two people:** `node` is what an administrator may
//! do with the node, and `guest` what somebody may who sees the realm's people
//! and nothing else.

use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, node::v1 as node,
    people::v1 as people, time::v1 as time,
};
use idl_rt::wire::Id;

use crate::entries::{names, node as nodes, shell::shell, time as dates};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};
use crate::{test_node, test_pdp::orders};

/// The program of both stand-ins, and their entries.
pub const PROGRAM: &str = "test-dm";
/// The same with keys, which shows tokens.
pub const WITH_KEYS: &str = "test-dm-keys";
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

/// The name service with 5% of its core, since one that asks for each word of a
/// list would wait long with 1%.
fn name_service() -> Entry {
    names::server().thread(
        Thread::on(names::CORE)
            .priority(names::NAMES_AT)
            .budget_us(1_000, 20_000),
    )
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let mut all = vec![name_service()];
    all.extend(stand_ins().map(|(_, e)| e));
    all.push(shell(DM, MAIN));
    all
}

/// Fewer have no room for dm's signatures beside the rest.
const CORES: u8 = 4;

/// dm with the real node manager. Its share is what is left of core 0, much of
/// it for signatures (`programs/test-dm/src/tokens.rs`). It has one grant for
/// everybody: whose session it is, the tokens say.
fn person() -> Entry {
    let own = allows(directory::ID, directory::META.major, None);
    let lists = allows(collection::ID, collection::META.major, None);
    let describes = allows(base::ID, base::META.major, None);
    let of_node = allows(node::ID, node::META.major, None);
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let clock = aspis_time::service::ENDPOINT;
    let (names, at) = (names::NAMES, names::ENDPOINT);
    let dm = Entry::server(DM, WITH_KEYS)
        .fewest_cores(CORES)
        .thread(Thread::on(0).priority(110).budget_us(3_000, 20_000))
        .serves_on_another_thread(MAIN, 110)
        .grant("names", names, at, None, vec![own, lists])
        .grant("service", names, at, None, vec![describes])
        .grant("node", nodes::NODE, nodes::ENDPOINT, None, vec![of_node])
        .grant("time", dates::TIME, clock, None, vec![read]);
    orders(dm)
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", "person")
        .table_bits(10)
        .pages(3_328, 4_096)
        .ready_within_ms(60_000)
        .stops(StopPhase::Workload)
}

/// That dm alone: the node manager is the real one.
pub fn clients_with_node() -> Vec<(&'static str, Entry)> {
    vec![(DM, person())]
}

/// The node manager with all that it asks, the name service, dm and the shell.
pub fn table_with_node() -> Vec<Entry> {
    let mut all = test_node::servers();
    all.extend([
        name_service(),
        person(),
        shell(DM, MAIN).fewest_cores(CORES),
    ]);
    all
}
