// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables `names-people` and `names-people-slow` (C39a; ADR
//! 0078, rule 6): the name service that checks people, with its directories in
//! the node's store and all the servers that it calls, in the realm that the
//! ceremony founds, which the stand-in for the authorization service holds
//! (`programs/test-tree/src/founded.rs`). Its clients are
//! `pdp/p_names.rs` of `programs/test-entry/src/`, two people with one program,
//! and `names/trusted.rs`, a server below the bootstrap line.
//!
//! The images of these tables have the build of the name service that checks
//! people (`NAME_SERVICE_PEOPLE` in `xtask/src/programs.rs`), under the name of
//! the one that doesn't.
//!
//! **The rows of the servers are production's own,** but for what a test adds,
//! as in `crate::test_names`. The two tables differ in the name service's share
//! alone: [`FASTER`], and [`AS_PRODUCTION`].
//!
//! **The node is the realm's founder,** since the policy that ships names the
//! founder's root directory. The name service gets that authority, and the
//! storage server a row for it, from the variables here and from no kernel
//! argument.
//!
//! **The name service and the server below the line start first,** and the
//! stand-in, which the policy decision point needs, waits for that server. So
//! no boot gets further unless the names need nobody that checks people.
//!
//! **It needs two cores,** as `crate::test_node`'s does. The runs that boot it
//! are in `xtask/src/boot_test.rs`.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, pdp::v1 as pdp,
    time::v1 as time,
};

use crate::{
    entries::{devices, entropy, names, pdp as decides, storage, time as dates},
    table::{Entry, Resource, Thread, allows, ready},
    test_entries,
    test_pdp::{TREE, client, orders, stand_in},
};

/// Its role with the policy decision point
/// (`aspis_policy::roles::NAME_SERVICE`).
pub const ROLE: u32 = 5;
/// The authority of the realm's founder
/// (`programs/test-tree/src/founded.rs`, whose test compares the two).
pub const FOUNDER: &str = "c8f8b3c6002085f7b2a534fafd6f6118";
/// Its own memory: a heap of 1 MiB, a stack of 1 MiB, and what it has without
/// the check. A page is taken when it is first touched.
const PAGES: (u32, u32) = (512, 1_024);
/// The servers that run here and have a name in `/services`.
pub const SERVICES: &str = "entropy,names";

/// A core and a period: 5% of a core, on one that isn't production's
/// (`names::CORE`). With two cores that one is the policy decision point's too,
/// and has less than 2% left.
pub const FASTER: (u16, u32) = (1, 20_000);
/// Production's core, and the share that its row has today: 1%.
pub const AS_PRODUCTION: (u16, u32) = (names::CORE, 100_000);

/// The name service, with 1 ms in every period.
///
/// - **Its grant on the policy decision point has the role that may say where
///   directories are.**
/// - **It starts without that service and without the time service,** which come
///   after it, and whose failures leave a node with its names.
/// - It starts again by itself, and people bind anew.
pub fn people(share: (u16, u32)) -> Entry {
    checks_people(share).env("test-node", FOUNDER)
}

/// The same without the variable that says which node this is.
pub fn checks_people((core, period_us): (u16, u32)) -> Entry {
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let groups = &["decide", "follow", "place"][..];
    let decides_and_places = allows(pdp::ID, pdp::META.major, Some(groups));
    let thread = Thread::on(core).priority(names::NAMES_AT);
    names::stored(1_000, period_us)
        .thread(thread.budget_us(1_000, period_us))
        .fewest_cores(2)
        .pages(PAGES.0, PAGES.1)
        .grant(
            "pdp",
            decides::PDP,
            decides::PDP,
            Some(ROLE),
            vec![decides_and_places],
        )
        .start_without()
        .grant(
            "time",
            dates::TIME,
            aspis_time::service::ENDPOINT,
            None,
            vec![read],
        )
        .start_without()
        .env("SERVICES", SERVICES)
}

const TRUSTED: &str = "t-names";

/// The people's program, and the server that needs no token.
pub fn clients() -> [(&'static str, Entry); 2] {
    let of_names = || {
        let groups = &["lookup", "list", "change"][..];
        vec![
            allows(directory::ID, directory::META.major, Some(groups)),
            allows(collection::ID, collection::META.major, None),
            allows(base::ID, base::META.major, None),
        ]
    };
    let role = Some(aspis_names::server::TRUSTED_ROLE);
    let trusted = Entry::server(TRUSTED, test_entries::PROGRAM)
        .fewest_cores(2)
        .thread(Thread::on(3).budget_us(1_000, 20_000))
        .grant("tree", names::NAMES, names::ENDPOINT, role, of_names())
        .namespace("/", "tree")
        .route("log", Resource::LogWrite)
        .ready_within_ms(120_000)
        .env("BEHAVIOR", "names/trusted");
    let people = client("p-names", |e| {
        let read = allows(time::ID, time::META.major, Some(&["read"]));
        orders(e)
            .fewest_cores(2)
            .grant(
                "time",
                dates::TIME,
                aspis_time::service::ENDPOINT,
                None,
                vec![read],
            )
            // Without a role it has nothing but the right to show tokens.
            .grant("names", names::NAMES, names::ENDPOINT, None, of_names())
            // As the shell's of `crate::test_node`, but on another core: with
            // two, that one is full.
            .thread(Thread::on(3).budget_us(1_400, 20_000))
            .pages(512, 1_024)
    });
    [(TRUSTED, trusted), people]
}

/// The whole table.
pub fn table(share: (u16, u32)) -> Vec<Entry> {
    let tree = stand_in().env("REALM", "founded");
    let [(_, trusted), (_, of_people)] = clients();
    let mut all = vec![
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
    ];
    all.extend(entropy::sources());
    let store = storage::server()
        .env("SEQUENCE", "1")
        .env("AUTHORITY", FOUNDER);
    all.extend([
        devices::virtio_blk(devices::VIRTIO_BLK, role::BLK).critical(),
        storage::drawing(store),
        people(share),
        trusted,
        dates::time(),
        tree.fewest_cores(2).waits_for(ready(TRUSTED)),
        decides::pdp(TREE, TREE).fewest_cores(2),
        of_people,
    ]);
    all
}
