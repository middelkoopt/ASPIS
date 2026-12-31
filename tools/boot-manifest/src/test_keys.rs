// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables of the key service (C25): the entropy service with
//! its one source on a processor without RNDRRS, the boot disk's drivers, the
//! storage server and the service, as production is to have them, and the
//! clients, which are `programs/test-entry/src/keys/`. The runs that boot them
//! are in `xtask/src/boot_test.rs`.
//!
//! **They fit on one core** beside a test build's root server, which has 34%
//! of core 0 with its monitor: the entropy service has 4%, the drivers 10%,
//! the storage server 10% and the key service 16%. With the second disk's
//! driver, which has 5%, the clients of `keys-root` have 17.5%.
//!
//! **The boot disk's driver is `never_debug` here,** since the slot and the
//! rows go through its memory, though both are encrypted. The storage server
//! and the entropy service always are. The second disk's driver is too, as the
//! ceremony's is to be: the file of a realm's root key goes through it.
//!
//! **The storage server has no authority of a test's** here
//! (`NO_TEST_AUTHORITY`), so its volume is as a new node's: without one, until
//! the key service makes the first.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::block::v1 as block;
use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_interfaces::aspis::keys::{
    manage::v1 as manage, record::v1::types::Purpose, root::v1 as root, v1 as keys,
};

use crate::entries::keys::{ENDPOINT, KEYS, SEQUENCE, server, server_with};
use crate::entries::{devices, entropy as service, production, storage};
use crate::table::{Entry, Resource, Thread, allows, ready};
use crate::test_entries::PROGRAM;

/// The variable that leaves the storage server without a test's authority
/// (`programs/storage-server/src/main.rs`).
pub const NO_TEST_AUTHORITY: &str = "NO_TEST_AUTHORITY";

/// What the key service's sessions get here in 50 ms, in microseconds: three
/// times production's 4%, so that a run is shorter.
const SERVER_US: u32 = 6_000;

/// The module `name` of `keys/`, with so many microseconds in 40 ms on core 1.
fn client(name: &str, budget_us: u32) -> Entry {
    Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(budget_us, 40_000))
        // Its heap, and the frames of a verification.
        .pages(512, 512)
        .table_bits(8)
        .route("log", Resource::LogWrite)
        .ready_within_ms(120_000)
        .env("BEHAVIOR", format!("keys/{name}"))
}

/// The same with a grant for the operational key, and one for all of the
/// management.
fn with_keys(name: &str, budget_us: u32) -> Entry {
    client(name, budget_us)
        .grant(
            "operational",
            KEYS,
            ENDPOINT,
            Some(Purpose::OPERATIONAL.0.into()),
            vec![allows(keys::ID, keys::META.major, None)],
        )
        .grant(
            "manage",
            KEYS,
            ENDPOINT,
            None,
            vec![allows(manage::ID, manage::META.major, None)],
        )
}

/// The client that signs. No grant of its is with `restart_with`, so it is
/// still there when the service has started again.
pub fn signs() -> Vec<(&'static str, Entry)> {
    vec![("signs", with_keys("signs", 8_000))]
}

/// The grants of the client `purposes` on the operational key and on the
/// others: a name, and the purpose, whose number is the role.
const PURPOSES: [(&str, Purpose); 6] = [
    ("operational", Purpose::OPERATIONAL),
    ("rpc_ca", Purpose::RPC_CA),
    ("https_ca", Purpose::HTTPS_CA),
    ("tree", Purpose::TREE),
    ("token", Purpose::TOKEN),
    ("session", Purpose::SESSION),
];

/// The client that has a grant for each purpose, and one for the management:
/// seven of the eight that the service has room for.
/// On a real node each program has the grants of its own purposes alone.
pub fn purposes() -> Vec<(&'static str, Entry)> {
    let all = client("purposes", 8_000).grant(
        "manage",
        KEYS,
        ENDPOINT,
        None,
        vec![allows(manage::ID, manage::META.major, None)],
    );
    let all = PURPOSES.iter().fold(all, |e, (name, purpose)| {
        let may = vec![allows(keys::ID, keys::META.major, None)];
        e.grant(name, KEYS, ENDPOINT, Some(purpose.0.into()), may)
    });
    vec![("purposes", all)]
}

/// The driver of the second disk, on which `roots` saves its root key.
const SCRATCH: &str = "virtio-blk-1";

/// The two clients that make a realm's root key, one after the other (C35).
/// Each has one grant for the management and the root key together, as the
/// ceremony is to have. `roots` also has the second disk, and says that the
/// machine was restored.
pub fn roots() -> Vec<(&'static str, Entry)> {
    let both = |name, budget_us| {
        let allowed = vec![
            allows(manage::ID, manage::META.major, None),
            allows(root::ID, root::META.major, None),
        ];
        client(name, budget_us).grant("manage", KEYS, ENDPOINT, None, allowed)
    };
    let disk = vec![allows(block::ID, block::META.major, None)];
    let roots = both("roots", 5_000)
        .waits_for(ready(SCRATCH))
        .grant(devices::BLOCK, SCRATCH, devices::BLOCK, None, disk)
        .route("restore", Resource::RestoreSignal);
    vec![("leaves", both("leaves", 2_000)), ("roots", roots)]
}

/// The clients of a node that has no entropy. The harness starts them.
pub fn waits() -> Vec<(&'static str, Entry)> {
    let dry = client("dry", 2_000).on_request().grant(
        "entropy",
        service::ENTROPY,
        service::MAIN,
        None,
        vec![allows(
            entropy::ID,
            entropy::META.major,
            Some(&["draw", "keys"]),
        )],
    );
    vec![
        ("dry", dry),
        ("waits", with_keys("waits", 4_000).on_request()),
    ]
}

/// The key service with the share that the sessions of these tests need.
pub fn for_sessions() -> Entry {
    server_with(SERVER_US)
}

/// The servers, and then the clients.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(server_with(SERVER_US), clients)
}

/// The same with the share that production is to give the key service.
pub fn as_production(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(server(), clients)
}

/// The same with the second disk's driver.
pub fn with_a_second_disk(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let scratch = devices::virtio_blk(SCRATCH, role::BLK_1).never_debug();
    let mut all = behind(server_with(SERVER_US), Vec::new());
    all.push(scratch);
    all.extend(clients.into_iter().map(|(_, e)| e));
    all
}

/// The same with a key service that the harness starts.
pub fn on_request(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(server_with(SERVER_US).on_request(), clients)
}

/// Every server that a node of M4 has so far: production's table, and the key
/// service after the storage server, with the share that production is to give
/// it. No client of a test's is there. So the shutdown has all the servers that
/// have work to finish ([`crate::table::PHASES_MS`]).
pub fn full() -> Vec<Entry> {
    let mut all = Vec::new();
    for e in production() {
        if e.is(storage::STORAGE) {
            all.push(e.env(SEQUENCE, "1").env(NO_TEST_AUTHORITY, "1"));
            all.push(server());
        } else if e.is(devices::VIRTIO_BLK) {
            all.push(e.never_debug());
        } else {
            all.push(e);
        }
    }
    all
}

fn behind(server: Entry, clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let blk = devices::virtio_blk(devices::VIRTIO_BLK, role::BLK);
    // It waits for the gate, which so is open once the boot is complete, and
    // the harness can stop the one source.
    let store = storage::server()
        .env(SEQUENCE, "1")
        .env(NO_TEST_AUTHORITY, "1");
    let store = storage::drawing(store);
    let mut all = vec![
        service::entropy(),
        devices::device_manager(),
        devices::pcie(),
    ];
    all.extend(service::sources());
    all.extend([blk.critical().never_debug(), store, server]);
    all.extend(clients.into_iter().map(|(_, e)| e));
    all
}
