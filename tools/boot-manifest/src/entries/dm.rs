// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of dm, the display manager (C46a, step dm 6; ADRs 0011 and 0103,
//! the second proposed).
//!
//! **No production table has it yet:** its production build knows no way to log
//! in, and says so on the screen. The login brings that.

use aspis_dm::shares::{self, CORE, ENDPOINT, LIVENESS_MS, WAKER, WORKER};
use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, node::v1 as node,
    screen::v1 as screen, time::v1 as time,
};

use super::{
    display_svg::DISPLAY_SVG,
    names::{self, NAMES},
    node::{self as nodes, NODE},
    time::TIME,
};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name.
pub const DM: &str = "dm";

/// The pages that a run has from the start, 4 MiB: its program, the heap of an
/// empty screen, the stacks, and the rooms for long messages.
const PAGES: u32 = 1_024;
/// The most that it may use: both arenas ([`shares::HEAP`]), and 4 MiB for all
/// else: the program, the stacks and the rooms for long messages. Beside a full
/// node everybody who may not be debugged has 160 MiB together
/// (`aspis_boot::check::MAX_CLEARED_PAGES`).
const LIMIT: u32 = ((shares::HEAP[0] + shares::HEAP[1]) >> 12) as u32 + 1_024;

/// It is started again this often within a minute, and then stays stopped, and
/// the screen says so (ADR 0082, rule 1).
const RESTARTS: u32 = 3;
const WINDOW_MS: u32 = 60_000;
const BACKOFF_MS: u32 = 100;

/// It has nothing to save.
const STOPS_MS: u32 = 2_000;
const READY_WITHIN_MS: u32 = 60_000;

/// dm, whose core is a node's third. When it ends, all windows are gone, and the
/// shells start again with it.
///
/// **What it holds:** the screen, as the window manager; the time, to read; and
/// two grants, on the node manager and on the name service, which can bind and
/// nothing else. Whoever binds there shows the token of the person who is logged
/// in, and dm has no right of its own at either.
///
/// All that is typed goes through it, passphrases too. So nobody may debug it.
pub fn dm() -> Entry {
    let thread = Thread::on(CORE).priority(WORKER.priority);
    let of_names = vec![
        allows(directory::ID, directory::META.major, None),
        allows(collection::ID, collection::META.major, None),
        allows(base::ID, base::META.major, None),
    ];
    let own = |id, major, groups| vec![allows(id, major, groups)];
    const { assert!(WAKER.priority <= WORKER.priority) };
    Entry::server(DM, DM)
        .fewest_cores(aspis_display_svg::shares::FEWEST_CORES as u8)
        .thread(thread.budget_us(shares::WHOLE_US, shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, WORKER.priority)
        .grant(
            "screen",
            DISPLAY_SVG,
            aspis_display_svg::shares::ENDPOINT,
            None,
            own(screen::ID, screen::META.major, None),
        )
        .grant(
            "time",
            TIME,
            aspis_time::service::ENDPOINT,
            None,
            own(time::ID, time::META.major, Some(&["read"])),
        )
        .grant("names", NAMES, names::ENDPOINT, None, of_names)
        .grant(
            "node",
            NODE,
            nodes::ENDPOINT,
            None,
            own(node::ID, node::META.major, None),
        )
        .route("log", Resource::LogWrite)
        .table_bits(10)
        .pages(PAGES, LIMIT)
        .restart_bound(RESTARTS, WINDOW_MS, BACKOFF_MS)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Workload)
}
