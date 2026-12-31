// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the shell that runs in a pad of dm's (C87, step dm 5; ADR 0105,
//! proposed).
//!
//! **No production table has it yet:** it comes with dm, and dm with the login.

use aspis_interfaces::aspis::pad::v1 as pad;
use aspis_shell::shares::{self, CORE, ENDPOINT, FIRST, LIVENESS_MS, PAD};

use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name.
pub const SHELL: &str = "shell";

/// What it may do with dm: what every program in a pad may, and take the pads of
/// a login. **It has no other grant.** Whatever a command needs, dm asks for with
/// the rights of the person who is logged in.
const GROUPS: &[&str] = &["program", "shell"];

/// The pages that a run has from the start, 3 MiB: its program, both heaps, the
/// stacks, and the rooms for long messages.
const PAGES: u32 = 768;
/// The most that it may use, 4 MiB.
const LIMIT: u32 = 1_024;

/// A run that ends by itself, after `lo` or a line that couldn't be stopped, is
/// started again, and counts. So this many logouts and such lines may come within
/// a minute. **One more, and the shell stays stopped** until the node starts again
/// (ADR 0082, rule 1). That is to change: the project owner decided on 2026-12-30
/// that the shell waits longer then, and never gives up (rule 2 there).
const RESTARTS: u32 = 8;
const WINDOW_MS: u32 = 60_000;
/// Before the first of them in a row, and twice as long before each more.
const BACKOFF_MS: u32 = 100;

/// It has nothing to save, and nobody waits for a line of its at a shutdown.
const STOPS_MS: u32 = 1_000;
const READY_WITHIN_MS: u32 = 20_000;

/// The shell, whose pads come from the entry `dm` at its endpoint `at`. It is
/// ready before anybody has logged in.
///
/// What a person types goes through it, a passphrase at the wrong place too. So
/// nobody may debug it.
pub fn shell(dm: &str, at: &str) -> Entry {
    let thread = Thread::on(CORE).priority(FIRST.priority);
    Entry::server(SHELL, SHELL)
        .thread(thread.budget_us(shares::WHOLE_US, shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, FIRST.priority)
        .grant(
            PAD,
            dm,
            at,
            None,
            vec![allows(pad::ID, pad::META.major, Some(GROUPS))],
        )
        .route("log", Resource::LogWrite)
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
