// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `screen` (C45a, step D3): the display's driver with
//! the share that a login needs, Display SVG as its own row has it, and
//! `programs/test-screen`, which is the window manager and its clients in one.
//! The runs that boot it are in `xtask/src/boot_test.rs`, and each says with
//! `root.test-screen.does=` what the stand-in does.
//!
//! The table `screen-input` ([`with_input`]; step D4) has the drivers of a
//! keyboard and of a tablet too, whose server is Display SVG. `cargo xtask run
//! --window --show-screen` boots it, and the runs that type and point.
//!
//! The table `full-screen` ([`full`]) has every server that a node has so far,
//! and all of that beside them.

use aspis_display_svg::shares::{ENDPOINT, FEWEST_CORES};
use aspis_interfaces::aspis::input::source::v1 as source;
use aspis_interfaces::aspis::screen::v1 as screen;

use crate::entries::display_svg::{DISPLAY_SVG, display_svg};
use crate::entries::{self, bootfb, bootfb::bootfb_with};
use crate::table::{Entry, PHASES_MS, Phases, Resource, StopPhase, Thread, allows};
use crate::test_display::QUICK;
use crate::test_input::{drivers, with_drivers};
use crate::test_keys;

/// The stand-in's entry and its program.
pub const PROGRAM: &str = "test-screen";

/// The stand-in, which does `draw` unless a run says otherwise. It needs as many
/// cores as Display SVG, whose client it is (rule 39 of `aspis-boot`'s checks).
/// Its second grant is an input device's driver's, which only a test build of
/// Display SVG takes. Neither restart ends the other. It is ready once its first
/// picture is on the screen.
pub fn stand_in() -> Vec<(&'static str, Entry)> {
    let e = window_manager("draw", 3).grant(
        "input",
        DISPLAY_SVG,
        ENDPOINT,
        None,
        vec![allows(source::ID, source::META.major, None)],
    );
    vec![(PROGRAM, e)]
}

/// The same for a person at the machine. **It has no grant for keys,** so each
/// that is typed there comes from a device.
pub fn for_a_person() -> Vec<(&'static str, Entry)> {
    let e = window_manager("type", 3).env("late-ms", "0");
    vec![(PROGRAM, e)]
}

/// `threads` is how many it may start beside the main one, of 15% each
/// (`programs/test-screen/src/threads.rs`).
fn window_manager(does: &str, threads: u32) -> Entry {
    Entry::server(PROGRAM, PROGRAM)
        .fewest_cores(FEWEST_CORES as u8)
        .thread(Thread::on(2).budget_us(3_000, 10_000))
        .share(2, 3_000 + threads * 1_500, 10_000)
        .grant(
            "screen",
            DISPLAY_SVG,
            ENDPOINT,
            None,
            vec![allows(screen::ID, screen::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        .env("does", does)
        .pages(1_024, 3_072)
        .ready_within_ms(60_000)
        .may_be_late()
        .stops(StopPhase::Workload)
}

/// The same with the memory server first, as in a production image. Without it
/// the root server lends from its own store, which has too little for more than
/// a few windows of Display SVG's.
pub fn with_memory() -> Vec<Entry> {
    let mut all = entries::memory::entries();
    all.extend(table());
    all
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    screens(stand_in())
}

/// Display SVG with everything that a person needs: the memory server, both
/// drivers and the stand-in of [`for_a_person`].
pub fn with_input() -> Vec<Entry> {
    let mut all = entries::memory::entries();
    all.extend(screens(for_a_person()));
    let all = with_drivers(all, DISPLAY_SVG, ENDPOINT).into_iter();
    // A node that has no Display SVG has nobody who takes keys.
    let is_driver = |e: &Entry| ["virtio-input-0", "virtio-input-1"].iter().any(|n| e.is(n));
    let needs = |e: Entry| match is_driver(&e) {
        true => e.fewest_cores(FEWEST_CORES as u8),
        false => e,
    };
    all.map(needs).collect()
}

/// What the servers' phase of a shutdown needs for Display SVG's `stop`, whose
/// row says 3 s, beside those of [`PHASES_MS`]'s servers.
pub const PHASES_WITH_SCREEN_MS: Phases = {
    let mut all = PHASES_MS;
    all[2] += 3_000;
    all
};

/// The display driver with the share that a login needs, as a node with every
/// server has room for it, and Display SVG.
///
/// **The driver is left out where Display SVG is.** Its 30% don't fit on one core
/// beside all the others. Nobody would draw there, and the kernel's console
/// stays on the screen, as without a driver.
pub fn display() -> [Entry; 2] {
    let driver = bootfb::waits(bootfb_with(QUICK));
    [driver.fewest_cores(FEWEST_CORES as u8), display_svg()]
}

/// Every server that a node has so far ([`test_keys::full`]), and the display
/// server with all that it needs: its driver's larger share, both input drivers,
/// and the stand-in, which reaches every limit of Display SVG unless a run says
/// otherwise. So a shutdown has the most to clear that a node can have today.
pub fn full() -> Vec<Entry> {
    let mut all = Vec::new();
    for e in test_keys::full() {
        if !e.is(bootfb::BOOTFB) {
            all.push(e);
            continue;
        }
        all.extend(display());
        let drivers = drivers(DISPLAY_SVG, ENDPOINT).into_iter();
        all.extend(drivers.map(|e| e.fewest_cores(FEWEST_CORES as u8)));
    }
    all.push(window_manager("fill", 1));
    all
}

fn screens(stand_in: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let stand_in = stand_in.into_iter().map(|(_, e)| e);
    [bootfb_with(QUICK), display_svg()]
        .into_iter()
        .chain(stand_in)
        .collect()
}
