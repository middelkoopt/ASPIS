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

use aspis_display_svg::shares::{ENDPOINT, FEWEST_CORES};
use aspis_interfaces::aspis::input::source::v1 as source;
use aspis_interfaces::aspis::screen::v1 as screen;

use crate::entries::display_svg::{DISPLAY_SVG, display_svg};
use crate::entries::{self, bootfb::bootfb_with};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};
use crate::test_display::QUICK;
use crate::test_input::with_drivers;

/// The stand-in's entry and its program.
pub const PROGRAM: &str = "test-screen";

/// The stand-in, which does `draw` unless a run says otherwise. It needs as many
/// cores as Display SVG, whose client it is (rule 39 of `aspis-boot`'s checks).
/// Its second grant is an input device's driver's, which only a test build of
/// Display SVG takes. Neither restart ends the other. It is ready once its first
/// picture is on the screen.
pub fn stand_in() -> Vec<(&'static str, Entry)> {
    let e = window_manager("draw").grant(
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
    let e = window_manager("type").env("late-ms", "0");
    vec![(PROGRAM, e)]
}

fn window_manager(does: &str) -> Entry {
    Entry::server(PROGRAM, PROGRAM)
        .fewest_cores(FEWEST_CORES as u8)
        .thread(Thread::on(2).budget_us(3_000, 10_000))
        // With three more threads of 15% (`programs/test-screen/src/threads.rs`).
        .share(2, 7_500, 10_000)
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

fn screens(stand_in: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let stand_in = stand_in.into_iter().map(|(_, e)| e);
    [bootfb_with(QUICK), display_svg()]
        .into_iter()
        .chain(stand_in)
        .collect()
}
