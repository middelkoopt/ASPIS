// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build has for the runs that search the machine's memory for what
//! somebody typed (`xtask/src/typed.rs`): keys and letters that no run types, which
//! the search must find, and a way to leave out the wiping, so that a run can show
//! that the search finds what isn't wiped.

use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use aspis_driver::Process;

/// The press of a key that no run types, in each form that an event has on its
/// way, and letters that no run types. The run that searches the memory must find
/// them, or its search is no good (`xtask/src/typed.rs`).
#[rustfmt::skip]
static PLANTED: [&[u8]; 9] = [
    &[0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    &[0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x00, 0x20],
    &[0x70, 0x00, 0x07, 0x00, 0x20, 0x01, 0x00],
    &[0x70, 0x00, 0x07, 0x00, 0x01, 0x20],
    &[0x00, 0x07, 0x00, 0x70, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01],
    b"7@planted",
];
static PLANTED_CHARS: [char; 9] = ['7', '@', 'p', 'l', 'a', 'n', 't', 'e', 'd'];

/// Has all of it stay in the program, by reading it.
pub fn keep() {
    core::hint::black_box((&PLANTED, &PLANTED_CHARS));
}

/// Whether what was typed is left where it was.
static LEAVES: AtomicBool = AtomicBool::new(false);

/// The kernel's argument `root.dm.wipes=0` asks for it, before any key comes.
pub fn asked(p: &Process<'_, '_>) {
    LEAVES.store(p.text("wipes") == "0", Relaxed);
}

/// Whether dm leaves what was typed. No other run does.
pub fn leaves() -> bool {
    LEAVES.load(Relaxed)
}
