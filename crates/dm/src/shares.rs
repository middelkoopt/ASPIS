// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's threads: their core, their shares, their priorities and their heaps, in
//! one place for the program and for the boot manifest's row.
//!
//! They come before the shells, whatever a shell does, and after the threads that
//! take keys.

/// The endpoint, as the boot manifest names it.
pub const ENDPOINT: &str = "main";

/// The core of every thread, modulo the cores online.
pub const CORE: u16 = 2;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

/// The period of every thread.
pub const PERIOD_US: u32 = 20_000;

/// The one that has the windows and the pads, and talks with everybody.
pub const WORKER: Share = Share {
    budget_us: 4_000,
    period_us: PERIOD_US,
    priority: 120,
};
/// The one that waits for all streams, and rings the worker's bell.
pub const WAKER: Share = Share {
    budget_us: 400,
    period_us: PERIOD_US,
    priority: 120,
};
/// The one that logs people in, and binds for whoever is logged in. The key
/// service signs for it, and the provider hashes, so it mostly waits.
pub const BINDER: Share = Share {
    budget_us: 600,
    period_us: PERIOD_US,
    priority: 110,
};
/// The same in a trial, where nobody logs in and this thread makes and signs the
/// tokens itself.
pub const BINDER_OF_TRIAL: Share = Share {
    budget_us: 1_600,
    ..BINDER
};

/// The entry's share, for all of its threads: 25% of a core, and 30% for a trial.
/// At rest it uses next to nothing of it.
pub const fn whole_us(binder: Share) -> u32 {
    WORKER.budget_us + WAKER.budget_us + binder.budget_us
}

/// The heaps, in octets: the worker's, for the pads and the pictures of the
/// windows, and the binder's. The main thread has none. A page is taken when it is
/// first touched.
pub const HEAP: [usize; 2] = [22 << 20, 1 << 20];

/// How long dm may take to answer anybody.
pub const ANSWERS_MS: u32 = 5_000;
/// In how long it must answer that it lives (ADR 0082, rule 7): more than twice
/// that.
pub const LIVENESS_MS: u32 = 20_000;
const _: () = assert!(LIVENESS_MS > 2 * ANSWERS_MS);
