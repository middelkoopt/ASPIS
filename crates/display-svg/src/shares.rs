// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's threads: their core, their shares and their priorities, in one
//! place for the program and for the boot manifest's row.
//!
//! The thread that takes keys comes before the one that draws, so a key is
//! never held up by a document. The shares are guesses until they are measured
//! on a real screen (step D3 of C45a).

/// The endpoint, as the boot manifest names it.
pub const ENDPOINT: &str = "main";

/// The core of every thread, modulo the cores online: the trusted core.
pub const CORE: u16 = 3;
/// It isn't started on a node with fewer cores: beside the other servers one
/// core or two have no room for it.
pub const FEWEST_CORES: u16 = 4;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

/// The one that takes keys and calls.
pub const KEYS: Share = Share {
    budget_us: 1_000,
    period_us: 20_000,
    priority: 150,
};
/// The one that draws.
pub const DRAWING: Share = Share {
    budget_us: 3_500,
    period_us: 10_000,
    priority: 120,
};
/// The one that waits for the kernel's log.
pub const WAKER: Share = Share {
    budget_us: 200,
    period_us: 20_000,
    priority: 150,
};

/// The period of [`WHOLE_US`].
pub const PERIOD_US: u32 = 20_000;
/// The entry's share, for all of its threads.
pub const WHOLE_US: u32 = part(KEYS) + part(DRAWING) + part(WAKER);

const fn part(s: Share) -> u32 {
    assert!(PERIOD_US.is_multiple_of(s.period_us));
    s.budget_us * (PERIOD_US / s.period_us)
}

/// In how long it must answer that it lives (ADR 0082, rule 7). The thread that
/// draws may take half of it for one turn.
pub const LIVENESS_MS: u32 = 30_000;
