// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the thread that takes keys knows of the one that draws, when the root
//! server asks whether the server is alive (ADR 0082, rule 7).

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::shares::LIVENESS_MS;

/// The longest that the thread that draws may be at one pass, in nanoseconds:
/// half of the time that the server has for its answer.
pub const LONGEST_PASS_NS: u64 = LIVENESS_MS as u64 * 1_000_000 / 2;

/// Since when the thread that draws has been at one pass. One thread says it,
/// and any may ask. The times are nanoseconds since the machine started.
#[derive(Debug, Default)]
pub struct AtWork(AtomicU64);

/// While it sleeps, or waits for something that has an end of its own.
const RESTS: u64 = 0;

impl AtWork {
    /// It rests.
    pub const fn new() -> Self {
        AtWork(AtomicU64::new(RESTS))
    }

    /// It begins a pass, or a part of one.
    pub fn works(&self, now: u64) {
        self.0.store(now.max(1), Relaxed);
    }

    /// It rests from now on: the display's driver may take long over a call, and
    /// has its own check.
    pub fn waits(&self) {
        self.0.store(RESTS, Relaxed);
    }

    /// When it began what it does now. None while it rests.
    pub fn since(&self) -> Option<u64> {
        Some(self.0.load(Relaxed)).filter(|since| *since != RESTS)
    }

    /// Whether it has been at the same pass for longer than
    /// [`LONGEST_PASS_NS`]. Then nobody expects that it ends.
    pub fn hangs(&self, now: u64) -> bool {
        self.since()
            .is_some_and(|since| now.saturating_sub(since) > LONGEST_PASS_NS)
    }
}
