// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much was written lately.

use crate::limits::Rate;

/// Counts against a [`Rate`], in one number: when all that was done so far is
/// used up, in nanoseconds. A burst is how far that may lie ahead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Meter(u64);

/// How long so many take at this rate, rounded up.
fn time(n: u32, rate: Rate) -> u64 {
    (u64::from(n) * 1_000_000_000).div_ceil(rate.per_second.max(1).into())
}

impl Meter {
    /// How long until `n` more may be done, 0 if they may be now. More than a
    /// burst may be done once a whole burst may.
    pub(crate) fn wait(self, now: u64, n: u32, rate: Rate) -> u64 {
        let ahead = self.0.saturating_sub(now);
        let more = time(n.min(rate.burst), rate);
        ahead
            .saturating_add(more)
            .saturating_sub(time(rate.burst, rate))
    }

    pub(crate) fn count(&mut self, now: u64, n: u32, rate: Rate) {
        self.0 = self.0.max(now).saturating_add(time(n, rate));
    }
}
