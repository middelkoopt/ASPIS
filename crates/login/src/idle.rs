// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When the screen locks by itself. **Only what a person does counts,** a key or
//! the pointer, and never what a program writes. The time is the node's running
//! count, so a step of the date changes nothing.

use crate::taste::LOCKS_AFTER;

/// Since when nobody has done anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Idle {
    since: u64,
    after: u64,
}

impl Idle {
    pub const fn new(now: u64) -> Self {
        Self::after(now, LOCKS_AFTER)
    }

    /// The same with another time, for a test.
    pub const fn after(now: u64, after: u64) -> Self {
        Self { since: now, after }
    }

    /// A person did something.
    pub fn touched(&mut self, now: u64) {
        self.since = self.since.max(now);
    }

    /// When the time is over, if nobody does anything before.
    pub const fn ends(&self) -> u64 {
        self.since.saturating_add(self.after)
    }

    pub const fn is_over(&self, now: u64) -> bool {
        now >= self.ends()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_ends_after_fifteen_minutes_and_not_a_tick_before() {
        let minutes = 15 * 60 * 1_000_000_000;
        let mut idle = Idle::new(7);
        assert!(!idle.is_over(7 + minutes - 1));
        assert!(idle.is_over(7 + minutes));
        idle.touched(9);
        // An earlier one changes nothing.
        idle.touched(3);
        assert!(!idle.is_over(9 + minutes - 1));
        assert!(idle.is_over(9 + minutes));
        assert_eq!(idle.ends(), 9 + minutes);
    }
}
