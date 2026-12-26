// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a driver that copies paints the screen dark (C45a, step D3).
//!
//! Once a client has claimed the display the kernel draws there no more. If that
//! client is gone, its last picture stays: it looks alive, and may show what is
//! private. A client that starts again claims within seconds. So the driver waits
//! [`DARK_AFTER_MS`], and then paints all of the screen black, unless somebody
//! has claimed it.
//!
//! **Never over the kernel's console:** that is there until the first claim, and
//! [`Dark`] waits for nothing before it. The kernel remembers a claim longer
//! than a run of the driver, so a new run asks it.
//!
//! It is done in strips, so that calls are answered between two of them.

use crate::BAND;

/// How long nobody may have the output before it goes dark.
pub const DARK_AFTER_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The kernel draws, or the screen is dark already.
    Rests,
    /// Somebody has the output.
    Owned,
    /// Nobody has had it since then.
    Lost(u64),
    /// All rows above this one are dark.
    Paints(u32),
}

/// Whether the screen is to go dark, and how far it is.
#[derive(Clone, Copy, Debug)]
pub struct Dark(State);

/// Rows to paint, and whether they are the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strip {
    pub first: u32,
    pub rows: u32,
    pub last: bool,
}

impl Dark {
    /// For a run that begins now. `claimed` says that the kernel draws no more,
    /// so an earlier run had a client.
    pub fn new(claimed: bool, now_ms: u64) -> Dark {
        Dark(match claimed {
            true => State::Lost(now_ms),
            false => State::Rests,
        })
    }

    /// After each message: whether somebody has the output.
    pub fn look(&mut self, owned: bool, now_ms: u64) {
        if owned {
            self.0 = State::Owned;
        } else if self.0 == State::Owned {
            self.0 = State::Lost(now_ms);
        }
    }

    /// When [`strip`](Dark::strip) has something to do, in milliseconds.
    pub fn due(&self) -> Option<u64> {
        match self.0 {
            State::Rests | State::Owned => None,
            State::Lost(since) => Some(since.saturating_add(DARK_AFTER_MS)),
            State::Paints(_) => Some(0),
        }
    }

    /// The next strip of an output of so many rows, if it is time.
    pub fn strip(&mut self, height: u32, now_ms: u64) -> Option<Strip> {
        if self.due()? > now_ms {
            return None;
        }
        let first = match self.0 {
            State::Paints(at) => at,
            _ => 0,
        };
        let rows = height.saturating_sub(first).min(BAND);
        let last = first.saturating_add(rows) >= height;
        self.0 = match last {
            true => State::Rests,
            false => State::Paints(first + rows),
        };
        Some(Strip { first, rows, last })
    }

    /// The screen is another driver's. Nothing is painted any more.
    pub fn stops(&mut self) {
        self.0 = State::Rests;
    }
}
