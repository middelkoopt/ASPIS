// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A provider that ends at a point that the boot test wants to see
//! (`login-killed`), in a test build alone. With the kernel's argument
//! `root.provider.dies=1`, **each of the entry's first four runs ends at a point
//! of its own** ([`Point`]), and every later one goes on.
//!
//! The points are those of ADR 0099's plan: whatever happens at them, a wrong
//! try stays counted, a code works once, and nobody is logged in who didn't
//! hear of it.

use aspis_driver::Process;
use aspis_log::fixed;

use crate::record::LOG;

/// What `check-production` looks for.
pub const MARKER: &[u8; 19] = b"ASPIS-PROVIDER-DIES";
/// Kept in a loaded segment of every program that has this module.
#[used]
static KEPT: [u8; 19] = *MARKER;

/// Where a run ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Point {
    /// Run 1: a code is used up and the new passphrase stored, and the answer
    /// isn't sent.
    CodeUsed,
    /// Run 2: nothing is counted yet, and nothing checked.
    BeforeTheTry,
    /// Run 3: the try is counted, and what was typed isn't checked yet.
    Counted,
    /// Run 4: somebody is logged in, and asks for a token.
    LoggedIn,
}

impl Point {
    /// This run's, if the kernel's arguments ask for them.
    pub fn of(p: &Process<'_, '_>) -> Option<Point> {
        if p.text("dies") != "1" {
            return None;
        }
        match p.run {
            1 => Some(Point::CodeUsed),
            2 => Some(Point::BeforeTheTry),
            3 => Some(Point::Counted),
            4 => Some(Point::LoggedIn),
            _ => None,
        }
    }

    /// Ends the process here.
    pub fn end(self) -> ! {
        let place = self as u64 + 1;
        fixed!(LOG, NOTICE, "a test ends this run at its point {}", place);
        panic!("a test ends this run");
    }
}
