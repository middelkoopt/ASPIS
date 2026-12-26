// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When the server says that the thread that draws hangs.

use aspis_display_svg::{AtWork, LONGEST_PASS_NS, shares::LIVENESS_MS};

const DAY: u64 = 86_400_000_000_000;

#[test]
fn a_pass_without_an_end_is_told_from_a_long_wait() {
    let thread = AtWork::new();
    // Before its first pass, and however long it sleeps or waits.
    assert!(!thread.hangs(DAY));
    for begins in [0, 1, 7 * DAY] {
        thread.works(begins);
        assert_eq!(thread.since(), Some(begins.max(1)));
        let end = begins.max(1) + LONGEST_PASS_NS;
        for (now, hangs) in [(begins, false), (end, false), (end + 1, true)] {
            assert_eq!(thread.hangs(now), hangs, "{begins}");
        }
        assert!(thread.hangs(end + DAY), "it goes on hanging");
        // The next part of the pass has a time of its own.
        thread.works(end);
        assert!(!thread.hangs(end + LONGEST_PASS_NS));
        assert!(thread.hangs(end + LONGEST_PASS_NS + 1));
        thread.waits();
        assert_eq!(thread.since(), None);
        assert!(!thread.hangs(end + DAY));
    }
    // The thread that asks may have read the clock before the other did.
    thread.works(DAY);
    assert!(!thread.hangs(DAY - 1));
}

/// The root server hears of it before its own time for the answer is over.
#[test]
fn it_is_said_in_time() {
    assert_eq!(2 * LONGEST_PASS_NS, u64::from(LIVENESS_MS) * 1_000_000);
}
