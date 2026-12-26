// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When the screen goes dark after its client is lost.

use aspis_display::{BAND, DARK_AFTER_MS, Dark, Strip};

const HEIGHT: u32 = 2 * BAND + 5;

/// All strips that are due now.
fn strips(d: &mut Dark, now: u64) -> Vec<Strip> {
    std::iter::from_fn(|| d.strip(HEIGHT, now)).collect()
}

/// Before the first claim the screen is the kernel's, however long that takes.
#[test]
fn never_over_the_kernels_console() {
    let mut d = Dark::new(false, 5);
    for now in [5, DARK_AFTER_MS + 5, u64::MAX] {
        d.look(false, now);
        assert_eq!((d.due(), strips(&mut d, now)), (None, vec![]));
    }
}

/// Once the time is over all rows are painted, each once.
#[test]
fn a_lost_client_leaves_a_dark_screen() {
    let mut d = Dark::new(false, 0);
    d.look(true, 100);
    assert_eq!((d.due(), strips(&mut d, u64::MAX)), (None, vec![]));
    d.look(false, 200);
    // Later messages don't move it.
    d.look(false, 9_000);
    let due = 200 + DARK_AFTER_MS;
    assert_eq!(d.due(), Some(due));
    assert_eq!(strips(&mut d, due - 1), []);
    let all = strips(&mut d, due);
    let mut next = 0;
    for (i, s) in all.iter().enumerate() {
        assert_eq!((s.first, s.last), (next, i + 1 == all.len()));
        assert!(s.rows <= BAND);
        next += s.rows;
    }
    assert_eq!(next, HEIGHT);
    d.look(false, due + 1);
    assert_eq!((d.due(), strips(&mut d, u64::MAX)), (None, vec![]));
}

/// A client that comes back in time, or while the screen is painted, has it.
#[test]
fn a_new_claim_ends_it() {
    let mut d = Dark::new(false, 0);
    d.look(true, 0);
    d.look(false, 10);
    d.look(true, 20);
    assert_eq!(strips(&mut d, u64::MAX), []);
    d.look(false, 30);
    assert!(d.strip(HEIGHT, 30 + DARK_AFTER_MS).is_some_and(|s| !s.last));
    assert_eq!(d.due(), Some(0), "the next strip waits for nothing");
    d.look(true, 40 + DARK_AFTER_MS);
    assert_eq!(strips(&mut d, u64::MAX), []);
    // And from the start again.
    d.look(false, 50_000);
    let s = d.strip(HEIGHT, 50_000 + DARK_AFTER_MS).unwrap();
    assert_eq!(s.first, 0);
}

/// A new run of the driver finds a screen that somebody had claimed.
#[test]
fn a_new_run_counts_from_its_start() {
    let mut d = Dark::new(true, 7);
    d.look(false, 8);
    assert_eq!(d.due(), Some(7 + DARK_AFTER_MS));
    d.stops();
    assert_eq!(strips(&mut d, u64::MAX), []);
}
