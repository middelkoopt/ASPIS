// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a generator for seeded runs, a count of what a run
//! reached, and what stands in a pad.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::collections::BTreeMap;

use aspis_dm::pads::OnePad;
use aspis_pad::{transcript::Who, view::Size};

pub const SECOND: u64 = 1_000_000_000;
pub const MILLISECOND: u64 = 1_000_000;

pub const SIZE: Size = Size {
    columns: 60,
    rows: 20,
};

/// How often a seeded test runs. `KSCHED_RUNS_SCALE` multiplies it, as for the
/// other seeded tests.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// SplitMix64.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n`, which isn't 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

/// How often each thing happened, in all runs of a test.
#[derive(Default)]
pub struct Reached(BTreeMap<String, usize>);

impl Reached {
    pub fn add(&mut self, what: impl Into<String>) {
        *self.0.entry(what.into()).or_default() += 1;
    }

    pub fn join(&mut self, other: Reached) {
        for (what, count) in other.0 {
            *self.0.entry(what).or_default() += count;
        }
    }

    pub fn count(&self, what: &str) -> usize {
        self.0.get(what).copied().unwrap_or(0)
    }

    /// Prints all, and fails if one of these happened less often.
    pub fn all(&self, least: usize, of: &[&str]) {
        println!("{:?}", self.0);
        for what in of {
            let count = self.count(what);
            assert!(count >= least, "{what} only {count} times");
        }
    }
}

/// The lines of a pad's transcript that are kept, with who wrote them.
pub fn lines(pad: &OnePad) -> Vec<(Who, String)> {
    let all = pad.text().transcript();
    (all.gone()..all.end())
        .map(|n| all.line(n).unwrap())
        .map(|line| (line.who(), line.text().to_owned()))
        .collect()
}

/// The last `n` of them.
pub fn last(pad: &OnePad, n: usize) -> Vec<(Who, String)> {
    let all = lines(pad);
    all[all.len().saturating_sub(n)..].to_vec()
}
