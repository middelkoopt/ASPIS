// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share. Three modules are those of `aspis-commands`'s tests: a
//! node with the real name service and the stand-in for the rest.

#![allow(dead_code, reason = "not every test uses all of it")]

extern crate alloc;

pub mod desk;
#[path = "../../../names/tests/common/place.rs"]
pub mod place;
pub mod script;
#[path = "../../../commands/tests/common/stand_in.rs"]
pub mod stand_in;
#[path = "../../../commands/tests/common/town.rs"]
pub mod town;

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

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn of<'x, T>(&mut self, all: &'x [T]) -> &'x T {
        &all[self.below(all.len())]
    }
}
