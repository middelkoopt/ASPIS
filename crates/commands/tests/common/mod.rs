// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.

#[allow(dead_code, reason = "a test of names uses more of it")]
#[path = "../../../names/tests/common/place.rs"]
pub mod place;
pub mod stand_in;
#[allow(dead_code, reason = "each test uses a part")]
pub mod town;

/// How often a seeded test runs. `KSCHED_RUNS_SCALE` multiplies it, as for the
/// other seeded tests.
#[allow(dead_code, reason = "not every test is seeded")]
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// SplitMix64.
#[allow(dead_code, reason = "as `runs`")]
pub struct Rng(pub u64);

#[allow(dead_code, reason = "as `runs`")]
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
