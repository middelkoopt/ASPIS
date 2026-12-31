// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random manifests for the seeded runs of a shutdown.

use aspis_boot::manifest::types::*;
use idl_rt::view::{Array, Seq};

use super::*;

/// xorshift64*.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    /// Whether something that happens `n` times in 100 happens.
    pub fn percent(&mut self, n: u64) -> bool {
        self.below(100) < n
    }
}

/// The most entries of a random manifest.
pub const MOST: usize = 32;

/// What random manifests are made of, made once. The helpers in `common`
/// leak every text and list, which is little for 32 of each. For each seed
/// anew, the nightly's 40,000 took over 4 GiB.
pub struct Parts {
    /// The entry `e<i>`, a grant of it, and an offered session of it.
    entries: Vec<Entry<'static>>,
    grants: Vec<Grant<'static>>,
    offers: Vec<Route<'static>>,
    rest: Manifest<'static>,
}

impl Parts {
    pub fn new() -> Parts {
        let name = |i: usize| format!("e{i}");
        let one = |i: usize| {
            let mut e = entry(&name(i));
            // Half of a percent of core 1 each.
            e.jobs.shares = seq(vec![share(1, 1_000, 200_000)]);
            e.thread.period_us = 200_000;
            e.serves = seq(vec![served("main", 100)]);
            e
        };
        let mut rest = manifest_of(Vec::new());
        rest.trusted_core = None;
        Parts {
            entries: (0..MOST).map(one).collect(),
            grants: (0..MOST)
                .map(|j| grant(&format!("g{j}"), &name(j), "main"))
                .collect(),
            offers: (0..MOST)
                .map(|j| offered(&format!("o{j}"), &name(j), 1, 3))
                .collect(),
            rest,
        }
    }
}

/// Makes a random manifest that passes the checks, with up to [`MOST`]
/// entries, and gives it to `f`. It is gone afterwards.
pub fn with_random_manifest(rng: &mut Rng, parts: &Parts, f: impl FnOnce(&mut Rng, &Manifest<'_>)) {
    let count = rng.below(MOST as u64 + 1) as usize;
    let phases = [
        StopPhase::Workload,
        StopPhase::Server,
        StopPhase::Server,
        StopPhase::Storage,
        StopPhase::Device,
        StopPhase::Device,
        StopPhase::Secrets,
        StopPhase::Last,
    ];
    let mut entries: Vec<Entry<'_>> = parts.entries[..count]
        .iter()
        .map(|e| {
            let mut e = e.clone();
            e.stops = phases[rng.below(8) as usize];
            e.lifecycle = rng.percent(60);
            e.stop_within_ms = 1 + rng.below(2_000) as u32;
            // Rule 21: one with `last` hasn't the mark.
            e.never_debug = match e.stops {
                StopPhase::Secrets => true,
                StopPhase::Last => false,
                _ => rng.percent(15),
            };
            if rng.percent(15) {
                e.start = Start::OnRequest;
            }
            e
        })
        .collect();
    // Who uses whom: one that comes earlier and stops no earlier, or a
    // later one that starts on request, stops later and uses nobody.
    let kinds: Vec<(StopPhase, Start)> = entries.iter().map(|e| (e.stops, e.start)).collect();
    let mut given = 0;
    let mut lists = vec![(Vec::new(), Vec::new()); count];
    for (i, (e, (grants, routes))) in entries.iter().zip(&mut lists).enumerate() {
        if e.start == Start::OnRequest {
            continue;
        }
        for (j, &(stops, start)) in kinds.iter().enumerate() {
            let may = if j < i {
                e.stops == StopPhase::Last || e.stops <= stops
            } else {
                start == Start::OnRequest && j != i && e.stops < stops
            };
            if !may || !rng.percent(20) || given == 128 || grants.len() + routes.len() > 8 {
                continue;
            }
            given += 1;
            if rng.percent(50) {
                routes.push(parts.offers[j].clone());
            } else {
                grants.push(parts.grants[j].clone());
            }
        }
    }
    // No manager has more than 16 grants.
    for manager in &parts.entries[..count] {
        let mut left = 16;
        for (grants, _) in &mut lists {
            grants.retain(|g| {
                let of = g.manager == manager.name;
                left -= i32::from(of);
                !of || left >= 0
            });
        }
    }
    for (e, (grants, routes)) in entries.iter_mut().zip(&lists) {
        (e.grants, e.routes) = (Seq::Slice(grants), Seq::Slice(routes));
    }
    // Each phase has the time of its questions, and often some more.
    let asks = |phase: StopPhase| {
        let of = entries.iter().filter(|e| e.lifecycle && e.stops == phase);
        of.map(|e| e.stop_within_ms).sum::<u32>()
    };
    let more = |rng: &mut Rng, ms: u32| match rng.below(3) {
        0 => ms,
        _ => ms + rng.below(3_000) as u32,
    };
    let mut ms = [0; 9];
    ms[0] = more(rng, 0);
    ms[1] = more(rng, 0);
    ms[2] = more(rng, asks(StopPhase::Server));
    let storage = asks(StopPhase::Storage);
    ms[3] = storage / 2;
    ms[4] = more(rng, 0);
    ms[5] = more(rng, storage - storage / 2);
    ms[6] = more(rng, asks(StopPhase::Device)).max(500);
    ms[7] = more(rng, asks(StopPhase::Secrets)).max(500);
    ms[8] = more(rng, 0);
    let m = Manifest {
        entries: Seq::Slice(&entries),
        shutdown: Shutdown {
            phase_ms: Array(Seq::Slice(&ms)),
        },
        ..parts.rest.clone()
    };
    f(rng, &m);
}
