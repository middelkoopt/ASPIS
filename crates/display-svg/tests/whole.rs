// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both halves with a window manager, clients and a person,
//! against a plain model of who is to see what (`run`).

mod common;
mod run;

use std::collections::BTreeMap;

use common::Rng;
use run::{Run, SEEN};

/// Steps of a run.
const STEPS: u64 = 500;
/// Surfaces that are made and whose clients end, and a window manager that
/// reads of it seldom. So the places run out.
const CROWD: &[u8] = &[36, 54, 54, 54, 54, 60, 89, 89, 89, 76, 79];

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    200 * scale
}

#[test]
fn everybody_sees_what_a_plain_model_says() {
    let mut seen: BTreeMap<&str, u64> = BTreeMap::new();
    // Beside them are a tenth as many that make crowds.
    let crowds = runs() / 10;
    for seed in 0..runs() + crowds {
        // It says which seed failed.
        let told = std::panic::catch_unwind(|| {
            let rng = match seed.checked_sub(runs()) {
                None => Rng::new(seed),
                Some(seed) => Rng::Record {
                    seed,
                    steps: CROWD,
                    script: vec![],
                },
            };
            let mut run = Run::new(rng, None);
            for step in 0..STEPS {
                run.step();
                if step % 50 == 49 {
                    run.rest();
                }
            }
            run.seen().clone()
        });
        let Ok(of_run) = told else {
            panic!("seed {seed}")
        };
        for (what, n) in of_run {
            *seen.entry(what).or_default() += n;
        }
    }
    println!("{seen:#?}");
    // The runs reach every rule, many times each.
    assert!(seen.keys().eq(SEEN), "{seen:?}");
    assert!(seen.values().all(|n| *n > 10), "{seen:?}");
}
