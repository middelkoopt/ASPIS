// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether the GICv3's system registers are there: every case.

use kirq::layout::GicKind::{V2, V3};
use kirq::sysregs::{Answer, Found, Missing, find};

/// `ID_AA64PFR0_EL1` with the GIC field set, and with every other one.
const NAMED: u64 = 1 << 24;
const GIC_4_1: u64 = 3 << 24;
const UNNAMED: u64 = !(0xf << 24);

/// What is found, and how often `ICC_SRE_EL1` was asked.
fn case(
    kind: kirq::layout::GicKind,
    id: u64,
    entered: Option<u32>,
    answer: Answer,
) -> (Result<Found, Missing>, u32) {
    let mut asked = 0;
    let found = find(kind, id, entered, || {
        asked += 1;
        answer
    });
    (found, asked)
}

const ANSWERS: [Answer; 3] = [Answer::On, Answer::StaysOff, Answer::Undefined];
const LEVELS: [Option<u32>; 4] = [Some(1), Some(2), Some(3), None];

#[test]
fn the_cpus_word_is_enough() {
    for id in [NAMED, GIC_4_1, u64::MAX] {
        for kind in [V2, V3] {
            for entered in LEVELS {
                for answer in ANSWERS {
                    assert_eq!(case(kind, id, entered, answer), (Ok(Found::ById), 0));
                }
            }
        }
    }
}

#[test]
fn entered_at_el1_the_register_is_asked_once() {
    for id in [0, UNNAMED] {
        let at = |answer| case(V3, id, Some(1), answer);
        assert_eq!(at(Answer::On), (Ok(Found::ByAnswer), 1));
        assert_eq!(at(Answer::StaysOff), (Err(Missing::StaysOff), 1));
        assert_eq!(at(Answer::Undefined), (Err(Missing::Undefined), 1));
    }
}

/// The access could be taken to EL2, where nobody answers.
#[test]
fn entered_at_el2_or_nobody_knows_where_it_is_never_asked() {
    for entered in [Some(0), Some(2), Some(3), None] {
        for answer in ANSWERS {
            let found = case(V3, UNNAMED, entered, answer);
            assert_eq!(found, (Err(Missing::CantAsk), 0), "{entered:?}");
        }
    }
}

#[test]
fn a_gicv2_needs_no_answer() {
    for entered in LEVELS {
        for answer in ANSWERS {
            let found = case(V2, UNNAMED, entered, answer);
            assert_eq!(found, (Err(Missing::NotAGicV3), 0));
        }
    }
}

/// Each reason that ends a boot says what the kernel saw.
#[test]
fn every_reason_reads_otherwise() {
    let whys = [
        Missing::NotAGicV3,
        Missing::CantAsk,
        Missing::StaysOff,
        Missing::Undefined,
    ]
    .map(Missing::why);
    for (i, why) in whys.iter().enumerate() {
        assert!(!whys[..i].contains(why), "{why}");
    }
    assert!(whys[1].contains("entered at EL1"));
}
