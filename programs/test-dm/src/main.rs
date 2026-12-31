// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's stand-ins around the shell (C87, step dm 5). The variable
//! `BEHAVIOR` says which one a process is:
//!
//! - **`dm`** is dm without a screen: `aspis-dm`'s own pads, questions and
//!   server of `aspis.pad/1` ([`desk`]), with a second thread that binds the
//!   managers ([`errands`]). It binds with the grants of its entry, and not with
//!   tokens. A person's typing is played by it as well ([`dm`]).
//! - **`node`** is the node manager and the realm's people, with the fixed
//!   answers of `aspis-commands`' own tests ([`node`]). The first one tells it
//!   what to say.
//!
//! - **`person`** is that dm with the real node manager, whom it shows tokens
//!   ([`tokens`], [`person`]). The feature `tokens` has it.
//! - **`flood`**, **`silent`**, **`hostile`** and **`poses`** are programs with a pad
//!   of the real dm's, in the tables `dm-clients` and `login-hostile` ([`clients`]).
//!
//! For the first three the name service is the real one.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-dm is a test program: `cargo xtask boot-test` builds it");

extern crate alloc;

mod clients;
mod desk;
mod dm;
mod errands;
mod names;
mod node;
#[cfg(feature = "tokens")]
mod person;
#[cfg(feature = "tokens")]
mod tokens;

#[path = "../../../crates/shell/tests/common/script.rs"]
mod script;
#[path = "../../../crates/commands/tests/common/stand_in.rs"]
mod stand_in;

/// The bindings of the program's own interface. The program has no `alloc`
/// feature, which they name.
#[allow(dead_code, unexpected_cfgs)]
mod interfaces {
    include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
}

use aspis_boot::env;
use aspis_driver::worker::{self, Beside, Budget, STACK, Share};
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::start::Start;

/// The arenas: that of whoever serves, and that of the thread that binds.
pub const SERVES: usize = 0;
pub const BINDS: usize = 1;
const ARENAS: usize = 2;

struct Rooms;

impl Sizes<ARENAS> for Rooms {
    /// A signature takes more than all else that the second thread does.
    const OCTETS: [usize; ARENAS] = [
        8 << 20,
        if cfg!(feature = "tokens") {
            2 << 20
        } else {
            256 << 10
        },
    ];
    const TOUCHED: [bool; ARENAS] = [false; ARENAS];
}

#[global_allocator]
static HEAP: Clearing<Crossing<ThreadPointer, Rooms, ARENAS, { total::<Rooms, ARENAS>() }>> =
    Clearing::new(Crossing::new());

/// dm's share, as its row in the boot manifest has it: 10% of a core, of which
/// a fifth is for the thread that binds.
const SHARE: Share = Share {
    core: 2,
    whole: Budget {
        budget_us: 2_000,
        period_us: 20_000,
    },
    priority: 110,
};
const SERVING: Budget = Budget {
    budget_us: 1_600,
    period_us: 20_000,
};
const BINDING: Budget = Budget {
    budget_us: 400,
    period_us: 20_000,
};

fn main(start: &mut Start<'_>) -> u64 {
    match env::get(start.environment(), "BEHAVIOR") {
        Some(b"dm") => {
            let beside = Beside {
                budget: BINDING,
                work: errands::run,
                worker: Some(SERVING),
                // The pads and the server's tables are moved on it.
                stack: 2 * STACK,
            };
            worker::run_beside(start, "test-dm", SHARE, beside, dm::run)
        }
        #[cfg(feature = "tokens")]
        Some(b"person") => {
            let beside = Beside {
                budget: tokens::SIGNING,
                work: errands::run,
                worker: Some(SERVING),
                stack: 2 * STACK,
            };
            worker::run_beside(start, "test-dm", tokens::SHARE, beside, person::run)
        }
        Some(b"node") => aspis_driver::with(start, "test-node", node::run),
        Some(b"flood") => aspis_driver::with(start, "test-dm", clients::flood),
        Some(b"silent") => aspis_driver::with(start, "test-dm", clients::silent),
        Some(b"hostile") => aspis_driver::with(start, "test-dm", clients::hostile),
        Some(b"poses") => aspis_driver::with(start, "test-dm", clients::poses),
        _ => panic!("no such behavior"),
    }
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
