// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm, the display manager (C46a, step dm 6; ADRs 0011, 0103 and 0105, the last
//! two proposed): the windows on the screen, the pads in them, and the sessions
//! of whoever is logged in. All that can be tested on the host is `aspis-dm`'s.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | [`work`], a worker of the main thread's | its bell, and what shells and the root server ask | takes keys and clicks, draws, serves `aspis.pad/1` |
//! | [`binder`] | its bell | binds managers for whoever is logged in, copies and closes sessions, asks for the date |
//! | main, as [`waker`] | every stream of Display SVG's at once | rings the worker's bell |
//!
//! **No wait is without an end:**
//!
//! | Who waits | For | What ends it |
//! |---|---|---|
//! | worker | its bell, or a question | It has nothing else to do. It also wakes when something is due, such as the next minute |
//! | worker | Display SVG | The answer, its end, or 0.4 s, and then nothing is asked of it for a while (`glass`) |
//! | binder | its bell | It has nothing else to do |
//! | binder | a manager | The answer, or the end of the job's time (`aspis_dm::errands`) |
//! | main | the streams | A count, or that all of them are gone. Then it waits for new ones |
//!
//! **At rest nothing runs** but for the bar's time, once a minute.
//!
//! **It has no right of its own** on the node or on its names: a grant to bind
//! with there, for which it shows the token of whoever is logged in. A production
//! build has no way to log in yet, and says so on the screen.
//!
//! **All that is typed goes through it.** So no line of the log has anything of
//! that, or of a pad, or of a title. Freed memory is cleared, and so are the
//! messages and the stack after each turn.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod binder;
mod glass;
#[cfg(aspis_test_build)]
mod measures;
#[cfg(not(aspis_test_build))]
#[path = "nobody.rs"]
mod person;
#[cfg(aspis_test_build)]
#[path = "test_person.rs"]
mod person;
mod served;
mod shared;
mod waker;
mod work;

use aspis_dm::shares::{self, CORE, PERIOD_US, WAKER, WHOLE_US, WORKER};
use aspis_driver::worker::{self, Beside, Budget, Share};
use aspis_rt::start::Start;

/// A share as the root server gives it.
const fn budget(share: shares::Share) -> Budget {
    Budget {
        budget_us: share.budget_us as u64,
        period_us: share.period_us as u64,
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    let share = Share {
        core: CORE,
        whole: Budget {
            budget_us: WHOLE_US.into(),
            period_us: PERIOD_US.into(),
        },
        priority: WORKER.priority,
    };
    let beside = Beside {
        budget: budget(WAKER),
        work: waker::run,
        worker: Some(budget(WORKER)),
        stack: work::STACK,
    };
    worker::run_beside(start, "dm", share, beside, work::run)
}

aspis_rt::entry!(main, panic = aspis_driver::process::last_words);
