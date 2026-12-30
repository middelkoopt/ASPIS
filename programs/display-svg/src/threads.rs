// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes the thread that draws, with a share of the entry's core, slots of its
//! own and a stack whose every page is there before it runs. And the three
//! threads' shares.

use aspis_call::limits::Timing;
use aspis_driver::worker::{Budget, EXTRA_REFILLS, Said, core_of};
use aspis_driver::{Calls, Process, limit};
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::exit::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Tls};
use aspis_session::manager::Configure;
use aspis_session::{Caller, Rt, Space};

use aspis_display_svg::shares::{CORE, DRAWING, Share};

const PAGE: u64 = 4096;
/// The process's exit code if a thread can't start.
const NOT_STARTED: u64 = 3;

/// A share as the root server gives it.
pub const fn budget(share: Share) -> Budget {
    Budget {
        budget_us: share.budget_us as u64,
        period_us: share.period_us as u64,
    }
}

/// What a thread starts with: what every one has, and its own.
pub struct Given<T> {
    slots: Slots,
    timing: Timing,
    own: T,
}

/// Where it finds that.
pub type Place<T> = Handoff<Given<T>>;

/// Makes the thread that draws, gives it `own` through `place`, and lets it run.
pub fn start<T>(
    p: &mut Process<'_, '_>,
    (stack, slots): (u64, u64),
    entry: extern "C" fn(u64) -> !,
    place: &Place<T>,
    own: T,
) {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(stack)
        .resident()
        .priority(DRAWING.priority, DRAWING.priority)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("the addresses of the thread that draws: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|s| builder.make_in(area, pool, s, entry, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make the thread that draws: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("its context is in no slot");
    };
    #[cfg(aspis_test_build)]
    crate::meter::drawing_thread(context.address, made.stack.slot().0);
    share(p, context);
    let Some(slots) = space.with(|s| s.split_off(slots)) else {
        panic!("no {slots} slots, of {}", space.available());
    };
    let given = Given {
        slots,
        timing: p.caller.timing,
        own,
    };
    assert!(place.put(given).is_ok(), "a second thread that draws");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread that draws: {e:?}");
    }
}

/// Gives its context its share, on the entry's core.
fn share(p: &Process<'_, '_>, context: CSlot) {
    let Budget {
        budget_us,
        period_us,
    } = budget(DRAWING);
    let ask = |core| {
        let share = Configure {
            core,
            budget: budget_us,
            period: period_us,
            extra_refills: EXTRA_REFILLS,
            badge: 0,
        };
        match p.manager().configure(&context, share, limit()) {
            Ok(()) => Said::Given,
            Err(e) => match e.app() {
                Some(Error::InvalidArgument(_)) => Said::Invalid,
                Some(Error::OverShare(_)) => Said::TooMuch,
                _ => panic!("no share for the thread that draws: {e:?}"),
            },
        }
    };
    assert!(
        core_of(CORE, ask).is_some(),
        "no share for the thread that draws on core {CORE}"
    );
}

/// A new thread's first step: it takes what was left for it at `place`, and
/// does `work`, which has no end.
pub fn begin<T>(place: &Place<T>, work: impl FnOnce(&Calls<'_>, T)) -> ! {
    let (Some(given), Some(kernel)) = (place.take(), Rt::new()) else {
        exit(NOT_STARTED);
    };
    let Given {
        mut slots,
        timing,
        own,
    } = given;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    work(&caller, own);
    panic!("a thread has ended");
}
