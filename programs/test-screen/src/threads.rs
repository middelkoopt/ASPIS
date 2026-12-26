// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! More threads, each as a client of its own: with a part of the entry's share,
//! slots of its own and an arena of the heap.

use aspis_call::limits::Timing;
use aspis_driver::{Calls, Process, limit, stay};
use aspis_rt::exit::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::slots::Slots;
use aspis_rt::thread::{Builder, Tls};
use aspis_session::manager::Configure;
use aspis_session::{Caller, Rt, Space};

const PAGE: u64 = 4096;
/// The process's exit code if a thread can't start.
const NOT_STARTED: u64 = 3;

/// The entry's core, and what each thread gets of it. Its row in
/// `tools/boot-manifest/src/test_screen.rs` has room for three beside the main
/// thread.
const CORE: u16 = 2;
const BUDGET_US: u64 = 1_500;
const PERIOD_US: u64 = 10_000;
/// Below the main thread's 128, which measures.
const PRIORITY: u8 = 100;
/// Each has a session with room for its longest request, twice while it starts.
const STACK: u64 = 512 << 10;
const SLOTS: u64 = 16;

/// What a thread starts with: what every one has, and its own.
pub struct Given<T> {
    slots: Slots,
    timing: Timing,
    own: T,
}

/// Where it finds that.
pub type Place<T> = Handoff<Given<T>>;

/// Starts a thread in `entry`, with `own` at its `place`.
pub fn start<T>(
    p: &mut Process<'_, '_>,
    entry: extern "C" fn(u64) -> !,
    place: &'static Place<T>,
    own: T,
) {
    make(p, true, entry, place, own);
}

/// Has a thread fault that nobody hears of but the kernel, which logs it: it
/// has no fault endpoint, so the root server doesn't end the program. That is a
/// record of the kernel's while nothing else happens.
pub fn faults(p: &mut Process<'_, '_>) {
    static PLACE: Place<()> = Place::new();
    extern "C" fn fault(_: u64) -> ! {
        begin(&PLACE, |_, ()| {
            // The root server's threads alone may call this.
            let _ = aspis_rt::testing::uart_read();
        })
    }
    make(p, false, fault, &PLACE, ());
}

/// `heard` says whether the thread has the process's fault endpoint.
fn make<T>(
    p: &mut Process<'_, '_>,
    heard: bool,
    entry: extern "C" fn(u64) -> !,
    place: &'static Place<T>,
    own: T,
) {
    let block = &p.start.block;
    let mut process = block.self_;
    if !heard {
        process.fault_endpoint = 0;
    }
    let builder = Builder::new(process, 0)
        .stack(STACK)
        .priority(PRIORITY, PRIORITY)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|s| builder.make_in(area, pool, s, entry, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("a context is in no slot");
    };
    let share = Configure {
        core: CORE,
        budget: BUDGET_US,
        period: PERIOD_US,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = p.manager().configure(&context, share, limit()) {
        panic!("no share for a thread: {e:?}");
    }
    let Some(slots) = space.with(|s| s.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots, of {}", space.available());
    };
    let given = Given {
        slots,
        timing: p.caller.timing,
        own,
    };
    assert!(place.put(given).is_ok(), "a thread twice");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start a thread: {e:?}");
    }
}

/// A new thread's first step: it takes what was left for it at `place`, and
/// does `work`. After that it stays.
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
    stay()
}
