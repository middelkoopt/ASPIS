// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Lines that only a test build has, for the boot test's stand-in for dm:
//!
//! | Line | Does |
//! |---|---|
//! | `test-loop` | takes its thread for good, and calls nobody |
//! | `test-die` | the process ends in the middle of the next line that isn't empty, [`DIES_NS`] after it began |
//! | `test-call N HOW` | after N more of the commands' calls, one goes wrong ([`crate::spoiled`]) |
//! | `test-measure` | logs how full the heap and the stacks were |
//!
//! **A stack's depth** is where the zeros that nobody touched begin. What was
//! overwritten with zeros after a line counts as untouched, so what is said is
//! at least [`crate::first`]'s bound of that if it went deeper.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use aspis_driver::Process;
use aspis_driver::process::Log;
use aspis_driver::worker::made;
use aspis_log::fixed;
use aspis_names::resolve::Variables;
use aspis_rt::interfaces::sched_context::v1 as sched_context;
use aspis_rt::kernel::{Memory, SchedContext};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::window::{Area, Shared};
use aspis_shell::watch::Next;
use idl_rt::kernel::Slot;

use crate::first::PAGE;
use crate::shared::{FIRST_ARENA, HEAP, SECOND_ARENA};
use crate::{first, second, waker};

/// The list of typed lines is for a node with this name.
pub const VARIABLES: Variables<'static> = Variables {
    systype: None,
    node: Some(b"first"),
    realm: None,
};

/// A change that nobody answers is under way by then.
const DIES_NS: u64 = 1_000_000_000;

/// How often the first thread looks for that line.
const LOOKS_NS: u64 = 100_000_000;

/// `test-die` was typed.
static ARMED: AtomicBool = AtomicBool::new(false);
/// And that line has begun.
static DIES: AtomicBool = AtomicBool::new(false);
static MEASURES: AtomicBool = AtomicBool::new(false);

/// Of the second thread: the slots of its context and its stack.
static SECOND: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

pub fn second_thread(context: u64, stack: u64) {
    let [c, s] = &SECOND;
    c.store(context, Relaxed);
    s.store(stack, Relaxed);
}

/// The second thread, with each line. True if it was one of these.
pub fn line(text: &str) -> bool {
    match text.trim() {
        "test-loop" => loop {
            core::hint::spin_loop();
        },
        "test-die" => ARMED.store(true, Relaxed),
        "test-measure" => MEASURES.store(true, Relaxed),
        other if let Some(words) = other.strip_prefix("test-call ") => {
            assert!(
                crate::spoiled::arrange(words),
                "nothing goes wrong like that"
            );
        }
        other => {
            if !other.is_empty() && ARMED.load(Relaxed) {
                DIES.store(true, Relaxed);
            }
            return false;
        }
    }
    true
}

/// The first thread's part.
pub struct First {
    log: Log,
    area: Option<Area>,
    main: u64,
    main_thread: CSlot,
    /// The process ends then.
    dies: Option<u64>,
}

impl First {
    pub fn new(p: &mut Process<'_, '_>, main_thread: CSlot) -> First {
        First {
            log: p.log(),
            area: Some(p.addresses(first::STACK.max(second::STACK) / PAGE)),
            main: p.start.block.self_.main_sc,
            main_thread,
            dies: None,
        }
    }

    /// After each turn of the watch.
    pub fn turn(&mut self, next: Next, is_busy: bool) -> Next {
        if !is_busy && MEASURES.swap(false, Relaxed) {
            self.measure();
        }
        let after = |ns| time::Deadline::after(ns).map(|d| d.counts()).ok();
        if self.dies.is_none() && DIES.load(Relaxed) {
            self.dies = after(DIES_NS);
        }
        let looks = || after(LOOKS_NS).filter(|_| is_busy && ARMED.load(Relaxed));
        let Some(dies) = self.dies.or_else(looks) else {
            return next;
        };
        if self.dies.is_some() && time::now().is_ok_and(|now| now >= dies) {
            waker::end(self.main_thread, 1);
        }
        match next {
            Next::Wait(until) => Next::Wait(Some(until.map_or(dies, |at| at.min(dies)))),
            end => end,
        }
    }

    /// How deep a stack went, in octets.
    fn deepest(&mut self, stack: u64, octets: u64) -> u64 {
        let Some(area) = self.area.take() else {
            return 0;
        };
        let Ok((part, rest)) = area.split(octets / PAGE) else {
            return 0;
        };
        let join = |part: Area, rest: Option<Area>| match rest {
            Some(rest) => part.join(rest).ok(),
            None => Some(part),
        };
        let window = match Shared::map_in(part, Memory::from(Slot(stack)), 0) {
            Ok(w) => w,
            Err((part, _)) => {
                self.area = join(part, rest);
                return 0;
            }
        };
        let mut block = [0; 256];
        let mut written = (0..octets / 256).filter(|n| {
            let read = window.read(n * 256, &mut block);
            !read || block.iter().any(|o| *o != 0)
        });
        let deepest = written.next().map_or(0, |n| octets - n * 256);
        self.area = window.unmap().ok().and_then(|part| join(part, rest));
        deepest
    }

    fn measure(&mut self) {
        let [context, stack] = SECOND.each_ref().map(|n| n.load(Relaxed));
        let [worker, workers] = made();
        let deep = [
            self.deepest(workers, first::STACK),
            self.deepest(stack, second::STACK),
        ];
        let heap = HEAP.inner();
        fixed!(
            self.log,
            INFO,
            "measured: stacks: first {} of {}, second {} of {}; heaps at their fullest: first {}, \
             second {}",
            deep[0],
            first::STACK,
            deep[1],
            second::STACK,
            heap.most(FIRST_ARENA),
            heap.most(SECOND_ARENA)
        );
        fixed!(
            self.log,
            INFO,
            "measured: processor time: first {} us, second {} us, dm's waker {} us",
            ran(worker),
            ran(context),
            ran(self.main)
        );
    }
}

/// The processor time of a context since this was asked last, in microseconds.
fn ran(context: u64) -> u64 {
    let context = SchedContext::from(Slot(context));
    let counts = sched_context::Calls::consumed(&context).unwrap_or(0);
    time::to_nanos(counts).unwrap_or(0) / 1_000
}
