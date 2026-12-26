// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the others run: it waits for the kernel's log and
//! wakes the thread that takes keys, which reads what is new.
//!
//! **Why a thread for that.** `log_ring/wait` blocks its thread, and nothing
//! binds the ring to an eventcount. The main thread is free: only another one
//! can have an eventcount bound to it (`aspis_driver::worker`).
//!
//! It has no heap, and does nothing before the display is this process's:
//! until then the kernel draws its console itself.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::interfaces::log_ring::v1 as log_ring;
use aspis_rt::kernel::{AddressSpace, LogRing};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_session::Rt;
use idl_rt::kernel::Slot;

use crate::shared::ring;

/// The least time between two rings, so that a flood of records can't use up
/// the other thread's share.
const APART_NS: u64 = 20_000_000;
/// The longest wait.
const LONGEST_NS: u64 = 1_000_000_000;

/// The log's ring to read, and the bell.
static GIVEN: Handoff<(CSlot, CSlot)> = Handoff::new();
/// Whether there is something in it.
static BEGINS: AtomicU64 = AtomicU64::new(0);

/// Has it wake whoever `bell` wakes, for good.
pub fn begin(ring: CSlot, bell: CSlot) {
    if GIVEN.put((ring, bell)).is_ok() {
        BEGINS.store(1, Ordering::Release);
        let _ = <AddressSpace as space::Calls>::word_wake(BEGINS.as_ptr() as u64, 1);
    }
}

/// The main thread's work.
pub fn run() -> ! {
    while BEGINS.load(Ordering::Acquire) == 0 {
        // It returns at once if the word has changed.
        let _ = <AddressSpace as space::Calls>::word_wait(BEGINS.as_ptr() as u64, 8, 0, None);
    }
    let (Some((log, bell)), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the log's waker was given nothing");
    };
    let log = LogRing::from(Slot(log.address));
    let mut seen = 0;
    loop {
        let until = time::Deadline::after(LONGEST_NS).map(|d| d.counts());
        // If its time is up, it asks again.
        if let Ok(count) = log_ring::Calls::wait(&log, seen, until.ok())
            && count > seen
        {
            seen = count;
            ring(&kernel, bell);
        }
        let _ = time::sleep(APART_NS);
    }
}
