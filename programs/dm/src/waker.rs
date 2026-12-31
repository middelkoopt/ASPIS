// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the others run: it waits for all streams of Display
//! SVG's at once, on a wait set (ADR 0053, rule 4), and rings the worker's bell.
//! So the worker needs to wait for one thing only, and nothing here ever polls.
//!
//! **Who does what with the set.** The worker puts a stream's eventcount in
//! ([`Streams::enter`]). When it has counted, the main thread takes it out, says
//! that it did ([`TAKEN`]) and rings. The worker reads the stream and puts it in
//! again, past what it read ([`Streams::again`]). An entry that is taken out in
//! between is told of too, so none is ever left out: at worst the worker looks
//! once more than it had to.
//!
//! **When Display SVG ends, its eventcounts leave the set,** and a wait on an
//! empty one returns at once. So the worker hears of that too. The main thread
//! then waits until the worker has put something in. The set is also empty for a
//! moment when each stream has counted. So whatever the worker puts in counts,
//! also what was there before.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::interfaces::wait_set::v1 as wait_set;
use aspis_rt::kernel::{AddressSpace, WaitSet};
use aspis_rt::slots::CSlot;
use aspis_session::Rt;
use idl_rt::kernel::Slot;

use crate::shared::ring;

/// The size of the wait set, as a power of two, and how many entries it has: one
/// for each surface that dm may have, for a few more than those, and for the
/// screen's own stream.
pub const SET_BITS: u8 = 12;
const ENTRIES: u8 = 60;

/// The set, and the worker's bell.
static GIVEN: Handoff<(CSlot, CSlot)> = Handoff::new();
/// The entries that the main thread has taken out.
static TAKEN: AtomicU64 = AtomicU64::new(0);
/// How often the worker has put a stream in. The first time says that there is
/// something in [`GIVEN`].
static ENTERED: AtomicU64 = AtomicU64::new(0);

/// The worker's side of the set.
pub struct Streams {
    set: WaitSet,
    /// The entries that a stream has.
    used: u64,
}

impl Streams {
    /// Has the main thread wait for whatever is put in, and ring this bell.
    pub fn new(set: CSlot, bell: CSlot) -> Streams {
        assert!(GIVEN.put((set, bell)).is_ok(), "a second waker");
        Streams {
            set: WaitSet::from(Slot(set.address)),
            used: 0,
        }
    }

    /// Waits for a stream too: its eventcount, of which so many are read. Its
    /// entry, or none if there is no room.
    pub fn enter(&mut self, eventcount: CSlot, seen: u64) -> Option<u8> {
        let entry = (0..ENTRIES).find(|e| self.used & (1 << e) == 0)?;
        self.put(entry, eventcount, seen)?;
        self.used |= 1 << entry;
        Some(entry)
    }

    fn put(&self, entry: u8, eventcount: CSlot, seen: u64) -> Option<()> {
        // It may be empty.
        let _ = wait_set::Calls::remove(&self.set, entry);
        let target = seen.saturating_add(1);
        wait_set::Calls::add(&self.set, entry, Slot(eventcount.address), target).ok()?;
        ENTERED.fetch_add(1, Ordering::Release);
        let _ = <AddressSpace as space::Calls>::word_wake(ENTERED.as_ptr() as u64, 1);
        Some(())
    }

    /// Doesn't wait for this one any more.
    pub fn leave(&mut self, entry: u8) {
        let _ = wait_set::Calls::remove(&self.set, entry);
        self.used &= !(1 << entry);
    }

    /// The entries that were taken out since this was asked last, each of which
    /// has to be put in [`again`](Self::again).
    pub fn taken(&self) -> u64 {
        TAKEN.swap(0, Ordering::Acquire) & self.used
    }

    /// Waits for the stream again, past what is read of it. If it can't, the
    /// eventcount is gone, and whoever reads the stream finds that out.
    pub fn again(&self, entry: u8, eventcount: CSlot, seen: u64) {
        let _ = self.put(entry, eventcount, seen);
    }
}

/// Waits until the worker has put in something since `seen`.
fn until_entered(seen: u64) {
    while ENTERED.load(Ordering::Acquire) == seen {
        // It returns at once if the word has changed.
        let _ = <AddressSpace as space::Calls>::word_wait(ENTERED.as_ptr() as u64, 8, seen, None);
    }
}

/// The main thread's work.
pub fn run() -> ! {
    until_entered(0);
    let (Some((set, bell)), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the waker was given nothing");
    };
    let set = WaitSet::from(Slot(set.address));
    loop {
        let entered = ENTERED.load(Ordering::Acquire);
        let counted = match wait_set::Calls::wait(&set, None) {
            Ok(entries) => entries,
            Err(e) => panic!("no wait for the streams: {e:?}"),
        };
        for entry in (0..ENTRIES).filter(|e| counted & (1 << e) != 0) {
            let _ = wait_set::Calls::remove(&set, entry);
        }
        TAKEN.fetch_or(counted, Ordering::Release);
        ring(&kernel, bell);
        if counted == 0 {
            until_entered(entered);
        }
    }
}
