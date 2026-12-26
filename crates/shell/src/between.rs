// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What lies between the two threads: what each sends the other, which line is
//! to stop, when its time is over, and whether it may be canceled now.
//!
//! # A cancel hits the line's own calls, and no other
//!
//! The kernel cancels whatever wait the second thread is in. That must be a call
//! of the line, or a wait of it. **A call to dm must not be canceled:** how a
//! line ended would be lost, or nobody would know whether it stands in the pad.
//! So the second thread says when a cancel may come ([`Between::open`]), and
//! takes that back before it speaks to dm ([`Between::shut`]). While the first
//! cancels, that second step waits. So a cancel that was begun has landed before
//! dm is called.

use alloc::string::String;
use core::sync::atomic::{
    AtomicU8, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};

use aspis_rt::{
    handoff::{Receiver, Ring, Sender},
    slots::CSlot,
};
use aspis_session::Kernel;

/// Something for the second thread. A line's job has a number, and no two have
/// the same.
pub enum Work {
    /// The shell has a pad.
    Begin,
    /// A line that a person entered.
    Line {
        job: u64,
        text: String,
        /// The count at that moment, if the first thread saw it.
        entered: Option<u64>,
    },
    /// Tab was pressed, and this is the input line.
    Tab {
        job: u64,
        /// dm's number for the line as it is.
        input: u64,
        text: String,
        cursor: usize,
        /// Letters side by side in the pad.
        columns: usize,
        /// The count at which its time is over.
        until: u64,
    },
    /// What a person said to the question of this number.
    Answer { question: u64, yes: bool },
}

/// Something for the first thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// The job of this number has ended, and all is in the pad. `gone` says that
    /// nobody has a pad there any more.
    Ended { job: u64, gone: bool },
    /// The question of this number stands in the pad. So many lines waited in dm
    /// by then, which are no answer.
    Asks { question: u64, before: u32 },
}

/// Values on their way. There is one job at a time, with one question at a time,
/// so no ring is ever full.
const PLACES: usize = 4;

/// The ends that a thread has.
pub type Sends<T> = Sender<'static, T, PLACES>;
pub type Receives<T> = Receiver<'static, T, PLACES>;

/// Two eventcounts of the process's own: whoever has left something for a thread
/// advances its one.
#[derive(Clone, Copy, Debug)]
pub struct Bells {
    pub first: CSlot,
    pub second: CSlot,
}

/// Nobody may cancel.
const SHUT: u8 = 0;
/// The second thread is at work for the line.
const OPEN: u8 = 1;
/// The first cancels at this moment.
const CANCELS: u8 = 2;

/// See the [module](self).
pub struct Between {
    /// The job that is to stop. 0 is none.
    stop: AtomicU64,
    place: AtomicU8,
    /// The count at which the job's time is over.
    until: AtomicU64,
    work: Ring<Work, PLACES>,
    said: Ring<Said, PLACES>,
}

impl Default for Between {
    fn default() -> Self {
        Self::new()
    }
}

impl Between {
    pub const fn new() -> Self {
        Between {
            stop: AtomicU64::new(0),
            place: AtomicU8::new(SHUT),
            until: AtomicU64::new(u64::MAX),
            work: Ring::new(),
            said: Ring::new(),
        }
    }

    /// The first thread's two ends, and the second's. None from the second call
    /// on.
    #[allow(clippy::type_complexity)]
    pub fn split(
        &'static self,
    ) -> Option<((Sends<Work>, Receives<Said>), (Sends<Said>, Receives<Work>))> {
        let (to_second, from_first) = self.work.split()?;
        let (to_first, from_second) = self.said.split()?;
        Some(((to_second, from_second), (to_first, from_first)))
    }

    /// The first thread stops this job. A later one isn't stopped by it.
    pub fn stop(&self, job: u64) {
        self.stop.store(job, Release);
    }

    pub fn is_stopped(&self, job: u64) -> bool {
        job != 0 && self.stop.load(Acquire) == job
    }

    /// The job's time is over at this count, or never.
    pub fn set_until(&self, count: u64) {
        self.until.store(count, Relaxed);
    }

    pub fn until(&self) -> u64 {
        self.until.load(Relaxed)
    }

    /// The first thread: cancels, if that may be now.
    pub fn cancel(&self, cancel: impl FnOnce()) {
        let place = &self.place;
        if place
            .compare_exchange(OPEN, CANCELS, AcqRel, Relaxed)
            .is_ok()
        {
            cancel();
            place.store(OPEN, Release);
        }
    }

    /// The second thread: from now on it may be canceled.
    pub fn open(&self) {
        self.place.store(OPEN, Release);
    }

    /// Whether the second thread may be canceled.
    pub fn is_open(&self) -> bool {
        self.place.load(Acquire) != SHUT
    }

    /// The second thread: from now on it isn't. If a cancel is on its way, this
    /// waits for it: a few microseconds, or as long as the first thread has to
    /// wait for its turn.
    pub fn shut(&self, kernel: &impl Kernel, tick: u64) {
        while self.place.load(Acquire) != SHUT
            && self
                .place
                .compare_exchange(OPEN, SHUT, AcqRel, Relaxed)
                .is_err()
        {
            // The cancel may end just this, and then the look comes sooner.
            kernel.sleep_until(kernel.now().saturating_add(tick));
        }
    }
}
