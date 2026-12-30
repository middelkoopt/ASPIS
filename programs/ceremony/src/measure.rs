// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says of its own memory. No test holds the program to it:
//! the numbers behind its constants were read there, and are beside each.
//!
//! **It also leaves a mark all over the stack after each step,** before the
//! stack is cleared. The steps after it happen to write over what the ones with
//! a secret leave, so the boot test's row `ceremony-memory` wouldn't miss the
//! clearing without it. It wants the mark once, where [`Depth`] keeps it on the
//! heap.

use alloc::{boxed::Box, format, vec::Vec};
use core::hint::black_box;

use aspis_driver::Log;
use aspis_rt::testing::{clear_stack, stack_used};

/// The mark, with each octet's bits turned over, so that the program's own file
/// doesn't have it. `xtask/src/boot_test/ceremony.rs` has it as it is.
const NOT_MARK: [u8; 16] = {
    let mut mark = *b"ASPIS-STACK-LEFT";
    let mut n = 0;
    while n < mark.len() {
        mark[n] = !mark[n];
        n += 1;
    }
    mark
};
/// How many of it are left: 256 KiB, deeper than any step with a secret goes.
const MARKS: usize = 16_384;
const _: () = assert!(size_of::<[[u8; 16]; MARKS]>() > crate::rounds::DEEPEST);

/// How deep each step of a run went.
#[derive(Debug, Default)]
pub struct Depth {
    /// The one copy that stays.
    mark: Box<[u8; 16]>,
    /// Where the steps begin, in octets from the stack's top.
    begins: u64,
    steps: Vec<u64>,
}

impl Depth {
    /// Clears the stack below this frame, which is then what the steps leave
    /// their traces in.
    pub fn new() -> Self {
        clear_stack();
        let mut mark = Box::new([0; 16]);
        for (to, octet) in mark.iter_mut().zip(NOT_MARK) {
            *to = !black_box(octet);
        }
        Depth {
            mark,
            begins: stack_used().unwrap_or(0),
            steps: Vec::new(),
        }
    }

    /// Looks at what a step left, before [`aspis_crypto::stack::wiped`] clears
    /// it, and leaves the mark.
    pub fn look(&mut self) {
        let deep = stack_used().unwrap_or(0).saturating_sub(self.begins);
        self.steps.push(deep);
        leave_marks(&self.mark);
    }

    /// Says how much of the heap was in use at the most, and of the stack in
    /// each step since the last time.
    /// These are numbers alone, and go the way of the run's lines.
    pub fn tell(&mut self, log: &Log) {
        let heap = crate::HEAP.inner().most() >> 10;
        let (steps, begins) = (core::mem::take(&mut self.steps), self.begins);
        crate::log::line(
            log,
            &format!(
                "measured: the heap has had {heap} KiB, and the steps {steps:?} octets of the \
                 stack below {begins}"
            ),
        );
    }
}

#[inline(never)]
fn leave_marks(mark: &[u8; 16]) {
    black_box(&mut [*mark; MARKS]);
}
