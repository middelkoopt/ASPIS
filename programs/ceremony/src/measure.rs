// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says of its own memory. No test holds the program to it:
//! the numbers behind its constants were read there, and are beside each.

use alloc::{format, vec::Vec};

use aspis_driver::Log;
use aspis_rt::testing::{clear_stack, stack_used};

/// How deep each step of a run went.
#[derive(Debug, Default)]
pub struct Depth {
    /// Where the steps begin, in octets from the stack's top.
    begins: u64,
    steps: Vec<u64>,
}

impl Depth {
    /// Clears the stack below this frame, which is then what the steps leave
    /// their traces in.
    pub fn new() -> Self {
        clear_stack();
        Depth {
            begins: stack_used().unwrap_or(0),
            steps: Vec::new(),
        }
    }

    /// Looks at what a step left, before [`aspis_crypto::stack::wiped`] clears
    /// it.
    pub fn look(&mut self) {
        let deep = stack_used().unwrap_or(0).saturating_sub(self.begins);
        self.steps.push(deep);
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
