// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says of its own memory. No test holds the program to it:
//! the numbers behind its constants were read there, and are beside each.

use alloc::format;

use aspis_driver::Log;
use aspis_rt::testing::{clear_stack, stack_used};

/// The deepest that a step of the runs so far went.
#[derive(Debug, Default)]
pub struct Depth {
    /// Where the steps begin, in octets from the stack's top.
    begins: u64,
    most: u64,
}

impl Depth {
    /// Clears the stack below this frame, which is then what the steps leave
    /// their traces in.
    pub fn new() -> Self {
        clear_stack();
        Depth {
            begins: stack_used().unwrap_or(0),
            most: 0,
        }
    }

    /// Looks at what a step left, before [`aspis_crypto::stack::wiped`] clears
    /// it.
    pub fn look(&mut self) {
        let deep = stack_used().unwrap_or(0).saturating_sub(self.begins);
        self.most = self.most.max(deep);
    }

    /// Says how much of the heap and the stack was in use at the most.
    pub fn say(&self, log: &Log) {
        let heap = crate::HEAP.inner().most() >> 10;
        let (most, begins) = (self.most, self.begins);
        crate::log::line(
            log,
            &format!(
                "measured: the heap has had {heap} KiB, and a step {most} octets of the stack \
                 below {begins}"
            ),
        );
    }
}
