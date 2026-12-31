// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A device's reset and new start as a plain list of register accesses, for
//! somebody who knows nothing of virtio and makes them when the driver no longer
//! runs: the kernel, at the end of a panic (`aspis.kernel.boot_framebuffer`'s
//! `on_panic`; C48).
//!
//! The device gets queues that lie ready in memory, with requests in them, and
//! does those. Nobody looks at its answers. So the list has no interrupt vector
//! in it, and no feature of the device's kind.

use crate::transport::{ACCESS_PLATFORM, Transport, VERSION_1, field, status};
use crate::{Queue, Registers};

/// How many entries each queue of the new start has. Its rings lie as VIRTIO
/// 1.4, section 2.7, says: 16 descriptors of 16 octets, the available ring and
/// the used ring.
pub const SIZE: u16 = 16;

/// Most steps, which is what the kernel takes.
pub const MOST: usize = 38;

/// What is done to a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Write8,
    Write16,
    Write32,
    /// Reads the octet until it is the value.
    Await8,
}

/// One access. `at` is in the BAR of [`Restart::bar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub at: u64,
    pub value: u32,
    pub access: Access,
}

/// Where the device finds a queue's descriptors, its available ring and its
/// used ring.
pub type Rings = [u64; 3];

/// The list.
#[derive(Clone, Copy, Debug)]
pub struct Restart {
    pub bar: u8,
    steps: [Step; MOST],
    count: usize,
}

impl Restart {
    pub fn steps(&self) -> &[Step] {
        self.steps.get(..self.count).unwrap_or_default()
    }

    /// One more. What there is no room for only counts, and
    /// [`Transport::restart`] gives no list then.
    fn push(&mut self, access: Access, at: u64, value: u32) {
        if let Some(to) = self.steps.get_mut(self.count) {
            *to = Step { at, value, access };
        }
        self.count += 1;
    }
}

impl<R: Registers> Transport<R> {
    /// The list that resets the device, starts it with the features of the
    /// transport that are in force, gives it `rings` for each of `queues`, and
    /// tells it of the requests there.
    ///
    /// None before the device was started, or if its registers are in several
    /// BARs, a queue has no [`SIZE`] entries, or the list gets too long.
    pub fn restart<const N: usize>(&self, queues: [(&Queue, Rings); N]) -> Option<Restart> {
        let (bar, start) = self.common(0);
        let features = self.features() & (VERSION_1 | ACCESS_PLATFORM);
        if features == 0 {
            return None;
        }
        let nothing = Step {
            at: 0,
            value: 0,
            access: Access::Write8,
        };
        let mut list = Restart {
            bar,
            steps: [nothing; MOST],
            count: 0,
        };
        use Access::{Await8, Write8, Write16, Write32};
        let mut to = |access, field, value| list.push(access, start + field, value);
        to(Write8, field::STATUS, 0);
        to(Await8, field::STATUS, 0);
        let mut said = 0;
        let mut says = |bits: u8| {
            said |= bits;
            u32::from(said)
        };
        to(Write8, field::STATUS, says(status::ACKNOWLEDGE));
        to(Write8, field::STATUS, says(status::DRIVER));
        for half in 0..2 {
            to(Write32, field::DRIVER_FEATURE_SELECT, half);
            to(
                Write32,
                field::DRIVER_FEATURE,
                (features >> (32 * half)) as u32,
            );
        }
        let settled = says(status::FEATURES_OK);
        to(Write8, field::STATUS, settled);
        to(Await8, field::STATUS, settled);
        for (queue, rings) in &queues {
            let (its_bar, _, index) = queue.notified()?;
            if its_bar != bar || queue.size() < SIZE {
                return None;
            }
            to(Write16, field::QUEUE_SELECT, index.into());
            to(Write16, field::QUEUE_SIZE, SIZE.into());
            let fields = [
                field::QUEUE_DESCRIPTORS,
                field::QUEUE_DRIVER,
                field::QUEUE_DEVICE,
            ];
            for (field, address) in fields.into_iter().zip(rings) {
                to(Write32, field, *address as u32);
                to(Write32, field + 4, (address >> 32) as u32);
            }
            to(Write16, field::QUEUE_ENABLE, 1);
        }
        to(Write8, field::STATUS, says(status::DRIVER_OK));
        for (queue, _) in &queues {
            let (_, place, index) = queue.notified()?;
            list.push(Write16, place, index.into());
        }
        (list.count <= MOST).then_some(list)
    }
}
