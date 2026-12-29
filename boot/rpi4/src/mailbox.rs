// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The one thing the loader asks of the VideoCore's firmware: power for the controller of the USB-C port,
//! which has none when the loader starts, though the board may just have been loaded through it.
//!
//! A question is a message in memory whose address goes through a mailbox, and the firmware writes its
//! answer over it (Raspberry Pi's "Mailbox property interface"). `main.rs` has the mailbox's registers.

/// A message, which the mailbox needs on a multiple of 16 octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct Message(pub [u32; 8]);

/// The channel for messages of this kind, in the low four bits that the address leaves free.
const PROPERTIES: u32 = 8;
/// Where the VideoCore sees the first GiB of memory, past its caches.
const VIDEOCORE: u32 = 0xc000_0000;
const SET_POWER: u32 = 0x0002_8001;
const USB: u32 = 3;
/// On, and the answer comes once it is.
const ON_AND_WAIT: u32 = 3;
const ANSWERED: u32 = 0x8000_0000;

impl Message {
    /// Asks for the USB controller's power.
    pub const USB_POWER: Message = Message([
        32, // octets
        0,  // a question
        SET_POWER,
        8, // octets of what follows, for question and answer
        0,
        USB,
        ON_AND_WAIT,
        0, // no more questions
    ]);

    /// Whether this is the answer that the controller is there and has power.
    pub fn has_power(&self) -> bool {
        // The state: bit 0 is on, and bit 1 that there is no such device.
        let [_, ANSWERED, SET_POWER, _, _, USB, state, _] = self.0 else {
            return false;
        };
        state & 3 == 1
    }
}

/// What goes into the mailbox for a message at `at`, and comes out of it with the answer. `None` if the
/// VideoCore can't reach it there.
pub fn letter(at: u64) -> Option<u32> {
    let at = u32::try_from(at).ok()?;
    (at < 1 << 30 && at.is_multiple_of(16)).then_some(at | VIDEOCORE | PROPERTIES)
}
