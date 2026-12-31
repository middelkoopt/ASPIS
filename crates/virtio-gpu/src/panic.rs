// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver leaves for a panic: the kernel draws its report on the
//! framebuffer that the firmware set up, which this device doesn't show, and then
//! makes the register accesses that a driver gave it
//! (`aspis.kernel.boot_framebuffer`'s `on_panic`).
//!
//! They reset the device, and with that whatever it was doing, and start it
//! ([`aspis_virtio::restart`]) with two queues of 16 entries that lie ready in one
//! page. In them are the commands that show the framebuffer, and one that takes
//! the pointer away. Nobody reads the answers.
//!
//! **The page is written once for each start of the device,** by [`write()`], and
//! nothing touches it after that. While it is being written, and before that, its
//! queues are empty, so a panic at such a moment only makes the screen dark.

use aspis_virtio::Shared;
use aspis_virtio::restart::{Rings, SIZE};

use crate::damage::Rect;
use crate::modes::Mode;
use crate::wire::{Command, Cursor, ENTRY, Format, HEADER};

/// The page's parts. Each queue has its descriptors, its available ring and its
/// used ring.
const CONTROL: [usize; 3] = [0, 0x100, 0x140];
const CURSOR: [usize; 3] = [0x200, 0x300, 0x340];
/// A command's room, and an answer's.
const ROOM: usize = 0x40;
const COMMANDS: usize = 0x400;
const ANSWERS: usize = 0x600;
const POINTER: usize = 0x7c0;
/// The list of where the framebuffer is.
const LIST: usize = 0x800;
/// Most entries of it.
pub const ENTRIES: usize = (4096 - LIST) / ENTRY;

/// The picture that shows the framebuffer. After its reset the device has no
/// other one.
const PICTURE: u32 = 1;

/// A descriptor's flags: another one follows; the device writes there.
const NEXT: u16 = 1;
const WRITE: u16 = 2;
/// The available ring's: no interrupt.
const NO_INTERRUPT: u16 = 1;

/// Where the device finds the queues of a page that it finds at `page`: the
/// control queue's rings, and the pointer's.
pub fn rings(page: u64) -> [Rings; 2] {
    [CONTROL, CURSOR].map(|parts| parts.map(|at| page + at as u64))
}

/// A queue whose requests are being written.
struct Ready {
    parts: [usize; 3],
    page: usize,
    /// Descriptors and requests so far.
    count: u16,
    requests: u16,
}

impl Ready {
    /// A request of these pieces, each a place in the page, its octets, and
    /// whether the device writes there.
    fn push<M: Shared>(&mut self, memory: &mut M, pieces: &[(usize, usize, bool)]) {
        let [descriptors, available, _] = self.parts;
        let first = self.count;
        for (n, &(at, octets, writes)) in pieces.iter().enumerate() {
            let is_last = n + 1 == pieces.len();
            let next = self.count + 1;
            let flags = if is_last { 0 } else { NEXT } | if writes { WRITE } else { 0 };
            let to = self.page + descriptors + 16 * usize::from(self.count);
            memory.store64(to, memory.address(self.page) + at as u64);
            memory.store32(to + 8, octets as u32);
            memory.store16(to + 12, flags);
            memory.store16(to + 14, if is_last { 0 } else { next });
            self.count = next;
        }
        let entry = available + 4 + 2 * usize::from(self.requests);
        memory.store16(self.page + entry, first);
        self.requests += 1;
    }

    /// Now the device finds them.
    fn done<M: Shared>(self, memory: &mut M) {
        let [_, available, _] = self.parts;
        memory.store16(self.page + available, NO_INTERRUPT);
        memory.publish();
        memory.store16(self.page + available + 2, self.requests);
        memory.publish();
    }
}

/// Adds entry `n` to the list of where the framebuffer is. Whether there was room.
pub fn list<M: Shared>(
    memory: &mut M,
    page: usize,
    n: usize,
    (address, octets): (u64, u32),
) -> bool {
    let is_room = n < ENTRIES;
    if is_room {
        let entry = crate::wire::entry(address, octets);
        memory.copy_in(page + LIST + n * ENTRY, &entry);
    }
    is_room
}

/// Writes the requests to the page at `page`, which has zeros in it but for the
/// list of so many entries. The framebuffer has this size, without a gap between
/// its rows.
pub fn write<M: Shared>(memory: &mut M, page: usize, mode: Mode, entries: usize) {
    let (resource, format) = (PICTURE, Format::Bgrx);
    let Mode { width, height } = mode;
    let rect = Rect {
        x: 0,
        y: 0,
        width,
        height,
    };
    let commands = [
        Command::Create {
            resource,
            format,
            width,
            height,
        },
        Command::Attach {
            resource,
            entries: entries as u32,
        },
        Command::Transfer {
            resource,
            rect,
            offset: 0,
        },
        Command::SetScanout { resource, rect },
        Command::Flush { resource, rect },
    ];
    let queue = |parts| Ready {
        parts,
        page,
        count: 0,
        requests: 0,
    };
    let mut control = queue(CONTROL);
    for (n, command) in commands.iter().enumerate() {
        let octets = command.octets(n as u64 + 1);
        let (at, answer) = (COMMANDS + n * ROOM, ANSWERS + n * ROOM);
        memory.copy_in(page + at, octets.as_slice());
        let says = (at, octets.as_slice().len(), false);
        let answer = (answer, HEADER, true);
        match command {
            Command::Attach { .. } => {
                let list = (LIST, entries * ENTRY, false);
                control.push(memory, &[says, list, answer]);
            }
            _ => control.push(memory, &[says, answer]),
        }
    }
    let mut cursor = queue(CURSOR);
    let octets = Cursor::NONE.octets();
    memory.copy_in(page + POINTER, octets.as_slice());
    cursor.push(memory, &[(POINTER, octets.as_slice().len(), false)]);
    cursor.done(memory);
    control.done(memory);
}

const _: () = {
    let size = SIZE as usize;
    // Each part ends before the next one. The used ring has 8 octets an entry.
    assert!(CONTROL[0] + 16 * size <= CONTROL[1] && CURSOR[0] + 16 * size <= CURSOR[1]);
    assert!(CONTROL[1] + 6 + 2 * size <= CONTROL[2] && CURSOR[1] + 6 + 2 * size <= CURSOR[2]);
    assert!(CONTROL[2] + 6 + 8 * size <= CURSOR[0] && CURSOR[2] + 6 + 8 * size <= COMMANDS);
    assert!(COMMANDS + 5 * ROOM <= ANSWERS && ANSWERS + 5 * ROOM <= POINTER);
    assert!(POINTER + ROOM <= LIST);
};
