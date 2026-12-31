// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The way to the device: commands in batches, and the pointer's commands one
//! at a time.
//!
//! **A batch is a whole.** [`Link::send`] gives the device all of it at once,
//! and returns when each command has its answer. Then nothing of it is under
//! way any more, whether it went well or not. A device that leaves one
//! unanswered for [`ANSWER_MS`] has failed, and only a reset helps.
//!
//! **Nothing of an earlier batch counts.** Each command has a fence of its own,
//! a number that no other one ever has, not after a reset either, and the
//! answer must have it too.

use core::fmt;

use aspis_driver::device::watch;
use aspis_driver::virtio::Shape;
use aspis_driver::{Device, Held};
use aspis_virtio::restart::Restart;
use aspis_virtio::transport::RESET_MS;
use aspis_virtio::{Broken, Fault, Features, Queue, Refused, Segment, Shared};

use crate::modes::Mode;
use crate::panic;
use crate::wire::{self, Command, Cursor, EDID, ENTRIES, ENTRY, HEADER, Wrong, feature};

const PAGE: usize = 4096;

/// The queues.
const CONTROL: usize = 0;
const CURSOR: usize = 1;

/// Most commands of a batch: each needs two entries of a queue of 64, and one
/// may have a list.
pub const BATCH: usize = 24;
/// A command's room, and an answer's.
const ROOM: usize = 64;
/// Where the commands are, and the answers.
const COMMANDS: usize = 2 * PAGE;
const ANSWERS: usize = COMMANDS + BATCH * ROOM;
const _: () = assert!(BATCH * ROOM * 2 <= PAGE);
/// The answer with the EDID, and the pointer's command.
const EDID_AT: usize = 3 * PAGE;
const CURSOR_AT: usize = EDID_AT + 2048;
const _: () = assert!(wire::EDID_ANSWER <= 2048);
/// The list of [`Command::Attach`], from page 4 on.
const LIST: usize = 4 * PAGE;
const LIST_PAGES: usize = (ENTRIES * ENTRY).div_ceil(PAGE);
/// A page that holds zeros for good.
const ZEROS: usize = LIST + LIST_PAGES * PAGE;
/// The pictures of the pointer.
const IMAGES: usize = ZEROS + PAGE;
const IMAGE_PAGES: usize = IMAGE / PAGE;
/// The octets of a picture of the pointer: the device takes no other size than
/// 64 by 64 pixels.
pub const IMAGE: usize = 64 * 64 * 4;
/// How many of them there are.
pub const PICTURES: usize = 2;

/// What is left for a panic ([`crate::panic`]).
const PANIC: usize = IMAGES + PICTURES * IMAGE;

/// All that the driver and the device share, but for the clients' buffers.
pub const PAGES: u64 = (PANIC / PAGE + 1) as u64;

/// What the driver wants of its device. It asks for no interrupt when the
/// displays change: an emulator's change whenever a person drags the window's
/// corner, and the driver never follows.
pub const SHAPE: Shape<2> = Shape {
    parts: &[PAGES],
    rings: [0, PAGE],
    counts_reads: [false, false],
    features: Features {
        needed: 0,
        wanted: feature::EDID,
    },
    configuration: false,
};

/// How long the device may take over a batch, or over a command of the
/// pointer's.
pub const ANSWER_MS: u64 = 5_000;
/// How long it may take over all batches of one call ([`Link::begins`]).
pub const CALL_MS: u64 = 10_000;
/// The longest that a call takes: then the device is reset, and tells that it
/// has no pointer.
pub const LONGEST_MS: u64 = CALL_MS + RESET_MS + ANSWER_MS;

/// Why only a reset helps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    Fault(Fault),
    Broken(Broken),
    Refused(Refused),
    /// It didn't answer in time.
    Late,
    /// It answered, but didn't do what it was told.
    Wrong(Wrong),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Fault(e) => e.fmt(f),
            Failed::Broken(e) => e.fmt(f),
            Failed::Refused(e) => e.fmt(f),
            Failed::Late => f.write_str("it didn't answer in time"),
            Failed::Wrong(e) => e.fmt(f),
        }
    }
}

impl From<Fault> for Failed {
    fn from(e: Fault) -> Failed {
        Failed::Fault(e)
    }
}

impl From<Broken> for Failed {
    fn from(e: Broken) -> Failed {
        Failed::Broken(e)
    }
}

impl From<Refused> for Failed {
    fn from(e: Refused) -> Failed {
        Failed::Refused(e)
    }
}

/// The commands of a batch.
#[derive(Clone, Copy, Debug)]
pub struct Batch {
    all: [Command; BATCH],
    count: usize,
}

impl Default for Batch {
    fn default() -> Batch {
        Batch {
            all: [Command::Edid; BATCH],
            count: 0,
        }
    }
}

impl Batch {
    /// One more. What there is no room for is left out, and
    /// [`Link::send`] then refuses the whole batch.
    pub fn push(&mut self, command: Command) {
        if let Some(to) = self.all.get_mut(self.count) {
            *to = command;
        }
        self.count += 1;
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

impl<const N: usize> From<[Command; N]> for Batch {
    fn from(all: [Command; N]) -> Batch {
        let mut batch = Batch::default();
        all.into_iter().for_each(|c| batch.push(c));
        batch
    }
}

/// The driver's end.
#[derive(Debug)]
pub struct Link<D> {
    device: D,
    /// The last fence.
    fence: u64,
    /// How many entries the list has.
    listed: usize,
    /// Since when the device has the pointer's last command.
    cursor: Option<u64>,
    /// When the call that runs must be over.
    until: u64,
}

fn queue(queues: &mut [Queue; 2], which: usize) -> &mut Queue {
    let [control, cursor] = queues;
    if which == CONTROL { control } else { cursor }
}

/// Where picture `n` of the pointer lies.
const fn image(n: usize) -> usize {
    IMAGES + n % PICTURES * IMAGE
}

impl<D: Device<2>> Link<D> {
    /// The device does nothing before [`Link::reset`].
    pub fn new(device: D) -> Link<D> {
        Link {
            device,
            fence: 0,
            listed: 0,
            cursor: None,
            until: 0,
        }
    }

    /// A call begins, or a new start of the device: it may take [`CALL_MS`].
    pub fn begins(&mut self) {
        self.until = self.device.now_ms().saturating_add(CALL_MS);
    }

    /// How long the device may take over something that it has since `start`.
    fn most(&self, start: u64) -> u64 {
        ANSWER_MS.min(self.until.saturating_sub(start))
    }

    /// Resets the device, and lets it work. It has no picture then. It keeps
    /// the pointer, though: QEMU's shows it on.
    pub fn reset(&mut self) -> Result<(), Fault> {
        self.cursor = None;
        self.listed = 0;
        self.device.settle()?;
        self.begins();
        self.device.run()
    }

    pub fn device(&mut self) -> &mut D {
        &mut self.device
    }

    pub fn now(&mut self) -> u64 {
        self.device.now_ms()
    }

    /// How many screens the device can have.
    pub fn screens(&mut self) -> Result<u32, Fault> {
        let transport = self.device.held().transport;
        transport.configuration(|c| c.read32(wire::field::NUM_SCANOUTS))
    }

    /// Whether [`Link::edid`] can be asked.
    pub fn has_edid(&mut self) -> bool {
        self.device.held().transport.features() & feature::EDID != 0
    }

    /// The EDID of the first screen, and how many octets of it the device says
    /// that there are.
    pub fn edid(&mut self) -> Result<([u8; EDID], usize), Failed> {
        self.send(&Batch::from([Command::Edid]))?;
        let memory = self.device.held().memory;
        let mut all = [0; EDID];
        let said = memory.load32(EDID_AT + HEADER);
        memory.copy_out(EDID_AT + HEADER + 8, &mut all);
        Ok((all, usize::try_from(said).unwrap_or(EDID).min(EDID)))
    }

    /// Begins the list for the next [`Command::Attach`].
    pub fn clear_list(&mut self) {
        self.listed = 0;
    }

    /// Adds an entry to it. Whether there was room.
    pub fn list(&mut self, address: u64, octets: u32) -> bool {
        let n = self.listed;
        if n >= ENTRIES || octets == 0 {
            return false;
        }
        let memory = self.device.held().memory;
        memory.copy_in(LIST + n * ENTRY, &wire::entry(address, octets));
        self.listed = n + 1;
        true
    }

    /// How many entries it has.
    pub fn listed(&self) -> u32 {
        self.listed as u32
    }

    /// Makes the list for so many octets of zeros, which all lie in one page.
    pub fn list_zeros(&mut self, octets: u64) -> bool {
        const PART: u64 = PAGE as u64;
        let address = self.device.held().memory.address(ZEROS);
        self.clear_list();
        let mut parts = (0..octets).step_by(PAGE);
        parts.all(|from| self.list(address, (octets - from).min(PART) as u32))
    }

    /// Makes the list for picture `n` of the pointer.
    pub fn list_image(&mut self, n: usize) -> bool {
        self.clear_list();
        (0..IMAGE_PAGES).all(|page| {
            let memory = self.device.held().memory;
            let address = memory.address(image(n) + page * PAGE);
            self.list(address, PAGE as u32)
        })
    }

    /// Adds an entry to the list of where the framebuffer is that a panic's report
    /// is drawn on. Whether there was room.
    pub fn list_for_panic(&mut self, n: usize, address: u64, octets: u32) -> bool {
        let memory = self.device.held().memory;
        panic::list(memory, PANIC, n, (address, octets))
    }

    /// Leaves what shows that framebuffer after a panic, with so many entries in
    /// its list. Returns the accesses that have the device do it, if the kernel
    /// can make them.
    pub fn leave_for_panic(&mut self, mode: Mode, entries: usize) -> Option<Restart> {
        let held = self.device.held();
        let [control, cursor] = held.queues;
        let [first, second] = panic::rings(held.memory.address(PANIC));
        let restart = held
            .transport
            .restart([(control, first), (cursor, second)])?;
        panic::write(held.memory, PANIC, mode, entries);
        Some(restart)
    }

    /// Writes picture `n` of the pointer: `pixels` in rows of `width`, in the
    /// top left corner, and nothing around them.
    pub fn draw_image(&mut self, n: usize, pixels: &[u8], width: u32) {
        const ROW: usize = 64 * 4;
        let mut rows = pixels.chunks(width.max(1) as usize * 4);
        for y in 0..64 {
            let mut row = [0; ROW];
            if let Some(from) = rows.next() {
                for (to, from) in row.iter_mut().zip(from) {
                    *to = *from;
                }
            }
            let memory = self.device.held().memory;
            memory.copy_in(image(n) + y * ROW, &row);
        }
    }

    /// Has the device do all of a batch, in its order.
    pub fn send(&mut self, batch: &Batch) -> Result<(), Failed> {
        let Some(commands) = batch.all.get(..batch.count) else {
            return Err(Failed::Refused(Refused::Full));
        };
        let first = self.fence + 1;
        self.fence += commands.len() as u64;
        let listed = self.listed;
        let start = self.device.now_ms();
        let Held {
            transport,
            memory,
            queues,
        } = self.device.held();
        let control = queue(queues, CONTROL);
        for (n, command) in commands.iter().enumerate() {
            let octets = command.octets(first + n as u64);
            let (at, answer) = (COMMANDS + n * ROOM, answer_at(command, n));
            memory.copy_in(at, octets.as_slice());
            memory.copy_in(answer, &[0; HEADER]);
            // The command, the pages of the list, and the answer.
            let mut segments = [Segment::readable(0, 0); LIST_PAGES + 2];
            let mut count = 0;
            let mut push = |s| {
                if let Some(to) = segments.get_mut(count) {
                    *to = s;
                    count += 1;
                }
            };
            push(Segment::readable(at, octets.as_slice().len() as u32));
            if let Command::Attach { .. } = command {
                let whole = listed * ENTRY;
                for from in (0..whole).step_by(PAGE) {
                    let part = (whole - from).min(PAGE) as u32;
                    push(Segment::readable(LIST + from, part));
                }
            }
            push(Segment::writable(answer, command.answer() as u32));
            let segments = segments.get(..count).unwrap_or_default();
            control.submit(memory, segments, n as u32)?;
        }
        transport.notify(memory, control)?;

        let mut octets = [0; BATCH];
        let mut left = commands.len();
        let most = self.most(start);
        let done = watch(&mut self.device, start, most, |device| {
            let held = device.held();
            let done = queue(held.queues, CONTROL).poll(held.memory)?;
            for c in done.as_slice() {
                if let Some(to) = octets.get_mut(c.tag as usize) {
                    *to = c.octets as usize;
                    left = left.saturating_sub(1);
                }
            }
            if left == 0 {
                return Ok(Some(()));
            }
            if held.transport.needs_reset() {
                return Err(Failed::Fault(Fault::NeedsReset));
            }
            Ok(None)
        })?;
        done.ok_or(Failed::Late)?;

        for (n, (command, octets)) in commands.iter().zip(octets).enumerate() {
            let mut header = [0; HEADER];
            let memory = self.device.held().memory;
            memory.copy_out(answer_at(command, n), &mut header);
            wire::read(&header, octets, command, first + n as u64).map_err(Failed::Wrong)?;
        }
        Ok(())
    }

    /// Whether the device still has a command of the pointer's. It takes back
    /// one that is done.
    pub fn points(&mut self) -> Result<bool, Failed> {
        let Some(since) = self.cursor else {
            return Ok(false);
        };
        let now = self.device.now_ms();
        let held = self.device.held();
        let done = queue(held.queues, CURSOR).poll(held.memory)?;
        if !done.is_empty() {
            self.cursor = None;
            return Ok(false);
        }
        if held.transport.needs_reset() {
            return Err(Failed::Fault(Fault::NeedsReset));
        }
        if now.saturating_sub(since) >= ANSWER_MS {
            return Err(Failed::Late);
        }
        Ok(true)
    }

    /// When a command of the pointer's is late, in milliseconds.
    pub fn due(&self) -> Option<u64> {
        self.cursor.map(|since| since.saturating_add(ANSWER_MS))
    }

    /// Gives the device a command of the pointer's. There must be none under
    /// way ([`Link::points`]).
    pub fn point(&mut self, cursor: &Cursor) -> Result<(), Failed> {
        let now = self.device.now_ms();
        let held = self.device.held();
        let octets = cursor.octets();
        held.memory.copy_in(CURSOR_AT, octets.as_slice());
        let command = Segment::readable(CURSOR_AT, octets.as_slice().len() as u32);
        let queue = queue(held.queues, CURSOR);
        queue.submit(held.memory, &[command], 0)?;
        held.transport.notify(held.memory, queue)?;
        self.cursor = Some(now);
        Ok(())
    }

    /// Waits until the device has none of the pointer's commands.
    pub fn pointed(&mut self) -> Result<(), Failed> {
        let Some(since) = self.cursor else {
            return Ok(());
        };
        let most = self.most(since);
        let done = watch(&mut self.device, since, most, |device| {
            let held = device.held();
            let done = queue(held.queues, CURSOR).poll(held.memory)?;
            if !done.is_empty() {
                return Ok(Some(()));
            }
            if held.transport.needs_reset() {
                return Err(Failed::Fault(Fault::NeedsReset));
            }
            Ok(None)
        })?;
        done.ok_or(Failed::Late)?;
        self.cursor = None;
        Ok(())
    }
}

fn answer_at(command: &Command, n: usize) -> usize {
    match command {
        Command::Edid => EDID_AT,
        _ => ANSWERS + n * ROOM,
    }
}
