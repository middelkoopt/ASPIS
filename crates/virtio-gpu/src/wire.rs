// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands and the answers of a virtio-gpu device, as they lie in memory
//! (VIRTIO 1.4, "GPU Device", section 5.7): little-endian, each of one exact
//! size.
//!
//! **An answer is not trusted.** The queue says how many octets the device
//! wrote, and [`read`] takes one only with the header, the fence and the size
//! that its command asks for. What it says inside is a number that somebody
//! else checks ([`crate::modes`]).

use crate::damage::Rect;

/// The features of the device's kind.
pub mod feature {
    /// It has the EDID (extended display identification data) of its screens.
    pub const EDID: u64 = 1 << 1;
}

/// The fields of the device's configuration that the driver reads, each of 4
/// octets.
pub mod field {
    /// How many screens it can have.
    pub const NUM_SCANOUTS: u32 = 8;
}

/// The header of each command and of each answer.
pub const HEADER: usize = 24;
/// The longest command, but for the list after [`Command::Attach`].
pub const LONGEST: usize = 56;
/// The answer to [`Command::Edid`]: the header, a size, four octets of nothing,
/// and the EDID.
pub const EDID_ANSWER: usize = HEADER + 8 + EDID;
/// Most octets of an EDID.
pub const EDID: usize = 1024;
/// An entry of the list after [`Command::Attach`].
pub const ENTRY: usize = 16;

/// The header's flag: the answer comes once the command's work is done, and has
/// the command's fence.
const FENCE: u32 = 1;

/// The types of answers.
const OK_NO_DATA: u32 = 0x1100;
const OK_EDID: u32 = 0x1104;
const ERR_UNSPECIFIED: u32 = 0x1200;
const ERR_OUT_OF_MEMORY: u32 = 0x1201;

/// Most entries of a list: a page each for the largest picture there is.
pub const ENTRIES: usize = 2304;

/// How a pixel's four octets lie in memory, lowest address first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Format {
    /// Blue, green, red, alpha.
    Bgra = 1,
    /// Blue, green, red, and one that isn't shown.
    Bgrx = 2,
}

/// The number of a resource: a picture that the device keeps. Never 0, which
/// stands for none.
pub type Resource = u32;

/// The one scan-out that the driver uses.
const SCANOUT: u32 = 0;

/// A command of the control queue. All that name a rectangle mean one in the
/// resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// The EDID of the first scan-out's screen.
    Edid,
    /// Makes a picture of this size.
    Create {
        resource: Resource,
        format: Format,
        width: u32,
        height: u32,
    },
    /// Destroys it.
    Unref(Resource),
    /// Says where the picture's pixels lie in memory. So many entries follow
    /// ([`entry`]).
    Attach { resource: Resource, entries: u32 },
    /// The device forgets that memory.
    Detach(Resource),
    /// Copies a rectangle of the memory to the picture. The first pixel lies
    /// `offset` octets from the memory's start, and a row is as long there as
    /// the picture's.
    Transfer {
        resource: Resource,
        rect: Rect,
        offset: u64,
    },
    /// Shows this part of the picture on the screen. With 0 there is no
    /// picture any more.
    SetScanout { resource: Resource, rect: Rect },
    /// The screen takes over what changed in the picture there.
    Flush { resource: Resource, rect: Rect },
}

/// A command of the pointer's queue. The device answers it with nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// Whether the image changes too, or only the place.
    pub image: bool,
    /// Where the image's top left corner is, in two's complement.
    pub x: u32,
    pub y: u32,
    /// The image. With 0 there is no pointer.
    pub resource: Resource,
    pub hot: (u32, u32),
}

/// A command's octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Octets {
    all: [u8; LONGEST],
    count: usize,
}

impl Octets {
    fn new(kind: u32, fence: Option<u64>) -> Octets {
        let mut o = Octets {
            all: [0; LONGEST],
            count: 0,
        };
        o.word(kind);
        o.word(if fence.is_some() { FENCE } else { 0 });
        o.long(fence.unwrap_or(0));
        // The context, the ring, and three octets of nothing.
        o.long(0);
        o
    }

    fn put(&mut self, octets: &[u8]) {
        let end = self.count + octets.len();
        if let Some(to) = self.all.get_mut(self.count..end) {
            to.copy_from_slice(octets);
            self.count = end;
        }
    }

    fn word(&mut self, value: u32) {
        self.put(&value.to_le_bytes());
    }

    fn long(&mut self, value: u64) {
        self.put(&value.to_le_bytes());
    }

    fn rect(&mut self, r: &Rect) {
        for n in [r.x, r.y, r.width, r.height] {
            self.word(n);
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        self.all.get(..self.count).unwrap_or_default()
    }
}

impl Command {
    /// Its octets. The answer must have the same fence.
    pub fn octets(&self, fence: u64) -> Octets {
        let kind = match self {
            Command::Create { .. } => 0x0101,
            Command::Unref(_) => 0x0102,
            Command::SetScanout { .. } => 0x0103,
            Command::Flush { .. } => 0x0104,
            Command::Transfer { .. } => 0x0105,
            Command::Attach { .. } => 0x0106,
            Command::Detach(_) => 0x0107,
            Command::Edid => 0x010a,
        };
        let mut o = Octets::new(kind, Some(fence));
        match *self {
            Command::Edid => {
                o.word(SCANOUT);
                o.word(0);
            }
            Command::Create {
                resource,
                format,
                width,
                height,
            } => {
                for n in [resource, format as u32, width, height] {
                    o.word(n);
                }
            }
            Command::Unref(resource) | Command::Detach(resource) => {
                o.word(resource);
                o.word(0);
            }
            Command::Attach { resource, entries } => {
                o.word(resource);
                o.word(entries);
            }
            Command::Transfer {
                resource,
                rect,
                offset,
            } => {
                o.rect(&rect);
                o.long(offset);
                o.word(resource);
                o.word(0);
            }
            Command::SetScanout { resource, rect } => {
                o.rect(&rect);
                o.word(SCANOUT);
                o.word(resource);
            }
            Command::Flush { resource, rect } => {
                o.rect(&rect);
                o.word(resource);
                o.word(0);
            }
        }
        o
    }

    /// How many octets the device writes to answer it, if all goes well.
    pub fn answer(&self) -> usize {
        match self {
            Command::Edid => EDID_ANSWER,
            _ => HEADER,
        }
    }
}

impl Cursor {
    /// No pointer.
    pub const NONE: Cursor = Cursor {
        image: false,
        x: 0,
        y: 0,
        resource: 0,
        hot: (0, 0),
    };

    pub fn octets(&self) -> Octets {
        let mut o = Octets::new(if self.image { 0x0300 } else { 0x0301 }, None);
        let (hot_x, hot_y) = self.hot;
        let place = [SCANOUT, self.x, self.y, 0];
        for n in place.into_iter().chain([self.resource, hot_x, hot_y, 0]) {
            o.word(n);
        }
        o
    }
}

/// An entry of the list after [`Command::Attach`]: where the device finds so
/// many octets of the picture's memory.
pub fn entry(address: u64, octets: u32) -> [u8; ENTRY] {
    let mut all = [0; ENTRY];
    let (to, length) = all.split_at_mut(8);
    to.copy_from_slice(&address.to_le_bytes());
    for (to, from) in length.iter_mut().zip(octets.to_le_bytes()) {
        *to = from;
    }
    all
}

/// What is wrong with an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// The device has no memory for it.
    OutOfMemory,
    /// The device says that it failed, with this type.
    Error(u32),
    /// It is no answer to this command: too short, too long, or with another
    /// type or fence.
    Nonsense,
}

impl core::fmt::Display for Wrong {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Wrong::OutOfMemory => f.write_str("the device is out of memory"),
            Wrong::Error(n) => write!(f, "the device answers with error {n:#x}"),
            Wrong::Nonsense => f.write_str("the device's answer makes no sense"),
        }
    }
}

/// Whether `header` begins the answer to `command`, of which the device wrote
/// `octets` octets, and says that all went well.
pub fn read(
    header: &[u8; HEADER],
    octets: usize,
    command: &Command,
    fence: u64,
) -> Result<(), Wrong> {
    let word = |at: usize| {
        let mut four = [0; 4];
        for (to, from) in four.iter_mut().zip(header.iter().skip(at)) {
            *to = *from;
        }
        u32::from_le_bytes(four)
    };
    let theirs = u64::from(word(8)) | u64::from(word(12)) << 32;
    if octets < HEADER || word(4) & FENCE == 0 || theirs != fence {
        return Err(Wrong::Nonsense);
    }
    let wanted = match command {
        Command::Edid => OK_EDID,
        _ => OK_NO_DATA,
    };
    match word(0) {
        kind if kind == wanted && octets == command.answer() => Ok(()),
        ERR_OUT_OF_MEMORY => Err(Wrong::OutOfMemory),
        kind @ ERR_UNSPECIFIED..=0x12ff => Err(Wrong::Error(kind)),
        _ => Err(Wrong::Nonsense),
    }
}
