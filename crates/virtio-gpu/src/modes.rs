// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sizes that the output may have.
//!
//! **They all come from one table,** [`TABLE`]. A device can only choose among
//! them, with its EDID (extended display identification data), so no number of
//! the device's ever becomes the size of a picture. The size that an emulator
//! prefers is that of a person's window, which changes all the time. So the
//! driver never follows it: whoever wants another mode asks for it.
//!
//! The EDID's reader takes blocks of 128 octets whose sum is right, looks for
//! the table's sizes in the places where the format has any, and leaves out
//! what it doesn't know (E-EDID 1.4; CTA-861 for the blocks that follow the
//! first).

/// A size in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
}

impl Mode {
    const fn new(width: u32, height: u32) -> Mode {
        Mode { width, height }
    }

    /// The octets of a picture of this size, with nothing between its rows.
    pub fn octets(&self) -> u64 {
        self.row() * u64::from(self.height)
    }

    /// The octets of a row.
    pub fn row(&self) -> u64 {
        u64::from(self.width) * u64::from(aspis_display::PIXEL)
    }

    /// The size that `text` names, such as `1920x1080`, if it is one of the
    /// table's.
    pub fn named(text: &str) -> Option<Mode> {
        let (width, height) = text.split_once('x')?;
        let number = |s: &str| {
            let plain = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            if plain { s.parse().ok() } else { None }
        };
        Mode::of(number(width)?, number(height)?)
    }

    /// The table's mode of this size.
    pub fn of(width: u32, height: u32) -> Option<Mode> {
        let wanted = Mode { width, height };
        TABLE.into_iter().find(|m| *m == wanted)
    }
}

impl core::fmt::Display for Mode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

/// How many modes there are.
pub const MODES: usize = 8;

/// Every size that an output of this driver can have, the largest first.
pub const TABLE: [Mode; MODES] = [
    Mode::new(1920, 1200),
    Mode::new(1920, 1080),
    Mode::new(1680, 1050),
    Mode::new(1600, 900),
    Mode::new(1440, 900),
    Mode::new(1280, 1024),
    Mode::new(1280, 800),
    FALLBACK,
];

/// The size where nothing says another.
pub const FALLBACK: Mode = Mode::new(1024, 768);

/// Some of the table's modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Set([bool; MODES]);

impl Set {
    pub const NONE: Set = Set([false; MODES]);
    pub const ALL: Set = Set([true; MODES]);

    pub fn add(&mut self, width: u32, height: u32) {
        let wanted = Mode { width, height };
        for (has, mode) in self.0.iter_mut().zip(TABLE) {
            *has |= mode == wanted;
        }
    }

    pub fn has(&self, wanted: Mode) -> bool {
        self.iter().any(|m| m == wanted)
    }

    pub fn iter(&self) -> impl Iterator<Item = Mode> {
        TABLE
            .into_iter()
            .zip(self.0)
            .filter_map(|(m, has)| has.then_some(m))
    }
}

/// The octets of a block.
const BLOCK: usize = 128;
/// How the first block begins.
const MAGIC: [u8; 8] = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0];
/// Where the first block has its established timings, its standard ones, its
/// descriptors, and the number of blocks that follow.
const ESTABLISHED: usize = 35;
const STANDARD: core::ops::Range<usize> = 38..54;
const DESCRIPTORS: core::ops::Range<usize> = 54..126;
const DESCRIPTOR: usize = 18;
const FOLLOWING: usize = 126;

/// The table's modes that an EDID names. None if it is no EDID: then nobody
/// knows what the screen can do.
pub fn read(edid: &[u8]) -> Option<Set> {
    let mut blocks = edid.as_chunks::<BLOCK>().0.iter();
    let first = blocks
        .next()
        .filter(|b| b.starts_with(&MAGIC) && adds_up(*b))?;
    let mut set = Set::NONE;
    // Bits 3 to 1 of the second octet are 1024x768, and bit 0 1280x1024.
    let established = octet(first, ESTABLISHED + 1);
    if established & 0b1110 != 0 {
        set.add(1024, 768);
    }
    if established & 1 != 0 {
        set.add(1280, 1024);
    }
    standard(first.get(STANDARD).unwrap_or_default(), &mut set);
    let descriptors = first.get(DESCRIPTORS).unwrap_or_default();
    for d in descriptors.as_chunks::<DESCRIPTOR>().0 {
        descriptor(d, &mut set);
    }
    let following = octet(first, FOLLOWING);
    for b in blocks.take(following.into()).filter(|b| adds_up(*b)) {
        // The only kind of block that is read: CTA-861's.
        if octet(b, 0) == 2 {
            extension(b, &mut set);
        }
    }
    Some(set)
}

fn octet(of: &[u8], at: usize) -> u8 {
    of.get(at).copied().unwrap_or(0)
}

/// Whether a block's octets add up to a multiple of 256.
fn adds_up(block: &[u8]) -> bool {
    block.iter().fold(0, |sum: u8, o| sum.wrapping_add(*o)) == 0
}

/// Standard timings, of two octets each: a width, and a ratio of the sides.
fn standard(all: &[u8], set: &mut Set) {
    for pair in all.as_chunks::<2>().0 {
        let width = (u32::from(octet(pair, 0)) + 31) * 8;
        let height = match octet(pair, 1) >> 6 {
            0 => width * 10 / 16,
            1 => width * 3 / 4,
            2 => width * 4 / 5,
            _ => width * 9 / 16,
        };
        set.add(width, height);
    }
}

/// A descriptor of 18 octets: a timing in full, or a list of others.
fn descriptor(d: &[u8], set: &mut Set) {
    if octet(d, 0) != 0 || octet(d, 1) != 0 {
        let part = |low: usize, high: usize| {
            u32::from(octet(d, low)) | u32::from(octet(d, high) & 0xf0) << 4
        };
        return set.add(part(2, 4), part(5, 7));
    }
    match octet(d, 3) {
        // Six more standard timings.
        0xfa => standard(d.get(5..17).unwrap_or_default(), set),
        // Established timings III: a bit for each size and rate.
        0xf7 => {
            for (at, bits, width, height) in [
                (6, 0b0000_0010, 1024, 768),
                (7, 0b0000_0011, 1280, 1024),
                (8, 0b0111_1000, 1440, 900),
                (9, 0b0111_1000, 1680, 1050),
                (10, 0b0000_0011, 1920, 1200),
                (11, 0b1100_0000, 1920, 1200),
            ] {
                if octet(d, at) & bits != 0 {
                    set.add(width, height);
                }
            }
        }
        _ => {}
    }
}

/// A block of CTA-861's: data blocks up to the place that its third octet
/// names, and then descriptors.
fn extension(b: &[u8], set: &mut Set) {
    let timings = usize::from(octet(b, 2)).min(BLOCK - 1);
    let mut data = b.get(4..timings).unwrap_or_default();
    while let [head, rest @ ..] = data {
        let count = usize::from(head & 0x1f).min(rest.len());
        let (codes, next) = rest.split_at(count);
        // The second kind lists the numbers of video formats, of which these
        // are 1920x1080 without interlacing.
        if head >> 5 == 2
            && codes
                .iter()
                .any(|c| matches!(c & 0x7f, 16 | 31..=34 | 63 | 64))
        {
            set.add(1920, 1080);
        }
        data = next;
    }
    if timings >= 4 {
        let all = b.get(timings..BLOCK - 1).unwrap_or_default();
        for d in all.as_chunks::<DESCRIPTOR>().0 {
            // Two octets of 0 end the list.
            if octet(d, 0) != 0 || octet(d, 1) != 0 {
                descriptor(d, set);
            }
        }
    }
}

/// The output's mode, and those that it can change to.
#[derive(Clone, Copy, Debug)]
pub struct Modes {
    offered: Set,
    current: Mode,
}

impl Modes {
    /// The first mode stays on offer, even if the screen doesn't name it.
    pub fn new(offered: Option<Set>, first: Mode) -> Modes {
        let mut offered = offered.unwrap_or(Set::ALL);
        offered.add(first.width, first.height);
        Modes {
            offered,
            current: first,
        }
    }

    pub fn current(&self) -> Mode {
        self.current
    }

    /// All of them, the current one first.
    pub fn all(&self) -> impl Iterator<Item = Mode> {
        let current = self.current;
        let others = move |m: &Mode| *m != current;
        core::iter::once(current).chain(self.offered.iter().filter(others))
    }

    /// The mode of this size, if it is on offer.
    pub fn find(&self, width: u32, height: u32) -> Option<Mode> {
        Mode::of(width, height).filter(|m| self.offered.has(*m))
    }

    pub(crate) fn change(&mut self, to: Mode) {
        self.current = to;
    }
}
