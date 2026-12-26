// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ceremony's own disk: four areas of one form, with one reader and one
//! writer.
//!
//! An area begins with a header of 46 octets, which names the area and gives
//! its body's length and hash. The reader compares the length with the area
//! before it makes room for anything, and gives a body only if all of it is
//! right: the magic, the format, the length, the hash, zeros to the end of
//! the last sector, and the body's one encoding. **There is no partial
//! reading.** So nothing that a crash or another program left can pass for a
//! record.
//!
//! The root key's file is a type of the key service's, and only that service
//! reads it. Here it is octets.

use alloc::{vec, vec::Vec};
use core::fmt;

use aspis_crypto::{Zeroizing, hash::Sha3_256};
use aspis_interfaces::aspis::ceremony::record::v1::{
    MINOR,
    types::{self, FileKind},
};
use idl_rt::{
    view::{Array, Seq},
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Reader, Writer, decode_all},
};

/// The octets of a sector.
pub const SECTOR: usize = 512;
/// The octets of a header.
pub const HEADER: usize = 46;
/// The version of the areas' form.
pub const FORMAT: u16 = 1;

/// How many sectors [`digest`] reads and [`write`] writes at once, 16 KiB.
/// Each area has fewer, or a multiple of it.
const TOGETHER: u32 = 32;

/// The octets of the first sector that belong to the body.
const FIRST: usize = SECTOR - HEADER;

/// A part of the disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    /// What a person answered. A script writes it, and the ceremony only
    /// reads it.
    Answers,
    /// The root key's file, encrypted.
    RootFile,
    /// What opens the file, with the first administrator's code, encrypted to
    /// the person who founds the realm ([`crate::hand_over`]).
    HandOver,
    /// What the ceremony made. All of it is public.
    Results,
}

impl Area {
    /// Every area, in the disk's order.
    pub const ALL: [Area; 4] = [Area::Answers, Area::RootFile, Area::HandOver, Area::Results];

    /// Its first sector.
    pub const fn first(self) -> u32 {
        match self {
            Area::Answers => 0,
            Area::RootFile => 128,
            Area::HandOver => 136,
            Area::Results => 256,
        }
    }

    /// How many sectors it has.
    pub const fn sectors(self) -> u32 {
        match self {
            Area::Answers => 128,
            Area::RootFile | Area::HandOver => 8,
            Area::Results => 512,
        }
    }

    /// What its header begins with.
    pub const fn magic(self) -> &'static [u8; 8] {
        match self {
            Area::Answers => b"ASPISCEA",
            Area::RootFile => b"ASPISCEK",
            Area::HandOver => b"ASPISCEH",
            Area::Results => b"ASPISCER",
        }
    }

    /// The longest body that fits, in octets.
    pub const fn capacity(self) -> usize {
        self.sectors() as usize * SECTOR - HEADER
    }

    /// Whether `body` is one of this area's, in its one encoding.
    fn holds(self, body: &Body) -> bool {
        match self {
            Area::Answers => body.as_answers().is_some(),
            Area::RootFile => !body.octets().is_empty(),
            Area::HandOver => body.as_hand_over().is_some(),
            Area::Results => body.as_results().is_some(),
        }
    }
}

/// A disk, by whole sectors.
pub trait Disk {
    /// Why the disk failed.
    type Error;

    /// Fills `to`, a whole number of sectors, from sector `first` on.
    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), Self::Error>;

    /// Writes `from`, a whole number of sectors, from sector `first` on.
    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), Self::Error>;
}

/// Why an area can't be read or written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskError<E> {
    /// The disk failed.
    Disk(E),
    /// It isn't this area's header, and the area isn't empty.
    Magic,
    /// A form that this version doesn't know.
    Format(u16),
    /// The body is empty, or longer than the area.
    Length,
    /// The body isn't the one that the header is about.
    Hash,
    /// There is something after the body.
    Padding,
    /// The body isn't one of this area's records, or isn't in its one
    /// encoding.
    Body,
}

/// An area's body. It may hold a secret, so it clears itself, and prints
/// only its length.
pub struct Body(Zeroizing<Vec<u8>>);

impl Body {
    /// `length` zeros to write into. The buffer never grows, since a move
    /// would leave a copy.
    fn zeros(length: usize) -> Self {
        Self(Zeroizing::new(vec![0; length]))
    }

    /// The root key's file.
    pub fn of_file(file: &[u8]) -> Self {
        let mut body = Self::zeros(file.len());
        body.0.copy_from_slice(file);
        body
    }

    /// The answers, or None if one is out of its bounds.
    pub fn of_answers(answers: &types::Answers<'_>) -> Option<Self> {
        encode(|w| answers.encode(w, &EncodeCx::ANY)).map(Self)
    }

    /// The results, or None if one is out of its bounds.
    pub fn of_results(results: &types::Results<'_>) -> Option<Self> {
        encode(|w| results.encode(w, &EncodeCx::ANY)).map(Self)
    }

    /// What is handed over.
    pub fn of_hand_over(record: &types::HandOver<'_>) -> Option<Self> {
        encode(|w| record.encode(w, &EncodeCx::ANY)).map(Self)
    }

    /// The octets.
    pub fn octets(&self) -> &[u8] {
        &self.0
    }

    /// The answers, if it is their record.
    pub fn as_answers(&self) -> Option<types::Answers<'_>> {
        decode(&self.0, types::Answers::decode)
    }

    /// The results, if it is their record. Each file's kind must be known and
    /// come once, and the lengths must add up to the octets.
    pub fn as_results(&self) -> Option<types::Results<'_>> {
        let results = decode(&self.0, types::Results::decode)?;
        let mut seen = 0_u16;
        let mut rest = results.octets.len();
        for file in results.files.iter() {
            let kind = file.kind.0;
            let known = FileKind::ROOT_CERTIFICATE.0..=FileKind::HTTPS_CA_REQUEST.0;
            let bit = known.contains(&kind).then(|| 1 << kind)?;
            if seen & bit != 0 {
                return None;
            }
            seen |= bit;
            rest = rest.checked_sub(usize::try_from(file.length).ok()?)?;
        }
        (rest == 0).then_some(results)
    }

    /// What is handed over, if it is its record. Whether it opens is for
    /// [`crate::hand_over::open`] to say.
    pub fn as_hand_over(&self) -> Option<types::HandOver<'_>> {
        decode(&self.0, types::HandOver::decode)
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Body({} octets)", self.0.len())
    }
}

/// Reads an area. None if all of it is zeros.
pub fn read<D: Disk>(disk: &mut D, area: Area) -> Result<Option<Body>, DiskError<D::Error>> {
    let mut sector = Zeroizing::new([0; SECTOR]);
    disk.read(area.first(), &mut sector[..])
        .map_err(DiskError::Disk)?;
    if is_zero(&sector[..]) {
        return match digest(disk, area)? {
            None => Ok(None),
            Some(_) => Err(DiskError::Magic),
        };
    }
    let (head, rest) = sector.split_at_checked(HEADER).ok_or(DiskError::Magic)?;
    let head = decode(head, types::DiskHeader::decode).ok_or(DiskError::Magic)?;
    if !head.magic.iter().eq(area.magic().iter().copied()) {
        return Err(DiskError::Magic);
    }
    if head.format != FORMAT {
        return Err(DiskError::Format(head.format));
    }
    // Before anything is read or made by it.
    let length = usize::try_from(head.length).map_err(|_| DiskError::Length)?;
    if length == 0 || length > area.capacity() {
        return Err(DiskError::Length);
    }

    let mut body = Body::zeros(length);
    let (start, later) = parts(&mut body.0);
    let (from, padding) = rest
        .split_at_checked(start.len())
        .ok_or(DiskError::Length)?;
    start.copy_from_slice(from);
    if !is_zero(padding) {
        return Err(DiskError::Padding);
    }
    let hash = head.hash;
    let whole = later.len() - later.len() % SECTOR;
    let (whole, end) = later.split_at_mut_checked(whole).ok_or(DiskError::Length)?;
    if !whole.is_empty() {
        disk.read(area.first() + 1, whole)
            .map_err(DiskError::Disk)?;
    }
    // The hash is compared last, so it covers what was read.
    let mut last = Zeroizing::new([0; SECTOR]);
    if !end.is_empty() {
        // An area has at most 512 sectors.
        let number = area.first() + 1 + (whole.len() / SECTOR) as u32;
        disk.read(number, &mut last[..]).map_err(DiskError::Disk)?;
        let (from, padding) = last.split_at_checked(end.len()).ok_or(DiskError::Length)?;
        end.copy_from_slice(from);
        if !is_zero(padding) {
            return Err(DiskError::Padding);
        }
    }
    if !hash.iter().eq(sha3(body.octets())) {
        return Err(DiskError::Hash);
    }
    if !area.holds(&body) {
        return Err(DiskError::Body);
    }
    Ok(Some(body))
}

/// Writes an area, and refuses a body that [`read`] would refuse. The
/// header goes last. A crash before that leaves the old header, or none, and
/// `read` then refuses the area.
///
/// What is after the body's last sector stays as it is.
pub fn write<D: Disk>(disk: &mut D, area: Area, body: &Body) -> Result<(), DiskError<D::Error>> {
    if body.0.is_empty() || body.0.len() > area.capacity() {
        return Err(DiskError::Length);
    }
    if !area.holds(body) {
        return Err(DiskError::Body);
    }
    let (start, later) = body
        .0
        .split_at_checked(body.0.len().min(FIRST))
        .ok_or(DiskError::Length)?;
    let mut sector = Zeroizing::new([0; SECTOR]);
    let whole = later.len() - later.len() % SECTOR;
    let (whole, end) = later.split_at_checked(whole).ok_or(DiskError::Length)?;
    let mut number = area.first() + 1;
    for sectors in whole.chunks(TOGETHER as usize * SECTOR) {
        disk.write(number, sectors).map_err(DiskError::Disk)?;
        // At most `TOGETHER`.
        number += (sectors.len() / SECTOR) as u32;
    }
    if !end.is_empty() {
        fill(&mut sector, &[end]);
        disk.write(number, &sector[..]).map_err(DiskError::Disk)?;
    }
    let hash = sha3(body.octets());
    let head = types::DiskHeader {
        magic: Array(Seq::Slice(area.magic())),
        format: FORMAT,
        // The capacity is far below what a u32 holds.
        length: body.0.len() as u32,
        hash: Array(Seq::Slice(&hash)),
    };
    let head = encode(|w| head.encode(w, &EncodeCx::ANY)).ok_or(DiskError::Length)?;
    fill(&mut sector, &[&head, start]);
    disk.write(area.first(), &sector[..])
        .map_err(DiskError::Disk)
}

/// The SHA3-256 of all of an area's sectors, whatever they hold, or None if
/// they are zeros.
pub fn digest<D: Disk>(disk: &mut D, area: Area) -> Result<Option<[u8; 32]>, DiskError<D::Error>> {
    let mut hash = Sha3_256::new();
    let mut empty = true;
    let mut sectors = Zeroizing::new(vec![0; TOGETHER.min(area.sectors()) as usize * SECTOR]);
    for number in (area.first()..)
        .step_by(TOGETHER as usize)
        .take(area.sectors().div_ceil(TOGETHER) as usize)
    {
        disk.read(number, &mut sectors).map_err(DiskError::Disk)?;
        empty &= is_zero(&sectors);
        hash.update(&sectors);
    }
    Ok((!empty).then(|| hash.finalize()))
}

/// The part of a body in the first sector, and the rest.
fn parts(body: &mut [u8]) -> (&mut [u8], &mut [u8]) {
    let at = body.len().min(FIRST);
    // `at` is within the body, so this never falls back.
    body.split_at_mut_checked(at).unwrap_or_default()
}

/// Makes a sector of `parts`, one after another, and zeros after them.
fn fill(sector: &mut [u8; SECTOR], parts: &[&[u8]]) {
    let mut from = parts.iter().copied().flatten();
    for to in sector.iter_mut() {
        *to = from.next().copied().unwrap_or(0);
    }
}

fn is_zero(octets: &[u8]) -> bool {
    octets.iter().all(|octet| *octet == 0)
}

fn sha3(octets: &[u8]) -> [u8; 32] {
    aspis_crypto::hash::sha3_256(octets)
}

/// Decodes one whole value. Every type of the ceremony's records is closed,
/// so what decodes has the one encoding of its value.
pub(crate) fn decode<'a, T>(
    octets: &'a [u8],
    f: impl FnOnce(&mut Reader<'a>, &mut DecodeCx) -> Result<T, DecodeError>,
) -> Option<T> {
    decode_all(octets, &mut DecodeCx::new(MINOR, Mode::Strict, 0), f).ok()
}

/// What `f` writes, or None if a value is out of its bounds.
pub(crate) fn encode(
    f: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut measured = Writer::measure();
    f(&mut measured).ok()?;
    let mut out = Zeroizing::new(vec![0; measured.len()]);
    f(&mut Writer::new(&mut out)).ok()?;
    Some(out)
}
