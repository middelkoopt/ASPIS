// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the service's files are mapped.

use aspis_authz::{
    limits::{LINKS, NODES, PAGE, PUBLIC, SEGMENT, UNIT, UNITS},
    log::Link,
    state,
    world::File,
};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Access, Area, Paged},
};
use aspis_tree::Node;
use idl_rt::kernel::Slot;

/// The most segments of the audit log that are mapped at once: the current
/// one, the next, an older one that somebody reads, and those that wait to be
/// closed.
pub const SEGMENTS_OPEN: usize = 6;
/// How many files can be mapped at once.
pub const PLACES: usize = 6 + SEGMENTS_OPEN;

/// The most octets that a file can grow to.
pub(crate) const fn longest(file: File) -> u64 {
    match file {
        File::State | File::Former => state::LEN,
        File::Nodes => NODES as u64 * Node::STORED_LEN as u64,
        File::Records => UNITS as u64 * UNIT as u64,
        File::Links => LINKS * Link::LEN as u64,
        File::Public => PUBLIC as u64,
        File::Segment(_) => SEGMENT as u64,
    }
}

const fn pages(octets: u64) -> u64 {
    octets.div_ceil(PAGE as u64)
}

pub(crate) const fn pages_of(file: File) -> u64 {
    pages(longest(file))
}

/// The places that a file can be mapped at.
pub(crate) fn places(file: File) -> core::ops::Range<usize> {
    let one = |n: usize| n..n + 1;
    match file {
        File::State => one(0),
        File::Former => one(1),
        File::Nodes => one(2),
        File::Records => one(3),
        File::Links => one(4),
        File::Public => one(5),
        File::Segment(_) => 6..PLACES,
    }
}

/// How many pages of addresses each place has.
pub const PAGES: [u64; PLACES] = {
    let mut all = [pages_of(File::Segment(0)); PLACES];
    all[0] = pages_of(File::State);
    all[1] = pages_of(File::Former);
    all[2] = pages_of(File::Nodes);
    all[3] = pages_of(File::Records);
    all[4] = pages_of(File::Links);
    all[5] = pages_of(File::Public);
    all
};

/// Addresses for the files. [`Mapped`] is the real one.
///
/// An access to a page that isn't in memory waits for the storage server for
/// at most `fetch` counts. **Then the thread faults, and the process ends with
/// it,** as it does when the storage server ends meanwhile.
pub trait Maps {
    /// A file that is mapped.
    type Window;

    /// Maps the first [`PAGES`] of a memory object at a place where nothing is
    /// mapped, to read and write. None if that can't be done.
    fn map(&mut self, place: usize, memory: CSlot, fetch: u64) -> Option<Self::Window>;

    /// Unmaps it. If the kernel doesn't, the place is never used again.
    fn unmap(&mut self, place: usize, window: Self::Window);

    /// Copies octets out of the file. False if they aren't in the window.
    fn read(&self, window: &Self::Window, at: u64, out: &mut [u8]) -> bool;

    /// Copies octets into it. False if they aren't in the window.
    fn write(&self, window: &Self::Window, at: u64, octets: &[u8]) -> bool;
}

/// A process's own addresses.
#[derive(Debug)]
pub struct Mapped {
    /// None while something is mapped there, and once an unmap has failed.
    areas: [Option<Area>; PLACES],
}

impl Mapped {
    /// `area` gives each place its [`PAGES`], which nothing else uses.
    pub fn new(mut area: impl FnMut(u64) -> Area) -> Mapped {
        Mapped {
            areas: PAGES.map(|pages| Some(area(pages))),
        }
    }
}

impl Maps for Mapped {
    type Window = Paged;

    fn map(&mut self, place: usize, memory: CSlot, fetch: u64) -> Option<Paged> {
        let free = self.areas.get_mut(place)?;
        let area = free.take()?;
        let memory = Memory::from(Slot(memory.address));
        match Paged::map_in(area, memory, 0, Access::ReadWrite, fetch) {
            Ok(window) => Some(window),
            Err((area, _)) => {
                *free = Some(area);
                None
            }
        }
    }

    fn unmap(&mut self, place: usize, window: Paged) {
        if let Some(free) = self.areas.get_mut(place) {
            *free = window.unmap().ok();
        }
    }

    fn read(&self, window: &Paged, at: u64, out: &mut [u8]) -> bool {
        window.read(at, out)
    }

    fn write(&self, window: &Paged, at: u64, octets: &[u8]) -> bool {
        window.write(at, octets)
    }
}
