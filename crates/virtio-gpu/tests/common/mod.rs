// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio-gpu device after QEMU 11.1.3's (`hw/display/virtio-gpu.c`), the
//! memory of some clients, and a script that runs the whole driver on both. The
//! tests of this crate use it, and the fuzz target `virtio-gpu-answers`.
//!
//! **What the device does as QEMU's:** it works through its queue in order.
//! Attaching memory turns I/O addresses into pointers once, so a later copy
//! still reads those pages, whoever has them by then. A screen without a
//! flush shows nothing new. A pointer's picture has 64 by 64 pixels, or it is
//! ignored. A reset forgets all pictures, and leaves the pointer on. A picture
//! needs its memory to be shown, though the device has a copy of its own, and
//! nothing that has none can be detached.
//!
//! **What is judged in every run,** with `assert!`:
//!
//! - what the screen shows is one whole frame at every moment, and never a page
//!   that isn't the client's any more;
//! - no memory is given back that the device can still read;
//! - a frame that was answered was counted;
//! - no call takes longer than [`LONGEST_MS`] of the device's time.
#![allow(dead_code)]

#[path = "../../../driver/tests/common/mod.rs"]
pub mod driver;
mod edid;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use aspis_display::{NotMapped, Owner, PixelFormat, Rect, Refusal, StillMapped};
use aspis_virtio::model::ADDRESS;
use aspis_virtio_gpu::link::{LONGEST_MS, SHAPE};
use aspis_virtio_gpu::modes::Mode;
use aspis_virtio_gpu::screen::{Ended, Outside, WINDOW};
use aspis_virtio_gpu::{Fail, Gpu};
use driver::{Back, Bus, Model, Request};
pub use edid::EDID;

pub const PAGE: usize = 4096;
/// Where the device has the window for the clients' buffers.
const BASE: u64 = 0x1_0040_0000;
/// And where the kernel's framebuffer is.
const KERNELS: u64 = 0x1_0020_0000;
/// Where scattered pages are, for a machine without an IOMMU.
const FRAMES: u64 = 0x4000_0000;

/// What a page has in it once it is somebody else's.
pub const FOREIGN: u32 = 0xdead_beef;

/// A small screen, which no table has: a frame of it is quick to look at. A row
/// isn't a whole number of pages.
pub const SMALL: Mode = Mode {
    width: 61,
    height: 45,
};

pub fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// A picture, row by row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Picture {
    pub fn new(width: u32, height: u32, color: u32) -> Picture {
        Picture {
            width,
            height,
            pixels: vec![color; width as usize * height as usize],
        }
    }

    pub fn of(mode: Mode, color: u32) -> Picture {
        Picture::new(mode.width, mode.height, color)
    }

    pub fn fill(&mut self, r: &Rect, mut color: impl FnMut(u32, u32) -> u32) {
        for y in r.y..r.y + r.height {
            for x in r.x..r.x + r.width {
                self.pixels[(y * self.width + x) as usize] = color(x, y);
            }
        }
    }
}

/// A client's memory.
#[derive(Clone, Debug)]
pub struct Memory {
    pub words: Vec<u32>,
    /// Its client took it away. The pages are somebody else's.
    pub gone: bool,
}

/// What lies outside the driver but for the device: memory, its mappings, and
/// the eventcounts.
#[derive(Debug, Default)]
pub struct World {
    pub memories: Vec<Memory>,
    /// By place: where it is in the window, which memory, how many pages.
    pub mappings: [Option<(u64, usize, u64)>; 4],
    /// Without an IOMMU each page lies where it lies.
    pub scattered: bool,
    /// The kernel's memory for mappings has run out.
    pub full: bool,
    pub presented: u64,
    /// The kernel's console, until somebody claims.
    pub console: Option<&'static str>,
    pub maps: u32,
    /// The framebuffer that the kernel draws on, until somebody claims: its size,
    /// and which memory it is.
    pub kernels: Option<(Mode, usize)>,
}

impl World {
    /// The memory page that the device finds at an address, if it is mapped.
    fn at(&self, address: u64) -> Option<(usize, usize)> {
        if self.scattered {
            let n = usize::try_from(address.checked_sub(FRAMES)?).ok()? / PAGE;
            let (memory, page) = (n / 4096, 4095 - n % 4096);
            let kernels = self.kernels.is_some_and(|(_, m)| m == memory);
            let there = kernels || self.mappings.iter().flatten().any(|m| m.1 == memory);
            return there.then_some((memory, page));
        }
        if let Some((mode, m)) = self.kernels
            && let Some(from) = address.checked_sub(KERNELS)
            && from < mode.octets()
        {
            return Some((m, from as usize / PAGE));
        }
        self.mappings.iter().flatten().find_map(|&(at, m, pages)| {
            let from = address.checked_sub(BASE + at)?;
            (from < pages * PAGE as u64).then_some((m, from as usize / PAGE))
        })
    }

    /// Takes a memory away from everybody, as its client does.
    pub fn revoke(&mut self, memory: usize) {
        self.memories[memory].gone = true;
        self.memories[memory].words.fill(FOREIGN);
        for m in &mut self.mappings {
            if m.is_some_and(|m| m.1 == memory) {
                *m = None;
            }
        }
    }
}

/// Where a page of a memory is without an IOMMU: far from its neighbors.
fn scattered(memory: usize, at: u64) -> u64 {
    let n = memory as u64 * 4096 + 4095 - at / PAGE as u64;
    FRAMES + n * PAGE as u64
}

/// The world as the driver has it.
pub struct Port(pub Rc<RefCell<World>>, pub Rc<RefCell<Vec<Given>>>);

/// What the device was given to read, by the resource.
#[derive(Clone, Debug)]
pub struct Given {
    pub resource: u32,
    /// Page by page: the memory and the page in it, or an address in the
    /// driver's own memory.
    pub pages: Vec<Page>,
    pub octets: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Client(usize, usize),
    Own(usize),
}

impl Outside for Port {
    type Memory = usize;
    type Console = &'static str;

    fn claim(&mut self) -> Option<&'static str> {
        self.0.borrow_mut().console.take()
    }

    fn kernels(&mut self) -> Option<Mode> {
        let w = self.0.borrow();
        w.kernels.filter(|_| w.console.is_some()).map(|(m, _)| m)
    }

    fn framebuffer(&mut self) -> Option<Mode> {
        self.0.borrow().kernels.map(|(m, _)| m)
    }

    fn find_kernels(&mut self, at: u64) -> Option<(u64, u64)> {
        let w = self.0.borrow();
        let (mode, memory) = w.kernels?;
        assert!(at < mode.octets());
        match w.scattered {
            true => Some((scattered(memory, at), PAGE as u64)),
            false => Some((KERNELS + at, mode.octets() - at)),
        }
    }

    fn pages(&mut self, memory: &usize) -> Option<u64> {
        let w = self.0.borrow();
        let m = &w.memories[*memory];
        (!m.gone).then_some((m.words.len() * 4 / PAGE) as u64)
    }

    fn map(&mut self, place: usize, at: u64, memory: usize, pages: u64) -> Result<(), NotMapped> {
        let mut w = self.0.borrow_mut();
        if w.full {
            return Err(NotMapped::NoMemory);
        }
        assert_eq!(w.mappings[place], None, "place {place} is taken");
        assert!(at.is_multiple_of(PAGE as u64) && at + pages * PAGE as u64 <= WINDOW);
        for (from, _, long) in w.mappings.iter().flatten() {
            let apart = from + long * PAGE as u64 <= at || at + pages * PAGE as u64 <= *from;
            assert!(apart, "two mappings meet");
        }
        w.mappings[place] = Some((at, memory, pages));
        w.maps += 1;
        Ok(())
    }

    fn unmap(&mut self, place: usize) -> Result<(), StillMapped> {
        let mut w = self.0.borrow_mut();
        let Some((_, memory, _)) = w.mappings[place].take() else {
            // Its client has ended it already.
            return Ok(());
        };
        for g in self.1.borrow().iter() {
            let its = |p: &Page| matches!(p, Page::Client(m, _) if *m == memory);
            // The same memory may be mapped twice.
            let twice = w.mappings.iter().flatten().any(|m| m.1 == memory);
            assert!(
                twice || !g.pages.iter().any(its),
                "memory {memory} is given back while resource {} reads it",
                g.resource
            );
        }
        Ok(())
    }

    fn is_mapped(&mut self, place: usize) -> bool {
        self.0.borrow().mappings[place].is_some()
    }

    fn find(&mut self, place: usize, at: u64) -> Option<(u64, u64)> {
        let w = self.0.borrow();
        let (from, memory, pages) = w.mappings[place]?;
        assert!(at.is_multiple_of(PAGE as u64) && at < pages * PAGE as u64);
        if w.scattered {
            return Some((scattered(memory, at), PAGE as u64));
        }
        Some((BASE + from + at, pages * PAGE as u64 - at))
    }

    fn presented(&mut self, frame: u64) {
        let mut w = self.0.borrow_mut();
        assert_eq!(frame, w.presented + 1);
        w.presented = frame;
    }
}

/// What goes wrong with a command, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    /// It isn't answered at all.
    Never,
    /// Only after so many milliseconds.
    Late(u64),
    /// Twice.
    Twice,
    /// Another one is, which isn't out.
    Other,
    /// The answer has so many octets.
    Length(u32),
    /// Or this type.
    Type(u32),
    /// Or another fence, or none.
    Fence(u64),
    NoFence,
}

/// What the device did, in the order in which it did it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    Edid,
    Create(u32, u32, u32),
    Unref(u32),
    SetScanout(u32),
    Flush(u32, (u32, u32, u32, u32)),
    Transfer(u32, (u32, u32, u32, u32)),
    Attach(u32, u32),
    Detach(u32),
    /// Whether it has an image, the place, the resource.
    Cursor(bool, (u32, u32), u32),
    Reset,
}

struct Resource {
    picture: Picture,
}

/// Something that happens while the device works, before a command.
type Hook = Box<dyn FnMut(&Did)>;

/// The device behind the queues.
pub struct Display {
    pub world: Rc<RefCell<World>>,
    pub given: Rc<RefCell<Vec<Given>>>,
    resources: BTreeMap<u32, Resource>,
    pub scanout: u32,
    /// What a window shows: it takes over what is flushed.
    pub window: Option<Picture>,
    /// The pointer: whether it is there, where, and its picture.
    pub on: bool,
    pub place: (u32, u32),
    pub image: Vec<u32>,
    pub edid: Vec<u8>,
    /// What the answer says that the EDID's length is.
    pub edid_says: Option<u32>,
    pub scanouts: u32,
    /// Most octets of all pictures together.
    pub most: u64,
    /// The number of the next command that goes wrong, counted from now, and
    /// how.
    pub lies: Vec<(u32, Lie)>,
    /// Whether one has gone wrong.
    lied: bool,
    held: Vec<(u64, Request, u32)>,
    pub did: Vec<Did>,
    pub before: Option<Hook>,
    /// The pointer's commands wait for so many milliseconds.
    pub slow: u64,
    /// And all others.
    pub slow_all: u64,
    /// What may be on the screen, if somebody looks: any of these.
    pub allowed: Option<Vec<Picture>>,
}

const OK: u32 = 0x1100;

fn word(from: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(from[at..at + 4].try_into().unwrap())
}

impl Display {
    /// What is on the screen now, whether it was flushed or not.
    pub fn live(&self) -> Option<Picture> {
        let r = self.resources.get(&self.scanout)?;
        Some(r.picture.clone())
    }

    pub fn resources(&self) -> usize {
        self.resources.len()
    }

    /// The octets of a page that the device was given.
    fn load(&self, bus: &Bus<'_>, page: Page) -> Vec<u32> {
        match page {
            Page::Client(memory, n) => {
                let w = self.world.borrow();
                w.memories[memory].words[n * PAGE / 4..(n + 1) * PAGE / 4].to_vec()
            }
            Page::Own(at) => {
                let octets = bus.load(at, PAGE);
                let words = octets.as_chunks::<4>().0.iter();
                words.map(|w| u32::from_le_bytes(*w)).collect()
            }
        }
    }

    /// What a command says, or the type of an error. All sizes are exact.
    fn read(&self, octets: &[u8]) -> Result<Did, u32> {
        let r = |at: usize| {
            (
                word(octets, at),
                word(octets, at + 4),
                word(octets, at + 8),
                word(octets, at + 12),
            )
        };
        let (kind, exact) = (word(octets, 0), octets.len());
        assert_eq!(&octets[16..24], &[0; 8], "the context");
        let did = match kind {
            0x010a if exact == 32 => Did::Edid,
            0x0101 if exact == 40 => {
                assert!(matches!(word(octets, 28), 1 | 2), "a format");
                Did::Create(word(octets, 24), word(octets, 32), word(octets, 36))
            }
            0x0102 if exact == 32 => Did::Unref(word(octets, 24)),
            0x0103 if exact == 48 => {
                assert_eq!(word(octets, 40), 0, "another screen");
                let n = word(octets, 44);
                if let Some(of) = self.resources.get(&n) {
                    let whole = (0, 0, of.picture.width, of.picture.height);
                    assert_eq!(r(24), whole);
                }
                Did::SetScanout(n)
            }
            0x0104 if exact == 48 => Did::Flush(word(octets, 40), r(24)),
            0x0105 if exact == 56 => {
                let (n, r) = (word(octets, 48), r(24));
                if let Some(of) = self.resources.get(&n) {
                    let offset =
                        4 * (u64::from(r.1) * u64::from(of.picture.width) + u64::from(r.0));
                    let theirs = u64::from(word(octets, 40)) | u64::from(word(octets, 44)) << 32;
                    assert_eq!(theirs, offset);
                }
                Did::Transfer(n, r)
            }
            0x0106 => {
                let entries = word(octets, 28);
                assert_eq!(exact, 32 + 16 * entries as usize, "the list");
                Did::Attach(word(octets, 24), entries)
            }
            0x0107 if exact == 32 => Did::Detach(word(octets, 24)),
            _ => panic!("command {kind:#x} of {exact} octets"),
        };
        let needs = match did {
            Did::Unref(n) | Did::Detach(n) | Did::Attach(n, _) => n,
            Did::Flush(n, _) | Did::Transfer(n, _) => n,
            Did::SetScanout(n) if n != 0 => n,
            _ => return Ok(did),
        };
        let r = self.resources.get(&needs).ok_or(0x1203_u32)?;
        let (width, height) = (r.picture.width, r.picture.height);
        match did {
            Did::Flush(_, (x, y, w, h)) | Did::Transfer(_, (x, y, w, h)) => {
                assert!(w > 0 && h > 0 && x + w <= width && y + h <= height);
            }
            _ => {}
        }
        Ok(did)
    }

    /// Does it.
    fn perform(&mut self, bus: &Bus<'_>, did: Did, octets: &[u8]) -> u32 {
        match did {
            Did::Create(n, w, h) => {
                assert!(n != 0 && !self.resources.contains_key(&n), "resource {n}");
                let size = |w: u32, h: u32| u64::from(w) * u64::from(h) * 4;
                let all = self
                    .resources
                    .values()
                    .map(|r| size(r.picture.width, r.picture.height));
                if all.sum::<u64>() + size(w, h) > self.most {
                    return 0x1201;
                }
                // Whatever was there: the standard promises nothing.
                let picture = Picture::new(w, h, 0x00c0_ffee);
                self.resources.insert(n, Resource { picture });
            }
            Did::Unref(n) => {
                self.resources.remove(&n);
                self.given.borrow_mut().retain(|g| g.resource != n);
                if self.scanout == n {
                    self.scanout = 0;
                    self.window = None;
                }
            }
            Did::Attach(n, entries) => {
                let mut pages = Vec::new();
                let mut all = 0;
                for e in octets[32..].as_chunks::<16>().0 {
                    let address = u64::from(word(e, 0)) | u64::from(word(e, 4)) << 32;
                    let long = u64::from(word(e, 8));
                    assert!(long > 0 && word(e, 12) == 0);
                    all += long;
                    for at in (0..long).step_by(PAGE) {
                        let at = address + at;
                        let own = at.checked_sub(ADDRESS).filter(|a| *a < 0x10_0000);
                        let page = match own {
                            Some(at) => Page::Own(at as usize),
                            None => match self.world.borrow().at(at) {
                                Some((m, page)) => Page::Client(m, page),
                                // The IOMMU has nothing there.
                                None => return 0x1200,
                            },
                        };
                        pages.push(page);
                    }
                }
                assert!(entries <= 16_384);
                let mut given = self.given.borrow_mut();
                if given.iter().any(|g| g.resource == n) {
                    // One that lies may have refused to forget the first.
                    assert!(self.lied, "attached twice");
                    return 0x1200;
                }
                given.push(Given {
                    resource: n,
                    pages,
                    octets: all,
                });
            }
            Did::Detach(n) => {
                let mut given = self.given.borrow_mut();
                let before = given.len();
                given.retain(|g| g.resource != n);
                if given.len() == before {
                    assert!(self.lied, "detached without memory");
                    return 0x1200;
                }
            }
            Did::Transfer(n, (x, y, w, h)) => {
                let given = self
                    .given
                    .borrow()
                    .iter()
                    .find(|g| g.resource == n)
                    .cloned();
                let Some(given) = given else { return 0x1200 };
                let width = self.resources[&n].picture.width as usize;
                let mut last: Option<(usize, Vec<u32>)> = None;
                for y in y as usize..(y + h) as usize {
                    let (mut at, end) = (y * width + x as usize, y * width + (x + w) as usize);
                    assert!(end as u64 * 4 <= given.octets, "past the memory");
                    while at < end {
                        let (n_page, from) = (at / (PAGE / 4), at % (PAGE / 4));
                        if last.as_ref().is_none_or(|l| l.0 != n_page) {
                            last = Some((n_page, self.load(bus, given.pages[n_page])));
                        }
                        let page = &last.as_ref().unwrap().1;
                        let count = (end - at).min(PAGE / 4 - from);
                        let of = self.resources.get_mut(&n).unwrap();
                        of.picture.pixels[at..at + count]
                            .copy_from_slice(&page[from..from + count]);
                        at += count;
                    }
                }
            }
            Did::SetScanout(n) => {
                // As QEMU's, which wants a picture's memory here too.
                if n != 0 && !self.given.borrow().iter().any(|g| g.resource == n) {
                    assert!(self.lied, "a screen without memory");
                    return 0x1200;
                }
                self.scanout = n;
                let new = self.resources.get(&n).map(|r| &r.picture);
                let same = match (&self.window, new) {
                    (Some(a), Some(b)) => (a.width, a.height) == (b.width, b.height),
                    _ => false,
                };
                // A window of the same size doesn't look at once.
                if !same {
                    self.window = new.cloned();
                }
            }
            Did::Flush(n, (x, y, w, h)) => {
                if n == self.scanout
                    && let Some(to) = &mut self.window
                {
                    let from = &self.resources[&n].picture;
                    to.fill(&rect(x, y, w, h), |x, y| {
                        from.pixels[(y * from.width + x) as usize]
                    });
                }
            }
            Did::Edid | Did::Cursor(..) | Did::Reset => {}
        }
        OK
    }

    /// Whoever looks at the screen at any moment sees one of the pictures that
    /// may be there.
    fn look(&self, did: &Did) {
        let (Some(allowed), Some(live)) = (&self.allowed, self.live()) else {
            return;
        };
        assert!(
            allowed.contains(&live),
            "half a frame, or a foreign one, after {did:?}: {:x?}",
            &live.pixels[..4]
        );
    }

    fn control(&mut self, bus: &mut Bus<'_>, mut request: Request, now: u64) {
        let mut octets = Vec::new();
        for (at, long, writes) in &request.parts {
            if !writes {
                octets.extend(bus.load(*at, *long));
            }
        }
        let (at, room, writes) = *request.parts.last().unwrap();
        assert!(writes, "no room for an answer");
        let read = self.read(&octets);
        let lie = self.lie();
        if let Ok(did) = &read
            && let Some(mut before) = self.before.take()
        {
            before(did);
            self.before = Some(before);
        }
        let mut kind = match read {
            Ok(did) => {
                self.did.push(did);
                let kind = match lie {
                    // It fails, and says so.
                    Some(Lie::Type(kind)) if kind >= 0x1200 => kind,
                    _ => self.perform(bus, did, &octets),
                };
                self.look(&did);
                if kind == OK && did == Did::Edid {
                    0x1104
                } else {
                    kind
                }
            }
            Err(kind) => kind,
        };
        let mut answer = vec![0; if kind == 0x1104 { 1056 } else { 24 }];
        let mut fence = u64::from_le_bytes(octets[8..16].try_into().unwrap());
        assert_eq!(word(&octets, 4), 1, "a command without a fence");
        let mut flags = 1u32;
        if kind == 0x1104 {
            let long = self.edid.len().min(1024);
            let says = self.edid_says.unwrap_or(long as u32);
            answer[24..28].copy_from_slice(&says.to_le_bytes());
            answer[32..32 + long].copy_from_slice(&self.edid[..long]);
        }
        match lie {
            Some(Lie::Type(other)) => kind = other,
            Some(Lie::Fence(other)) => fence ^= other,
            Some(Lie::NoFence) => flags = 0,
            _ => {}
        }
        answer[..4].copy_from_slice(&kind.to_le_bytes());
        answer[4..8].copy_from_slice(&flags.to_le_bytes());
        answer[8..16].copy_from_slice(&fence.to_le_bytes());
        answer.truncate(room);
        bus.store(at, &answer);
        let mut long = answer.len() as u32;
        match lie {
            Some(Lie::Never) => return,
            Some(Lie::Late(ms)) => return self.held.push((now + ms, request, long)),
            Some(Lie::Length(other)) => long = other,
            Some(Lie::Other) => request.misname(),
            Some(Lie::Twice) => bus.finish(&request, long),
            _ => {}
        }
        if self.slow_all > 0 {
            return self.held.push((now + self.slow_all, request, long));
        }
        bus.finish(&request, long);
    }

    fn lie(&mut self) -> Option<Lie> {
        for l in &mut self.lies {
            l.0 = l.0.saturating_sub(1);
        }
        let due = self.lies.iter().position(|l| l.0 == 0)?;
        self.lied = true;
        Some(self.lies.remove(due).1)
    }

    fn cursor(&mut self, bus: &mut Bus<'_>, mut request: Request, now: u64) {
        let [(at, 56, false)] = request.parts[..] else {
            panic!("a pointer's command: {:?}", request.parts);
        };
        let octets = bus.load(at, 56);
        let (kind, resource) = (word(&octets, 0), word(&octets, 40));
        assert!(matches!(kind, 0x300 | 0x301) && word(&octets, 24) == 0);
        let place = (word(&octets, 28), word(&octets, 32));
        let image = kind == 0x300;
        self.did.push(Did::Cursor(image, place, resource));
        self.place = place;
        self.on = resource != 0;
        if image && let Some(r) = self.resources.get(&resource) {
            assert_eq!((r.picture.width, r.picture.height), (64, 64));
            self.image = r.picture.pixels.clone();
        }
        match self.lie() {
            Some(Lie::Never) => return,
            Some(Lie::Late(ms)) => return self.held.push((now + ms, request, 0)),
            Some(Lie::Length(long)) => return bus.finish(&request, long),
            Some(Lie::Twice) => bus.finish(&request, 0),
            Some(Lie::Other) => request.misname(),
            _ => {}
        }
        if self.slow > 0 {
            return self.held.push((now + self.slow, request, 0));
        }
        bus.finish(&request, 0);
    }
}

impl Back for Display {
    fn configuration(&mut self) -> Vec<u8> {
        [0, 0, self.scanouts, 0].map(u32::to_le_bytes).concat()
    }

    fn work(&mut self, bus: &mut Bus<'_>, now: u64) {
        for (due, request, long) in std::mem::take(&mut self.held) {
            if due <= now {
                bus.finish(&request, long);
            } else {
                self.held.push((due, request, long));
            }
        }
        while let Some(request) = bus.take(0) {
            self.control(bus, request, now);
        }
        while let Some(request) = bus.take(1) {
            self.cursor(bus, request, now);
        }
    }

    fn reset(&mut self) {
        self.did.push(Did::Reset);
        self.resources.clear();
        self.given.borrow_mut().clear();
        self.held.clear();
        self.scanout = 0;
        self.window = None;
        // The pointer stays, as QEMU's.
    }
}

pub type Driver = Gpu<Model<Display, 2>, Port, u8>;

/// The driver, the device and the clients.
pub struct Bench {
    pub gpu: Driver,
    pub world: Rc<RefCell<World>>,
}

/// A device and a world, as they are before a start. `change` may make either
/// of them another one.
pub fn device(change: impl FnOnce(&mut Display)) -> (Model<Display, 2>, Rc<RefCell<World>>) {
    let world = Rc::new(RefCell::new(World {
        console: Some("the kernel's"),
        ..World::default()
    }));
    let mut display = Display {
        world: Rc::clone(&world),
        given: Rc::default(),
        resources: BTreeMap::new(),
        scanout: 0,
        window: None,
        on: true,
        place: (0, 0),
        image: Vec::new(),
        edid: EDID.to_vec(),
        edid_says: None,
        scanouts: 1,
        most: 256 << 20,
        lies: Vec::new(),
        lied: false,
        held: Vec::new(),
        did: Vec::new(),
        before: None,
        slow: 0,
        slow_all: 0,
        allowed: None,
    };
    change(&mut display);
    (Model::new(SHAPE, display, 1 << 1), world)
}

impl Bench {
    pub fn start(first: Option<Mode>, change: impl FnOnce(&mut Display)) -> Result<Bench, Ended> {
        let (device, world) = device(change);
        let given = device.back(|d| Rc::clone(&d.given));
        let port = Port(Rc::clone(&world), given);
        let gpu = Gpu::start(device, port, first)?;
        Ok(Bench { gpu, world })
    }

    /// An honest device with a small screen.
    pub fn small() -> Bench {
        Bench::start(Some(SMALL), |_| {}).unwrap()
    }

    pub fn back<R>(&mut self, f: impl FnOnce(&mut Display) -> R) -> R {
        self.gpu.device().back(f)
    }

    /// What the device did since the last time.
    pub fn did(&mut self) -> Vec<Did> {
        self.back(|d| std::mem::take(&mut d.did))
    }

    /// A new memory of a client's, large enough for such a picture.
    pub fn memory(&mut self, octets: u64) -> usize {
        let mut w = self.world.borrow_mut();
        w.memories.push(Memory {
            words: vec![0x1111_1111; octets.next_multiple_of(PAGE as u64) as usize / 4],
            gone: false,
        });
        w.memories.len() - 1
    }

    pub fn write(&mut self, memory: usize, picture: &Picture) {
        let mut w = self.world.borrow_mut();
        let m = &mut w.memories[memory];
        if !m.gone {
            m.words[..picture.pixels.len()].copy_from_slice(&picture.pixels);
        }
    }

    pub fn mode(&self) -> Mode {
        self.gpu.mode().unwrap()
    }

    pub fn import(&mut self, by: Owner<u8>, memory: usize) -> Result<u32, Fail> {
        let m = self.mode();
        let size = (m.width, m.height, m.width * 4);
        self.gpu
            .import(by.badge, memory, PixelFormat::BGRX8888, size)
    }

    /// The firmware set up a framebuffer of this size, and the kernel draws on it.
    /// Returns its memory.
    pub fn kernels(&mut self, picture: &Picture) -> usize {
        let mode = Mode {
            width: picture.width,
            height: picture.height,
        };
        let memory = self.memory(mode.octets());
        self.write(memory, picture);
        self.world.borrow_mut().kernels = Some((mode, memory));
        memory
    }

    /// A claim and a buffer, whose picture has one color.
    pub fn client(&mut self, by: Owner<u8>, color: u32) -> (usize, u32) {
        self.gpu.claim(by, 0).unwrap();
        let mode = self.mode();
        let memory = self.memory(mode.octets());
        self.write(memory, &Picture::of(mode, color));
        let buffer = self.import(by, memory).unwrap();
        (memory, buffer)
    }

    /// What the screen shows, which is the same at every place where one can
    /// look.
    pub fn screen(&mut self) -> Option<Picture> {
        self.back(|d| {
            let live = d.live();
            assert_eq!(live, d.window, "something wasn't flushed");
            live
        })
    }

    /// Time passes, and the program looks at the device as often as it would.
    pub fn rest(&mut self) -> Result<(), Ended> {
        for _ in 0..8 {
            self.gpu.device().pass(2_000);
            self.gpu.look()?;
        }
        Ok(())
    }
}

pub fn owner(session: u64, grant: u8) -> Owner<u8> {
    Owner {
        badge: 100 + session,
        session,
        grant,
    }
}

/// A script as octets, which both the seeded tests and the fuzz target play.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn next(&mut self) -> u8 {
        match self.0 {
            [first, rest @ ..] => {
                self.0 = rest;
                *first
            }
            [] => 0,
        }
    }

    fn below(&mut self, n: u32) -> u32 {
        u32::from(self.next()) % n
    }

    fn long(&mut self) -> u32 {
        u32::from_le_bytes([self.next(), self.next(), self.next(), self.next()])
    }

    fn rect(&mut self, m: Mode) -> Rect {
        let (x, y) = (self.below(m.width), self.below(m.height));
        let (width, height) = (self.below(m.width - x + 1), self.below(m.height - y + 1));
        rect(x, y, width, height)
    }

    fn lie(&mut self) -> Lie {
        match self.next() % 12 {
            0 => Lie::Never,
            1 => Lie::Late(u64::from(self.next()) * 50),
            2 => Lie::Twice,
            3 => Lie::Other,
            4 => Lie::Length(self.long() >> (self.next() % 32)),
            5 => Lie::Type(self.long()),
            6 => Lie::Type(0x1200 + u32::from(self.next() % 8)),
            7 => Lie::Fence(u64::from(self.long()) << (self.next() % 33)),
            8 => Lie::NoFence,
            9 => Lie::Length(24),
            10 => Lie::Late(1 + u64::from(self.next() % 8)),
            _ => Lie::Type(0x1100 + u32::from(self.next() % 8)),
        }
    }
}

/// How often something happened in a run, for a test that asks whether its runs
/// reach it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seen {
    pub frames: u32,
    pub lost: u32,
    pub gone: u32,
    /// The client lost all, and no call of its own said so.
    pub silent: u32,
    pub ended: u32,
    pub moves: u32,
    pub mirrors: u32,
}

/// One client: what it draws, and what it has.
struct Client {
    by: Owner<u8>,
    /// What it wants on the screen.
    picture: Picture,
    /// What it changed since the last frame that was shown.
    changed: Vec<Rect>,
    /// Its buffers, each with its memory.
    buffers: Vec<(u32, usize)>,
}

/// Plays a script to its end, or to the driver's. The first octet says what the
/// device is like, and whether it lies.
pub fn play(octets: &[u8]) -> Seen {
    let mut s = Script(octets);
    let mut seen = Seen::default();
    let kind = s.next();
    let lies = kind & 1 != 0;
    let mut early = Vec::new();
    if lies && kind & 2 != 0 {
        early.push((1 + s.below(3), s.lie()));
    }
    let edid = (kind & 4 != 0).then(|| {
        let mut edid = EDID.to_vec();
        for _ in 0..s.below(4) {
            let at = s.below(256) as usize;
            edid[at] = s.next();
        }
        (edid, s.long())
    });
    let started = Bench::start(Some(SMALL), |d| {
        d.lies = early;
        d.world.borrow_mut().scattered = kind & 8 != 0;
        d.slow = u64::from(kind >> 4) * 7;
        if let Some((edid, says)) = edid {
            d.edid = edid;
            d.edid_says = Some(says);
        }
    });
    let mut b = match started {
        Ok(b) => b,
        Err(_) => {
            assert!(lies, "an honest device can't be started");
            seen.ended = 1;
            return seen;
        }
    };
    // The kernel's console before the first claim, of another size.
    let mut shown = None;
    if kind & 32 != 0 {
        let mut console = Picture::new(70, 31, 0x0014_181f);
        console.fill(&rect(3, 4, 40, 9), |x, y| x + 100 * y);
        b.kernels(&console);
        b.back(|d| d.allowed = Some(vec![console.clone()]));
        for _ in 0..s.below(4) {
            match b.gpu.mirror() {
                Ok(is) => assert!(is || lies, "the kernel's console isn't there"),
                Err(_) => {
                    assert!(lies, "an honest device ends a run");
                    seen.ended = 1;
                    return seen;
                }
            }
            seen.mirrors += 1;
        }
        shown = Some(console);
    }
    let ended = go(&mut b, &mut s, lies, &mut seen, shown);
    if ended.is_err() {
        assert!(lies, "an honest device ends a run");
        seen.ended = 1;
    }
    seen
}

fn go(
    b: &mut Bench,
    s: &mut Script<'_>,
    lies: bool,
    seen: &mut Seen,
    // The whole picture that may be on the screen already.
    mut shown: Option<Picture>,
) -> Result<(), Ended> {
    let mode = b.mode();
    let mut session = 0;
    let mut client: Option<Client> = None;
    // The pointer as the client has it.
    let mut image: Option<(Vec<u8>, u32, (u32, u32))> = None;
    let mut place = ((0, 0), false);

    while !s.0.is_empty() {
        let mut before = b.gpu.device().now();
        let op = s.next();
        // Whether the client heard that it has nothing any more.
        let mut gone = false;
        // An answer: whether it went well, or why not.
        macro_rules! answer {
            ($r:expr) => {
                match $r {
                    Ok(v) => Ok(v),
                    Err(Fail::Over(why)) => return Err(why),
                    Err(Fail::No(Refusal::OutputGone)) => {
                        assert!(lies, "an honest device was reset");
                        gone = true;
                        Err(Refusal::OutputGone)
                    }
                    Err(Fail::No(why)) => Err(why),
                }
            };
        }
        match (op % 16, &mut client) {
            // Another session claims: of the same grant, or, once the output is
            // free, of any.
            (0, _) | (_, None) => {
                session += 1;
                let by = owner(session, 1);
                let r = answer!(b.gpu.claim(by, 0));
                if r.is_ok() {
                    client = Some(Client {
                        by,
                        picture: Picture::of(mode, 0x1000 * session as u32),
                        changed: vec![rect(0, 0, mode.width, mode.height)],
                        buffers: Vec::new(),
                    });
                }
                (image, place) = (None, ((0, 0), false));
            }
            (1 | 2, Some(c)) => {
                let memory = b.memory(mode.octets());
                match answer!(b.import(c.by, memory)) {
                    Ok(buffer) => c.buffers.push((buffer, memory)),
                    Err(Refusal::TooManyBuffers { maximum: 4 }) => assert_eq!(c.buffers.len(), 4),
                    Err(Refusal::OutputGone) => {}
                    // The device may say so.
                    Err(Refusal::NoMemory) if lies => {}
                    Err(why) => panic!("{why:?}"),
                }
            }
            (3, Some(c)) => {
                if !c.buffers.is_empty() {
                    let n = s.below(c.buffers.len() as u32) as usize;
                    let (buffer, _) = c.buffers.remove(n);
                    answer!(b.gpu.drop_buffer(c.by.badge, buffer)).unwrap();
                }
            }
            // The client takes a memory away, now or while the device works.
            (4, Some(c)) => {
                if let Some(&(_, memory)) = c.buffers.first() {
                    let at = s.below(8);
                    let world = Rc::clone(&b.world);
                    let mut left = at;
                    if at == 0 {
                        world.borrow_mut().revoke(memory);
                    } else {
                        b.back(|d| {
                            d.before = Some(Box::new(move |_| {
                                left = left.wrapping_sub(1);
                                if left == 0 {
                                    world.borrow_mut().revoke(memory);
                                }
                            }));
                        });
                    }
                }
            }
            (5, Some(c)) => {
                let lives = s.below(2) == 0;
                let badge = c.by.badge;
                b.gpu.settle(|x| x != badge || lives)?;
                if !lives {
                    client = None;
                    (image, place) = (None, ((0, 0), false));
                }
            }
            (6, Some(c)) if s.below(8) == 0 => {
                let set = b.gpu.set_pointer(c.by.badge, 0, None, (0, 0), (0, 0));
                if answer!(set).is_ok() {
                    image = None;
                }
            }
            (6, Some(c)) => {
                let (w, h) = (1 + s.below(32), 1 + s.below(32));
                let hot = (s.below(w), s.below(h));
                let pixels: Vec<u8> = (0..w * h * 4).map(|n| (n as u8) ^ op).collect();
                let set = b.gpu.set_pointer(c.by.badge, 0, Some(&pixels), (w, h), hot);
                if answer!(set).is_ok() {
                    image = Some((pixels, w, hot));
                }
            }
            (7 | 8, Some(c)) => {
                let to = (s.below(mode.width), s.below(mode.height));
                let on = s.below(4) != 0;
                if answer!(b.gpu.move_pointer(c.by.badge, 0, to, on)).is_ok() {
                    place = (to, on);
                    seen.moves += 1;
                }
            }
            (9, _) if lies => {
                let lie = (1 + s.below(8), s.lie());
                b.back(|d| d.lies.push(lie));
            }
            (10, _) => {
                b.gpu.device().pass(u64::from(s.next()) * 100);
                before = b.gpu.device().now();
                b.gpu.look()?;
            }
            // A frame.
            (_, Some(c)) => {
                for _ in 0..s.below(4) {
                    let r = s.rect(mode);
                    let color = s.long() | 1;
                    c.picture
                        .fill(&r, |x, y| color.wrapping_add(x * 7 + y * 13));
                    c.changed.push(r);
                }
                if !c.buffers.is_empty() {
                    let n = s.below(c.buffers.len() as u32) as usize;
                    let (buffer, memory) = c.buffers[n];
                    b.write(memory, &c.picture);
                    // Too many, or too much, is one that has all in it.
                    let area = |r: &Rect| u64::from(r.width) * u64::from(r.height);
                    let sum = c.changed.iter().map(area).sum::<u64>();
                    if c.changed.len() > 16 || sum > area(&rect(0, 0, mode.width, mode.height)) {
                        c.changed = vec![rect(0, 0, mode.width, mode.height)];
                    }
                    let mut allowed = vec![c.picture.clone()];
                    allowed.extend(shown.clone());
                    b.back(|d| d.allowed = Some(allowed));
                    let was_gone = b.world.borrow().memories[memory].gone;
                    let damage = c.changed.clone();
                    let frame = answer!(b.gpu.present(c.by.badge, 0, buffer, damage));
                    match frame {
                        Ok(frame) => {
                            assert_eq!(b.world.borrow().presented, frame, "the count");
                            if b.back(|d| d.lies.is_empty()) && !lies {
                                assert!(!was_gone || c.changed.iter().all(|r| area(r) == 0));
                                assert_eq!(b.screen().as_ref(), Some(&c.picture));
                            }
                            shown = Some(c.picture.clone());
                            c.changed.clear();
                            seen.frames += 1;
                        }
                        Err(Refusal::BufferLost) => {
                            assert!(b.world.borrow().memories[memory].gone);
                            seen.lost += 1;
                        }
                        Err(Refusal::OutputGone) => {}
                        Err(why) => panic!("{why:?}"),
                    }
                }
            }
        }
        let took = b.gpu.device().now() - before;
        assert!(took <= LONGEST_MS, "a call of {took} ms");
        if gone {
            // It has nothing any more, and the device no picture of it.
            assert_eq!(b.gpu.owner(), None);
            assert!(b.world.borrow().mappings.iter().all(Option::is_none));
            client = None;
            shown = None;
            (image, place) = (None, ((0, 0), false));
            seen.gone += 1;
        } else if b.gpu.owner().is_none() {
            if let Some(c) = &client {
                // The device failed while no call of the client's could say it. A
                // claim of the same session does, and gives nothing.
                assert!(lies, "an honest device was reset");
                match b.gpu.claim(c.by, 0) {
                    Err(Fail::No(Refusal::OutputGone)) => assert_eq!(b.gpu.owner(), None),
                    Err(Fail::Over(why)) => return Err(why),
                    other => panic!("a silent loss: {other:?}"),
                }
                (shown, seen.silent) = (None, seen.silent + 1);
            }
            client = None;
            (image, place) = (None, ((0, 0), false));
        }
        if !lies {
            pointer_is(b, &image, place)?;
        }
    }
    Ok(())
}

/// After a while the pointer is what the client said last.
fn pointer_is(
    b: &mut Bench,
    image: &Option<(Vec<u8>, u32, (u32, u32))>,
    ((x, y), shown): ((u32, u32), bool),
) -> Result<(), Ended> {
    b.rest()?;
    let (on, place, seen) = b.back(|d| (d.on, d.place, d.image.clone()));
    let Some((pixels, width, hot)) = image.as_ref().filter(|_| shown) else {
        assert!(!on, "a pointer that nobody wants");
        return Ok(());
    };
    assert!(on, "no pointer");
    assert_eq!(place, (x.wrapping_sub(hot.0), y.wrapping_sub(hot.1)));
    let mut wanted = vec![0; 64 * 64];
    for (n, p) in pixels.as_chunks::<4>().0.iter().enumerate() {
        let n = n as u32;
        wanted[(n / width * 64 + n % width) as usize] = u32::from_le_bytes(*p);
    }
    assert_eq!(seen, wanted, "the pointer's picture");
    Ok(())
}
