// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rules that every display driver has, whatever it does with the pixels:
//! who has the output, which buffers it imported, how frames are counted, and
//! which damage is taken (ADR 0080, rules 1 to 3).
//!
//! What a buffer must look like differs from driver to driver, so each says it
//! with [`Limits`], and maps the memory in its own way ([`Mapper`]).

use aspis_interfaces::aspis::display::v1::consts::MAX_DAMAGE;

use crate::{
    BUFFERS, Buffer, NotMapped, Owner, PAGE, PIXEL, PixelFormat, Rect, Refusal, StillMapped,
};

/// How a driver has the memory of its clients. A place is a number below
/// [`BUFFERS`].
pub trait Mapper {
    /// A client's memory, as its request gave it.
    type Memory;

    /// The pages of `memory`, if it is what a buffer may be made of.
    fn pages(&mut self, memory: &Self::Memory) -> Option<u64>;

    /// Keeps `memory`, and maps its first `pages` pages at `place` to read.
    fn map(&mut self, place: usize, memory: Self::Memory, pages: u64) -> Result<(), NotMapped>;

    /// Takes the mapping at `place` away, and gives up the memory. One that
    /// fails is never tried again.
    fn unmap(&mut self, place: usize) -> Result<(), StillMapped>;
}

/// What a driver takes for a buffer.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub format: PixelFormat,
    /// Most octets of its rows.
    pub most: u64,
    /// Whether nothing may lie between two rows.
    pub dense: bool,
}

/// What a place holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Free,
    Held(Buffer),
    /// A mapping that couldn't be taken away: never used again.
    Lost,
}

/// Who has an output, and with what.
#[derive(Debug)]
pub struct Claims<G> {
    owner: Option<Owner<G>>,
    places: [Place; BUFFERS],
    /// The next buffer's ID; None once they have run out.
    pub(crate) next_id: Option<u32>,
    /// The last frame's number, 0 before the first.
    frame: u64,
}

impl<G: Copy + Eq> Default for Claims<G> {
    fn default() -> Self {
        Claims::new()
    }
}

impl<G: Copy + Eq> Claims<G> {
    /// Those of an output that nobody has claimed.
    pub fn new() -> Self {
        Claims {
            owner: None,
            places: [Place::Free; BUFFERS],
            next_id: Some(1),
            frame: 0,
        }
    }

    pub fn owner(&self) -> Option<Owner<G>> {
        self.owner
    }

    /// The last frame's number, 0 before the first.
    pub fn frame(&self) -> u64 {
        self.frame
    }

    /// Counts a frame that is on the screen, and gives its number.
    pub fn count(&mut self) -> u64 {
        self.frame = self.frame.saturating_add(1);
        self.frame
    }

    /// The buffers, each with its place.
    pub fn buffers(&self) -> impl Iterator<Item = (usize, Buffer)> {
        self.places.iter().enumerate().filter_map(|(i, p)| match p {
            Place::Held(b) => Some((i, *b)),
            _ => None,
        })
    }

    /// Whether the session with this badge has the claim.
    pub fn claimed_by(&self, badge: u64) -> Result<(), Refusal> {
        match self.owner {
            Some(o) if o.badge == badge => Ok(()),
            _ => Err(Refusal::NotClaimed),
        }
    }

    /// The buffer `id`, and its place.
    pub fn buffer(&self, id: u32) -> Result<(usize, Buffer), Refusal> {
        self.buffers()
            .find(|(_, b)| b.id == id)
            .ok_or(Refusal::NoSuchBuffer)
    }

    /// Empties a place that holds a buffer.
    fn free<M: Mapper>(&mut self, mapper: &mut M, place: usize) {
        if let Some(p) = self.places.get_mut(place)
            && let Place::Held(_) = p
        {
            *p = match mapper.unmap(place) {
                Ok(()) => Place::Free,
                Err(StillMapped) => Place::Lost,
            };
        }
    }

    /// Ends every buffer, and leaves the claim.
    pub fn drop_all<M: Mapper>(&mut self, mapper: &mut M) {
        for place in 0..BUFFERS {
            self.free(mapper, place);
        }
    }

    /// Ends the claim, and with it every buffer.
    pub fn end<M: Mapper>(&mut self, mapper: &mut M) {
        self.owner = None;
        self.drop_all(mapper);
    }

    /// Gives the output to `by`, if it may have it. Whether it didn't have it
    /// before.
    pub fn claim<M: Mapper>(&mut self, mapper: &mut M, by: Owner<G>) -> Result<bool, Refusal> {
        match self.owner {
            Some(o) if o.badge == by.badge => return Ok(false),
            Some(o) if o.grant != by.grant => return Err(Refusal::AlreadyClaimed),
            // An older session, which has lost the output to this owner or
            // comes too late, doesn't take it from a newer one.
            Some(o) if o.session >= by.session => return Err(Refusal::AlreadyClaimed),
            // A newer session of the grant: the older one is done with.
            Some(_) => self.end(mapper),
            None => {}
        }
        self.owner = Some(by);
        Ok(true)
    }

    /// `import_buffer`, for an output of these limits. Returns the buffer's
    /// ID.
    pub fn import<M: Mapper>(
        &mut self,
        mapper: &mut M,
        badge: u64,
        memory: M::Memory,
        limits: &Limits,
        format: PixelFormat,
        (width, height, stride): (u32, u32, u32),
    ) -> Result<u32, Refusal> {
        self.claimed_by(badge)?;
        let usable = || self.places.iter().filter(|p| **p != Place::Lost);
        let full = Refusal::TooManyBuffers {
            maximum: usable().count() as u32,
        };
        let place = self.places.iter().position(|p| *p == Place::Free);
        let (Some(place), Some(id)) = (place, self.next_id) else {
            return Err(full);
        };
        let row = width.checked_mul(PIXEL).ok_or(Refusal::BadBuffer)?;
        // Below 2^64, whatever they are.
        let octets = u64::from(stride) * u64::from(height);
        if format != limits.format
            || width == 0
            || height == 0
            || stride < row
            || !stride.is_multiple_of(PIXEL)
            || limits.dense && stride != row
            || octets > limits.most
        {
            return Err(Refusal::BadBuffer);
        }
        let pages = octets.div_ceil(PAGE);
        if mapper.pages(&memory).is_none_or(|have| have < pages) {
            return Err(Refusal::BadBuffer);
        }
        mapper.map(place, memory, pages).map_err(|e| match e {
            NotMapped::NoMemory => Refusal::NoMemory,
            NotMapped::Memory => Refusal::BadBuffer,
        })?;
        if let Some(p) = self.places.get_mut(place) {
            *p = Place::Held(Buffer {
                id,
                width,
                height,
                stride,
            });
        }
        self.next_id = id.checked_add(1);
        Ok(id)
    }

    /// `drop_buffer`. A session without the claim has no buffer.
    pub fn drop_buffer<M: Mapper>(
        &mut self,
        mapper: &mut M,
        badge: u64,
        buffer: u32,
    ) -> Result<(), Refusal> {
        self.claimed_by(badge).map_err(|_| Refusal::NoSuchBuffer)?;
        let (place, _) = self.buffer(buffer)?;
        self.free(mapper, place);
        Ok(())
    }

    /// Ends the claim of a session that has ended. The driver calls it after
    /// each request that it serves, before the next: a session's end is a
    /// request too, and its badge may be another session's later. Whether the
    /// claim ended.
    pub fn settle<M: Mapper>(&mut self, mapper: &mut M, lives: impl FnOnce(u64) -> bool) -> bool {
        let ended = self.owner.is_some_and(|o| !lives(o.badge));
        if ended {
            self.end(mapper);
        }
        ended
    }
}

/// The rectangles of a frame, in the places of a list.
pub type Damage = [Option<Rect>; MAX_DAMAGE as usize];

/// The pixels of a rectangle, if it is inside an output of this size.
pub fn area((width, height): (u32, u32), r: &Rect) -> Option<u64> {
    let inside = r.x.checked_add(r.width)? <= width && r.y.checked_add(r.height)? <= height;
    inside.then_some(u64::from(r.width) * u64::from(r.height))
}

/// The damage of a frame of `buffer` on an output of `size`, if all of it holds.
pub fn damage(
    size: (u32, u32),
    buffer: &Buffer,
    all: impl IntoIterator<Item = Rect>,
) -> Result<Damage, Refusal> {
    if (buffer.width, buffer.height) != size {
        return Err(Refusal::BadDamage);
    }
    let mut rects = [const { None }; MAX_DAMAGE as usize];
    let mut left = rects.iter_mut();
    let mut sum = 0u64;
    for r in all {
        let slot = left.next().ok_or(Refusal::BadDamage)?;
        sum = sum.saturating_add(area(size, &r).ok_or(Refusal::BadDamage)?);
        *slot = Some(r);
    }
    if sum > u64::from(size.0) * u64::from(size.1) {
        return Err(Refusal::BadDamage);
    }
    Ok(rects)
}
