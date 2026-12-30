// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a picture on the device lacks of the client's buffer.

use aspis_display::claims::Damage;

use crate::modes::Mode;

/// A rectangle of pixels, from the top left corner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl From<&aspis_display::Rect> for Rect {
    fn from(r: &aspis_display::Rect) -> Rect {
        Rect {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
        }
    }
}

/// Most rectangles that a picture lacks. More are joined, so that the frames
/// that it didn't get cost no more than this.
pub const PARTS: usize = 16;

/// Some rectangles of a picture, at most [`PARTS`] of them, none empty.
#[derive(Clone, Copy, Debug)]
pub struct Parts {
    all: [Rect; PARTS],
    count: usize,
}

const NOTHING: Rect = Rect {
    x: 0,
    y: 0,
    width: 0,
    height: 0,
};

/// All of a picture of this size.
pub fn whole(mode: Mode) -> Rect {
    Rect {
        width: mode.width,
        height: mode.height,
        ..NOTHING
    }
}

/// The least rectangle with both in it. They are inside a picture, so nothing
/// wraps.
fn around(a: Rect, b: Rect) -> Rect {
    let (x, y) = (a.x.min(b.x), a.y.min(b.y));
    let right = (a.x + a.width).max(b.x + b.width);
    let bottom = (a.y + a.height).max(b.y + b.height);
    Rect {
        x,
        y,
        width: right - x,
        height: bottom - y,
    }
}

fn pixels(r: Rect) -> u64 {
    u64::from(r.width) * u64::from(r.height)
}

/// The pixels that are in both.
fn common(a: Rect, b: Rect) -> u64 {
    let side = |a: u32, an: u32, b: u32, bn: u32| (a + an).min(b + bn).saturating_sub(a.max(b));
    let width = side(a.x, a.width, b.x, b.width);
    let height = side(a.y, a.height, b.y, b.height);
    u64::from(width) * u64::from(height)
}

/// How many pixels that are in neither come along if the two are joined.
fn waste(a: Rect, b: Rect) -> u64 {
    pixels(around(a, b)) - (pixels(a) + pixels(b) - common(a, b))
}

impl Parts {
    pub const NONE: Parts = Parts {
        all: [NOTHING; PARTS],
        count: 0,
    };

    /// Everything.
    pub fn whole(mode: Mode) -> Parts {
        let mut parts = Parts::NONE;
        parts.add(whole(mode));
        parts
    }

    pub fn as_slice(&self) -> &[Rect] {
        self.all.get(..self.count).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn pixels(&self) -> u64 {
        self.as_slice().iter().map(|r| pixels(*r)).sum()
    }

    /// The least rectangle around all of them.
    pub fn around(&self) -> Option<Rect> {
        self.as_slice().iter().copied().reduce(around)
    }

    /// Adds one, which is inside the picture. Two that are together a
    /// rectangle become one. Only where there is no more room, it is joined
    /// with another all the same: the one with which the fewest other pixels
    /// come along.
    pub fn add(&mut self, mut r: Rect) {
        if pixels(r) == 0 {
            return;
        }
        loop {
            let with = |(n, other): (usize, &Rect)| (waste(*other, r), n);
            let least = self.as_slice().iter().enumerate().map(with).min();
            let Some((wasted, n)) = least else { break };
            if wasted > 0 && self.count < PARTS {
                break;
            }
            // The joined one may fit another now.
            r = around(self.take(n), r);
        }
        if let Some(to) = self.all.get_mut(self.count) {
            *to = r;
            self.count += 1;
        }
    }

    /// Adds a frame's damage.
    pub fn add_all(&mut self, damage: &Damage) {
        damage.iter().flatten().for_each(|r| self.add(r.into()));
    }

    fn take(&mut self, n: usize) -> Rect {
        let last = self.count.saturating_sub(1);
        self.count = last;
        let end = self.all.get(last).copied().unwrap_or(NOTHING);
        match self.all.get_mut(n) {
            Some(place) => core::mem::replace(place, end),
            None => NOTHING,
        }
    }
}
