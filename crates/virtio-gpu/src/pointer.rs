// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pointer: a small picture that the device keeps over all others, and a
//! place.
//!
//! A move is one command, with no copy and no frame. The device has one such
//! command at a time. While it has, only the last place is kept that somebody
//! asked for, so moves never queue up, and the pointer ends where it was moved
//! to last.

use aspis_driver::Device;

use crate::link::{Batch, PICTURES};
use crate::modes::Mode;
use crate::screen::{Down, Outside, Screen};
use crate::wire::{Command, Cursor, Format, Resource};

/// The side of the layer: a picture of another size is no pointer for the
/// device.
pub const SIDE: u32 = 64;

#[derive(Clone, Copy, Debug)]
struct Image {
    /// Which picture it is.
    n: usize,
    hot: (u32, u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Pointer {
    /// The pictures. The one that is shown never changes.
    pictures: [Option<Resource>; PICTURES],
    image: Option<Image>,
    place: (u32, u32),
    shown: bool,
    /// What the device was told last. Its `image` says nothing.
    told: Cursor,
}

impl Default for Pointer {
    fn default() -> Self {
        Pointer::new()
    }
}

impl Pointer {
    pub const fn new() -> Pointer {
        Pointer {
            pictures: [None; PICTURES],
            image: None,
            place: (0, 0),
            shown: false,
            told: Cursor::NONE,
        }
    }

    /// What the device is to be told.
    fn wanted(&self) -> Cursor {
        let resource = |i: Image| self.pictures.get(i.n).copied().flatten();
        let (Some(image), true) = (self.image, self.shown) else {
            return Cursor::NONE;
        };
        let Some(resource) = resource(image) else {
            return Cursor::NONE;
        };
        // The device has the picture's corner there, which may be outside the
        // screen: then these wrap.
        let ((x, y), hot) = (self.place, image.hot);
        Cursor {
            image: false,
            x: x.wrapping_sub(hot.0),
            y: y.wrapping_sub(hot.1),
            resource,
            hot,
        }
    }

    /// Tells the device where the pointer is, if it isn't told already and has
    /// done what it was told before.
    pub fn tend<D: Device<2>, O: Outside>(&mut self, s: &mut Screen<D, O>) -> Result<(), Down> {
        let points = s.link().points();
        let wanted = self.wanted();
        if s.did(points)? || wanted == self.told {
            return Ok(());
        }
        let command = Cursor {
            image: wanted.resource != self.told.resource,
            ..wanted
        };
        let sent = s.link().point(&command);
        s.did(sent)?;
        self.told = wanted;
        Ok(())
    }

    /// Whether the device knows all of it.
    pub fn is_told(&self) -> bool {
        self.told == self.wanted()
    }

    /// Hides it, and returns when it is hidden.
    pub fn hide<D: Device<2>, O: Outside>(&mut self, s: &mut Screen<D, O>) -> Result<(), Down> {
        self.shown = false;
        for _ in 0..2 {
            let done = s.link().pointed();
            s.did(done)?;
            self.tend(s)?;
        }
        Ok(())
    }

    /// The same, and whoever comes next begins without an image.
    pub fn end<D: Device<2>, O: Outside>(&mut self, s: &mut Screen<D, O>) -> Result<(), Down> {
        self.hide(s)?;
        self.image = None;
        self.place = (0, 0);
        Ok(())
    }

    /// The device was reset, and has no pointer.
    pub fn is_gone(&mut self) {
        *self = Pointer::new();
    }

    /// Where it points, inside the screen.
    pub fn moves(&mut self, (x, y): (u32, u32), shown: bool, mode: Mode) {
        self.place = (
            x.min(mode.width.saturating_sub(1)),
            y.min(mode.height.saturating_sub(1)),
        );
        self.shown = shown;
    }

    /// It has no image any more.
    pub fn clear(&mut self) {
        self.image = None;
    }

    /// Gives it an image: `pixels` in rows of `width`, at most [`SIDE`] each
    /// way. Whether the device had memory for it.
    pub fn looks<D: Device<2>, O: Outside>(
        &mut self,
        s: &mut Screen<D, O>,
        pixels: &[u8],
        width: u32,
        hot: (u32, u32),
    ) -> Result<bool, Down> {
        // One that the device doesn't show: only a picture with another number
        // is a new one for it.
        let first = self.pictures.first().copied().flatten();
        let n = usize::from(first == Some(self.told.resource));
        let done = s.link().pointed();
        s.did(done)?;
        let size = Mode {
            width: SIDE,
            height: SIDE,
        };
        let mut batch = Batch::default();
        let resource = match self.pictures.get(n).copied().flatten() {
            Some(resource) => resource,
            None => {
                let Some(resource) = s.create(Format::Bgra, size)? else {
                    return Ok(false);
                };
                if let Some(to) = self.pictures.get_mut(n) {
                    *to = Some(resource);
                }
                // Its memory is the driver's own, and the device keeps it.
                if s.link().list_image(n) {
                    let entries = s.link().listed();
                    batch.push(Command::Attach { resource, entries });
                }
                resource
            }
        };
        s.link().draw_image(n, pixels, width);
        batch.push(Command::Transfer {
            resource,
            rect: crate::damage::whole(size),
            offset: 0,
        });
        s.send(&batch)?;
        self.image = Some(Image { n, hot });
        Ok(true)
    }
}
