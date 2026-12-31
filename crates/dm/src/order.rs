// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One order of what dm hears on several streams.
//!
//! Each surface has a stream with its keys, and the screen has one with dm's own
//! keys. A key of dm's says which surface had the keys when it was pressed, and
//! the last position that this surface's stream had by then
//! (`aspis.screen/1`, `reserved_key`). [`Order`] puts all of it in the order in
//! which it was typed, so that a letter right behind F1 comes after it, and one
//! right before it comes before.
//!
//! **In each pass dm pulls its surfaces' streams first, and then the screen's.**
//! What it pulls goes in here, and then [`Order::next`] says what comes next,
//! until there is [`Next::Nothing`]. A key may be further than what was pulled of
//! its surface. Then that surface is pulled again before the key ([`Next::Pull`]).
//! What that brings from behind the key may also be behind another key of dm's,
//! which came after the screen was pulled. So it waits for one more pass
//! ([`Next::Again`]).
//!
//! **Nobody waits for a position that doesn't come.** What is lost, or was wiped,
//! or went with its surface counts as if it had come: a pull that brings nothing
//! new is the end of it.
//!
//! A click has no order against keys, and none is made up here. What the screen's
//! stream says beside dm's keys comes after all that was pulled before it.
//!
//! What waits here may be a letter of a passphrase. **So the memory that events
//! waited in is given back at the end of each pass,** and a heap that clears what
//! it gets back leaves nothing of them.

use alloc::{collections::VecDeque, vec::Vec};

/// What dm pulls in a pass, one after the other: the streams of these surfaces,
/// and then the screen's (None) if `screen` says so.
pub fn pulls(
    surfaces: impl IntoIterator<Item = u64>,
    screen: bool,
) -> impl Iterator<Item = Option<u64>> {
    surfaces.into_iter().map(Some).chain(screen.then_some(None))
}

/// What was typed before a key of dm's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Before {
    /// The surface that had the keys. None if none had them.
    pub surface: Option<u64>,
    /// The last position in its stream.
    pub after: u64,
}

/// What dm does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next<E> {
    Event(E),
    /// Pull this surface's stream once more, and hand in what comes.
    Pull(u64),
    /// Begin another pass at once.
    Again,
    /// All is handed out that was pulled.
    Nothing,
}

struct Waiting<E> {
    position: u64,
    event: E,
    /// The surface has lost the focus with it.
    lets_go: bool,
}

struct Stream<E> {
    surface: u64,
    /// The last position that was pulled.
    has: u64,
    /// What is behind this position waits for the next pass.
    up_to: u64,
    waits: VecDeque<Waiting<E>>,
}

impl<E> Stream<E> {
    /// What comes next, if it is no further than this.
    fn pop(&mut self, up_to: u64) -> Option<E> {
        let up_to = up_to.min(self.up_to);
        let first = self.waits.pop_front_if(|w| w.position <= up_to);
        first.map(|w| w.event)
    }

    fn lets_go(&self) -> bool {
        let up_to = self.up_to;
        self.waits.iter().any(|w| w.lets_go && w.position <= up_to)
    }
}

/// See the [module](self).
pub struct Order<E> {
    surfaces: Vec<Stream<E>>,
    screen: VecDeque<(E, Option<Before>)>,
    /// The surface that is to be pulled again, and how far it was by then.
    asked: Option<(u64, u64)>,
}

impl<E> Default for Order<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> Order<E> {
    pub const fn new() -> Self {
        Self {
            surfaces: Vec::new(),
            screen: VecDeque::new(),
            asked: None,
        }
    }

    /// dm reads this surface's stream, from behind this position.
    pub fn listens(&mut self, surface: u64, after: u64) {
        self.forget(surface);
        self.surfaces.push(Stream {
            surface,
            has: after,
            up_to: u64::MAX,
            waits: VecDeque::new(),
        });
    }

    /// The surface or its stream is gone, with what waits of it.
    pub fn forget(&mut self, surface: u64) {
        self.surfaces.retain(|s| s.surface != surface);
    }

    /// An entry of a surface's stream, at its position. None if dm has nothing to
    /// do for it. `lets_go` says that the surface has lost the focus.
    pub fn surface(&mut self, surface: u64, position: u64, event: Option<E>, lets_go: bool) {
        let Some(stream) = self.stream(surface) else {
            return;
        };
        stream.has = stream.has.max(position);
        stream.waits.extend(event.map(|event| Waiting {
            position,
            event,
            lets_go,
        }));
    }

    /// An entry of the screen's stream. `before` is there for a key of dm's.
    pub fn screen(&mut self, event: E, before: Option<Before>) {
        self.screen.push_back((event, before));
    }

    fn stream(&mut self, surface: u64) -> Option<&mut Stream<E>> {
        self.surfaces.iter_mut().find(|s| s.surface == surface)
    }

    /// What comes next. After [`Next::Pull`] and [`Next::Again`] whatever was
    /// pulled has to be here before the next call.
    pub fn step(&mut self) -> Next<E> {
        let Some((_, before)) = self.screen.front() else {
            if let Some(event) = self.rest() {
                return Next::Event(event);
            }
            // This pass is over.
            let mut waits = false;
            for s in &mut self.surfaces {
                s.up_to = u64::MAX;
                waits |= !s.waits.is_empty();
                if s.waits.is_empty() {
                    s.waits = VecDeque::new();
                }
            }
            self.screen = VecDeque::new();
            return if waits { Next::Again } else { Next::Nothing };
        };
        let first = match *before {
            None => self.rest().map(|event| Ok(Some(event))),
            Some(Before { surface, after }) => {
                // dm has moved the focus from others to this one since its last
                // pass, or from this one to them. What the first of these had is
                // older than the key.
                let mut others = self.surfaces.iter_mut();
                let other = others.find(|s| Some(s.surface) != surface && s.lets_go());
                if let Some(event) = other.and_then(|s| s.pop(u64::MAX)) {
                    return Next::Event(event);
                }
                let asked = self.asked;
                surface.and_then(|s| self.stream(s)).map(|s| {
                    // All up to here was typed before this key, so no other key
                    // of dm's is missing before it.
                    s.up_to = match s.has < after || s.up_to != u64::MAX {
                        true => after,
                        false => u64::MAX,
                    };
                    let is = (s.surface, s.has);
                    match s.has < after && asked != Some(is) {
                        true => Err(is),
                        false => Ok(s.pop(after)),
                    }
                })
            }
        };
        match first {
            Some(Err(is)) => {
                self.asked = Some(is);
                return Next::Pull(is.0);
            }
            Some(Ok(Some(event))) => return Next::Event(event),
            Some(Ok(None)) | None => {}
        }
        self.asked = None;
        let own = self.screen.pop_front();
        own.map_or(Next::Nothing, |(event, _)| Next::Event(event))
    }

    /// What the surfaces had, those first that have lost the focus since.
    fn rest(&mut self) -> Option<E> {
        let mut all = self.surfaces.iter_mut();
        let old = all.find(|s| s.lets_go()).and_then(|s| s.pop(u64::MAX));
        old.or_else(|| self.surfaces.iter_mut().find_map(|s| s.pop(u64::MAX)))
    }
}
