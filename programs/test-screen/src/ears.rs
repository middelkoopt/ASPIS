// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the window manager and its clients are told, all of it, for the
//! behaviors that take keys from a real keyboard.
//!
//! **It counts, and says nothing else of a key:** how many went down and up at
//! each surface, how many repeated, and how many were lost. A line comes once a
//! surface was quiet for [`QUIET_MS`]. Never a letter, nor which key it was.
//! The window manager's own keys are no secret, and are said by name.
//!
//! **What a key was in is overwritten** after each pass ([`Ears::pass`]), since a
//! run looks for it in all of the machine's memory.

use alloc::vec::Vec;

use aspis_crypto::stack;
use aspis_dm::order::{Before, Next, Order};
use aspis_driver::{Process, now_ms, say};
use aspis_interfaces::aspis::screen::v1::types::Happening as OfScreen;
use aspis_interfaces::aspis::surface::v1::types::{Happening, KeyAction, PointerAction};

use crate::ROOM;
use crate::picture::Picture;
use crate::screen;
use crate::surface::{Event, Got, Listening};

/// How long nothing may come before the counts are said. The input device's
/// driver has overwritten its own copies by then, and what was typed is on the
/// screen.
const QUIET_MS: u64 = 500;

/// The press of a key that no run types, in each form that an event has on its
/// way, and letters that no run types. The run that searches the memory must find
/// them, or its search is no good (`xtask/src/typed.rs`).
#[rustfmt::skip]
static PLANTED: [&[u8]; 9] = [
    &[0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    &[0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x00, 0x20],
    &[0x70, 0x00, 0x07, 0x00, 0x20, 0x01, 0x00],
    &[0x70, 0x00, 0x07, 0x00, 0x01, 0x20],
    &[0x00, 0x07, 0x00, 0x70, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01],
    b"7@planted",
];
static PLANTED_CHARS: [char; 9] = ['7', '@', 'p', 'l', 'a', 'n', 't', 'e', 'd'];

/// How much of the stack is overwritten after a pass.
const WIPED: usize = 64 << 10;

/// The surfaces, by their places here.
pub const FIRST: usize = 0;
pub const SECOND: usize = 1;
pub const PAD: usize = 2;
pub const ROOT: usize = 3;
pub const NAMES: [&str; 4] = [
    "the first window",
    "the second window",
    "the pad",
    "the root document",
];

/// What a surface is told that somebody acts on.
#[derive(Clone, Copy)]
pub enum Heard {
    /// A key went down there, or repeats.
    Key {
        usage: u32,
        letter: Option<char>,
    },
    Focus(bool),
    /// The left button went down on this element.
    Press(Option<u32>),
    /// Keys are missing.
    Lost,
    /// For the window manager: the attention key.
    Attention,
    /// One of its own keys went down.
    Own {
        usage: u32,
        modifiers: u8,
    },
    /// A button went down in this window, which doesn't have the focus.
    Clicked(u64),
}

/// What of its keys a surface was told.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    down: u64,
    up: u64,
    lost: u64,
    repeated: u64,
}

pub struct Ears {
    of: [Listening; 4],
    /// The surfaces' numbers.
    numbers: [u64; 4],
    order: Order<(usize, Heard)>,
    screen: Listening,
    counts: [Counts; 4],
    said: [Counts; 4],
    /// The window manager's own keys, down and up.
    own: (u64, u64),
    own_said: (u64, u64),
    /// When the counts are said.
    at: Option<u64>,
}

type Ours<'p> = Picture<'p, ROOM>;

impl Ears {
    pub fn new(p: &mut Ours<'_>) -> Got<Self> {
        // It reads them, so that they stay in the program.
        core::hint::black_box((&PLANTED, &PLANTED_CHARS));
        let of = [
            p.a.listens()?,
            p.b.listens()?,
            p.pad.listens()?,
            p.root.listens()?,
        ];
        let numbers = [p.a.number, p.b.number, p.pad.number, p.root.number];
        let mut order = Order::new();
        for (number, of) in numbers.iter().zip(&of) {
            order.listens(*number, of.after());
        }
        Ok(Ears {
            of,
            numbers,
            order,
            screen: p.screen.listens()?,
            counts: [Counts::default(); 4],
            said: [Counts::default(); 4],
            own: (0, 0),
            own_said: (0, 0),
            at: None,
        })
    }

    /// Reads what has come and has `acts` do what it wants with it, and then
    /// overwrites all that a key was in. Whether anything came.
    pub fn pass(
        &mut self,
        picture: &mut Ours<'_>,
        acts: impl FnOnce(&mut Ours<'_>, &[(usize, Heard)]) -> Got<()>,
    ) -> Got<bool> {
        let any = stack::wiped::<WIPED, _>(|| {
            // The heap clears it when it is given back.
            let mut heard = Vec::new();
            let any = self.hears(picture, &mut heard)?;
            acts(picture, &heard)?;
            Ok(any)
        });
        picture.a.forgets();
        picture.b.forgets();
        picture.pad.forgets();
        picture.root.forgets();
        picture.screen.forgets();
        any
    }

    /// All that has come, in the order in which it was typed.
    fn hears(&mut self, picture: &mut Ours<'_>, all: &mut Vec<(usize, Heard)>) -> Got<bool> {
        let mut any = self.pulls_all(picture)?;
        loop {
            match self.order.step() {
                Next::Event(e) => all.push(e),
                Next::Pull(number) => {
                    let at = self.numbers.iter().position(|n| *n == number);
                    any |= self.pulls(picture, at.unwrap_or(ROOT))?;
                }
                Next::Again => any |= self.pulls_all(picture)?,
                Next::Nothing => break,
            }
        }
        let is_new = self.counts != self.said || self.own != self.own_said;
        if is_new && (any || self.at.is_none()) {
            self.at = Some(now_ms() + QUIET_MS);
        }
        Ok(any)
    }

    /// The surfaces first, and then the screen, or the two have no order.
    fn pulls_all(&mut self, picture: &mut Ours<'_>) -> Got<bool> {
        let mut any = false;
        for at in 0..NAMES.len() {
            any |= self.pulls(picture, at)?;
        }
        let (order, own) = (&mut self.order, &mut self.own);
        let in_pad = &mut self.counts[PAD];
        any |= picture.screen.reads(&mut self.screen, |_, e| {
            let mut before = None;
            let heard = match e {
                screen::Event::Is(OfScreen::Attention(_)) => {
                    // A new entry. Of the last one the server wiped what was
                    // left, such as the up of its Enter key.
                    *in_pad = Counts::default();
                    Heard::Attention
                }
                screen::Event::Is(OfScreen::ReservedKey(r)) if r.down => {
                    own.0 += 1;
                    before = Some(Before {
                        surface: r.surface,
                        after: r.after,
                    });
                    Heard::Own {
                        usage: r.key.usage,
                        modifiers: r.key.modifiers.0,
                    }
                }
                screen::Event::Is(OfScreen::ReservedKey(_)) => {
                    own.1 += 1;
                    return;
                }
                screen::Event::Is(OfScreen::Clicked(c)) => Heard::Clicked(c.surface),
                screen::Event::Is(_) => return,
                screen::Event::Lost => Heard::Lost,
            };
            order.screen((ROOT, heard), before);
        })?;
        Ok(any)
    }

    fn pulls(&mut self, picture: &mut Ours<'_>, at: usize) -> Got<bool> {
        let surface = match at {
            FIRST => &mut picture.a,
            SECOND => &mut picture.b,
            PAD => &mut picture.pad,
            _ => &mut picture.root,
        };
        let (order, counts) = (&mut self.order, &mut self.counts[at]);
        let number = self.numbers[at];
        surface.reads(&mut self.of[at], |position, e| {
            let heard = counts.takes(e).map(|heard| (at, heard));
            let lets_go = matches!(heard, Some((_, Heard::Focus(false))));
            order.surface(number, position, heard, lets_go);
        })
    }

    /// Says the counts once it is time.
    pub fn says(&mut self, p: &Process<'_, '_>) {
        if self.at.is_none_or(|at| now_ms() < at) {
            return;
        }
        self.at = None;
        for ((name, now), said) in NAMES.into_iter().zip(self.counts).zip(&mut self.said) {
            if core::mem::replace(said, now) != now {
                say!(
                    p,
                    "{name}: {} down, {} up, {} lost, {} repeated",
                    now.down,
                    now.up,
                    now.lost,
                    now.repeated
                );
            }
        }
        if core::mem::replace(&mut self.own_said, self.own) != self.own {
            say!(p, "its own keys: {} down, {} up", self.own.0, self.own.1);
        }
    }
}

impl Counts {
    /// Counts what a surface is told, and gives what somebody acts on.
    fn takes(&mut self, e: Event<'_>) -> Option<Heard> {
        Some(match e {
            Event::Is(Happening::Key(k)) => {
                match k.action {
                    KeyAction::DOWN => self.down += 1,
                    KeyAction::REPEAT => self.repeated += 1,
                    _ => {
                        self.up += 1;
                        return None;
                    }
                }
                Heard::Key {
                    usage: k.usage,
                    letter: k.text.chars().next(),
                }
            }
            Event::Is(Happening::Focus(f)) => Heard::Focus(f.held),
            Event::Is(Happening::Pointer(p))
                if (p.action, p.button) == (PointerAction::DOWN, 1) =>
            {
                Heard::Press(p.element)
            }
            Event::Is(_) => return None,
            Event::Lost(n) => {
                self.lost += n;
                Heard::Lost
            }
        })
    }
}
