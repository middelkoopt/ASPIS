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
static PLANTED: Planted = Planted(
    [0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    [0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    [0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    [0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
    [0x07, 0x00, 0x70, 0x00, 0x00, 0x20],
    [0x70, 0x00, 0x07, 0x00, 0x20, 0x01, 0x00],
    [0x70, 0x00, 0x07, 0x00, 0x01, 0x20],
    [0x00, 0x07, 0x00, 0x70, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01],
    *b"7@planted",
    ['7', '@', 'p', 'l', 'a', 'n', 't', 'e', 'd'],
);
struct Planted(
    [u8; 8],
    [u8; 8],
    [u8; 8],
    [u8; 8],
    [u8; 6],
    [u8; 7],
    [u8; 6],
    [u8; 10],
    [u8; 9],
    [char; 9],
);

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
        core::hint::black_box(&PLANTED);
        Ok(Ears {
            of: [
                p.a.listens()?,
                p.b.listens()?,
                p.pad.listens()?,
                p.root.listens()?,
            ],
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

    /// In the order in which it is to be done.
    fn hears(&mut self, picture: &mut Ours<'_>, all: &mut Vec<(usize, Heard)>) -> Got<bool> {
        let Picture {
            screen,
            root,
            pad,
            a,
            b,
            ..
        } = picture;
        let [of_a, of_b, of_pad, of_root] = &mut self.of;
        let [in_a, in_b, in_pad, in_root] = &mut self.counts;
        let mut any = a.reads(of_a, |e| in_a.takes(e, FIRST, all))?;
        any |= b.reads(of_b, |e| in_b.takes(e, SECOND, all))?;
        any |= pad.reads(of_pad, |e| in_pad.takes(e, PAD, all))?;
        any |= root.reads(of_root, |e| in_root.takes(e, ROOT, all))?;
        let own = &mut self.own;
        any |= screen.reads(&mut self.screen, |e| {
            let heard = match e {
                screen::Event::Is(OfScreen::Attention(_)) => {
                    // A new entry. Of the last one the server wiped what was
                    // left, such as the up of its Enter key.
                    *in_pad = Counts::default();
                    Heard::Attention
                }
                screen::Event::Is(OfScreen::ReservedKey(r)) if r.down => {
                    own.0 += 1;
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
            all.push((ROOT, heard));
        })?;
        let is_new = self.counts != self.said || self.own != self.own_said;
        if is_new && (any || self.at.is_none()) {
            self.at = Some(now_ms() + QUIET_MS);
        }
        Ok(any)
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
    /// Counts what a surface is told, and keeps what somebody acts on.
    fn takes(&mut self, e: Event<'_>, at: usize, all: &mut Vec<(usize, Heard)>) {
        let heard = match e {
            Event::Is(Happening::Key(k)) => {
                match k.action {
                    KeyAction::DOWN => self.down += 1,
                    KeyAction::REPEAT => self.repeated += 1,
                    _ => {
                        self.up += 1;
                        return;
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
            Event::Is(_) => return,
            Event::Lost(n) => {
                self.lost += n;
                Heard::Lost
            }
        };
        all.push((at, heard));
    }
}
