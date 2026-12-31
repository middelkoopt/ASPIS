// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The picture ([`look`]), as the window manager and two clients make it.

use alloc::vec;
use alloc::vec::Vec;

use aspis_driver::process::Log;
use aspis_driver::{Process, say, sleep_ms};
use aspis_rt::time;
use aspis_svg::Op;

use crate::ROOM;
use crate::look::{self, Rect};
use crate::ops::{rect, shows, text};
use crate::screen::{Keyboard, Kind, Screen};
use crate::surface::{Got, Surface, Told};

/// How long the kernel's console stays on the screen before there is a root
/// document, for a picture of it.
const BEFORE_MS: u64 = 3_000;

/// The element that shows the pad.
pub const SHOWS_PAD: u32 = 20;
/// The first that a program may use for more.
pub const FREE: u32 = 30;

/// The operations of a window's document.
pub fn window(at: usize) -> Vec<Op<'static>> {
    let mut ops = vec![];
    let [_, _, width, height] = look::WINDOWS[at];
    rect(&mut ops, 1, [0, 0, width, height], look::WINDOW_COLORS[at]);
    text(&mut ops, 2, (16, 40), look::WINDOW_TEXTS[at]);
    ops
}

/// The time since the machine started, in microseconds.
pub fn now_us() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns / 1_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// `BUF` is the room for the first window's requests.
pub struct Picture<'p, const BUF: usize> {
    pub screen: Screen<'p>,
    pub keyboard: Keyboard<'p>,
    pub root: Surface<'p, ROOM>,
    pub pad: Surface<'p, ROOM>,
    pub a: Surface<'p, BUF>,
    pub b: Surface<'p, ROOM>,
    log: Log,
}

impl<'p, const BUF: usize> Picture<'p, BUF> {
    /// The surfaces with their documents, but for the root's. `first` draws the
    /// first window.
    pub fn make(
        p: &mut Process<'p, '_>,
        first: impl FnOnce(&Process<'_, '_>, &mut Surface<'_, BUF>) -> Got<()>,
    ) -> Got<Self> {
        let mut screen = Screen::open(p);
        let (width, height) = screen.size;
        say!(p, "it has the screen, {width}x{height}");
        let whole = [0, 0, width, height];
        let mut a: Surface<'_, BUF> = screen.make(p, 1, Kind::WINDOW, look::WINDOWS[0])?;
        let mut b: Surface<'_, ROOM> = screen.make(p, 2, Kind::WINDOW, look::WINDOWS[1])?;
        let mut pad: Surface<'_, ROOM> = screen.make(p, 0, Kind::PAD, look::PAD)?;
        let root = screen.make(p, 0, Kind::ROOT, whole)?;
        first(p, &mut a)?;
        b.draws(&window(1))?;
        let mut ops = vec![];
        let [_, _, w, h] = look::PAD;
        rect(&mut ops, 1, [0, 0, w, h], look::PAD_COLOR);
        pad.draws(&ops)?;
        Ok(Picture {
            screen,
            keyboard: Keyboard::new(p, (width, height)),
            root,
            pad,
            a,
            b,
            log: p.log(),
        })
    }

    /// The root document, with the pad in it. The screen is locked. `more` adds
    /// to it, from the element [`FREE`] on.
    pub fn shows(&mut self, more: impl FnOnce(&mut Vec<Op<'_>>)) -> Got<()> {
        let (width, height) = self.screen.size;
        let whole: Rect = [0, 0, width, height];
        let mut ops = vec![];
        rect(&mut ops, 1, whole, look::GROUND);
        rect(&mut ops, 2, look::BAR, look::BAR_COLOR);
        text(&mut ops, 3, (8, 22), look::BAR_TEXT);
        if let Some(console) = self.screen.console {
            let at = [0, look::CONSOLE_TOP, width, height - look::CONSOLE_TOP];
            shows(&mut ops, 4, console, at);
        }
        let numbers = [self.a.number, self.b.number];
        for (i, (at, number)) in (0..).zip(look::WINDOWS.into_iter().zip(numbers)) {
            let [x, y, w, h] = at;
            let edge = look::EDGE;
            let around = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
            rect(&mut ops, 10 + 2 * i, around, look::FRAME);
            shows(&mut ops, 11 + 2 * i, number, at);
        }
        more(&mut ops);
        shows(&mut ops, SHOWS_PAD, self.pad.number, look::PAD);
        let drawn = self.root.draws(&ops)?;
        self.root
            .hears("the root document", |t| t == Told::Shown(drawn))
    }

    /// Presses the attention key. Without a keyboard of its own it asks for that in
    /// the log, and waits.
    fn presses_attention(&mut self) -> Got<()> {
        if self.keyboard.is_there() {
            return self.keyboard.attention();
        }
        self.screen.waits_for_attention(&self.log)
    }

    /// Opens the screen, as a login does: the attention key, the pad, and then
    /// the first window.
    pub fn opens(&mut self) -> Got<()> {
        self.presses_attention()?;
        self.screen.focus(self.pad.number)?;
        self.pad
            .hears("the pad's focus", |t| t == Told::Focus(true))?;
        self.leaves()
    }

    /// Presses the attention key and shows the pad, as a login does. How long
    /// it took, in microseconds, until the pad was on the screen and had the
    /// keys: the server says that once both are so.
    pub fn attention(&mut self) -> Got<u64> {
        let heard = self.pad.listens()?;
        let mut ops = vec![];
        shows(&mut ops, SHOWS_PAD, self.pad.number, look::PAD);
        let from = now_us();
        self.presses_attention()?;
        self.root.sends_once(&ops)?;
        self.screen.focus(self.pad.number)?;
        self.pad
            .hears_on(heard, "the pad's focus", |t| t == Told::Focus(true))?;
        Ok(now_us() - from)
    }

    /// Goes from the pad to the first window, and takes the pad away.
    pub fn leaves(&mut self) -> Got<()> {
        self.screen.focus(self.a.number)?;
        self.a
            .hears("the window's focus", |t| t == Told::Focus(true))?;
        let drawn = self.root.draws(&[Op::Remove { element: SHOWS_PAD }])?;
        self.root
            .hears("the open screen", |t| t == Told::Shown(drawn))
    }

    /// All of that, with time for a picture of the screen before it.
    pub fn draw(
        p: &mut Process<'p, '_>,
        first: impl FnOnce(&Process<'_, '_>, &mut Surface<'_, BUF>) -> Got<()>,
        more: impl FnOnce(&mut Vec<Op<'_>>),
    ) -> Got<Self> {
        let mut picture = Picture::make(p, first)?;
        // Nothing on the screen has changed so far.
        say!(p, "there is no root document yet");
        sleep_ms(BEFORE_MS);
        picture.shows(more)?;
        say!(p, "the root document is on the screen, and it is locked");
        picture.opens()?;
        Ok(picture)
    }
}
