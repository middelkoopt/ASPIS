// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager and its clients in one, for the boot test of Display SVG
//! (C45a, step D3). A surface reaches a program only by the window manager's
//! hand, and nobody hands one on yet. Each window has a client number of its
//! own, as another program's would.
//!
//! **The picture** ([`look`]) is one that `xtask` can check: a root document
//! with a bar and two frames, a window with text in each, and the console's
//! surface below the bar and behind the windows.
//!
//! The variable `does` says what it does:
//!
//! | `does` | What |
//! |---|---|
//! | `draw` | The picture, which then stays |
//! | `wait` | Opens the screen and makes a window, but no root document |
//! | `large` | The same picture, with a batch of exactly 64 KiB for the first window, and then one that is 64 octets longer |
//!
//! **It presses the attention key itself,** through the endpoint that only a
//! test build of Display SVG has: the screen starts locked, and shows no
//! client's window and no console until a person has pressed that key.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-screen is a test program: `cargo xtask boot-test` builds it");

extern crate alloc;

mod look;
mod screen;
mod surface;

use alloc::vec;
use alloc::vec::Vec;

use aspis_call::MAX_INLINE;
use aspis_display_svg::batch;
use aspis_display_svg::limits::BATCH;
use aspis_driver::{Process, say, sleep_ms, stay};
use aspis_raster::{Color, Num};
use aspis_rt::heap::{Arenas, Clearing, ThreadPointer};
use aspis_rt::start::Start;
use aspis_svg::{Attribute, Ink, Kind as Element, Op, ROOT};

use look::{Rect, Rgb};
use screen::{Keyboard, Kind, Screen};
use surface::{Surface, Told, fill};

const HEAP_OCTETS: usize = 1 << 20;

#[global_allocator]
static HEAP: Clearing<Arenas<ThreadPointer, HEAP_OCTETS, 0>> = Clearing::new(Arenas::new());

/// Room for the batches of the picture.
const ROOM: usize = 8 << 10;
/// And for one of 64 KiB and more, with what is around it.
const WIDE: usize = BATCH + ROOM;

const _: () = assert!(ROOM > MAX_INLINE);

/// How long the kernel's console stays on the screen before there is a root
/// document, for a picture of it.
const BEFORE_MS: u64 = 3_000;
/// How long the console's text has to come, after the frame that shows its
/// surface.
const TEXT_MS: u64 = 3_000;

fn main(start: &mut Start<'_>) -> u64 {
    aspis_driver::with(start, "test-screen", run)
}

aspis_rt::entry!(main);

fn run(p: &mut Process<'_, '_>) -> u64 {
    assert!(HEAP.inner().claim().is_some(), "no heap");
    match p.text("does") {
        "draw" => draw::<ROOM>(p, |_, w| window(w, 0)),
        "large" => draw::<WIDE>(p, large),
        "wait" => wait(p),
        other => panic!("no such behavior: {other}"),
    }
}

/// So many pixels.
fn px(n: u32) -> Num {
    match i32::try_from(n).map(Num::whole) {
        Ok(Ok(n)) => n,
        _ => panic!("{n} pixels"),
    }
}

fn ink([r, g, b]: Rgb) -> Attribute<'static> {
    Attribute::Fill(Ink::Color(Color::rgb(r, g, b)))
}

fn set<'a>(element: u32, value: Attribute<'a>) -> Op<'a> {
    Op::Set { element, value }
}

fn into_root(element: u32) -> Op<'static> {
    Op::Insert {
        element,
        into: ROOT,
        before: None,
    }
}

fn place<'a>(element: u32, [x, y, width, height]: Rect) -> [Op<'a>; 4] {
    [
        set(element, Attribute::X(px(x))),
        set(element, Attribute::Y(px(y))),
        set(element, Attribute::Width(px(width))),
        set(element, Attribute::Height(px(height))),
    ]
}

/// A rectangle in the document.
fn rect(ops: &mut Vec<Op<'_>>, element: u32, at: Rect, color: Rgb) {
    let kind = Element::Rect;
    ops.push(Op::Create { element, kind });
    ops.extend(place(element, at));
    ops.extend([set(element, ink(color)), into_root(element)]);
}

/// A line of text, whose letters stand on `y`.
fn text<'a>(ops: &mut Vec<Op<'a>>, element: u32, (x, y): (u32, u32), text: &'a str) {
    let kind = Element::Text;
    ops.extend([
        Op::Create { element, kind },
        set(element, Attribute::X(px(x))),
        set(element, Attribute::Y(px(y))),
        set(element, Attribute::FontSize(px(16))),
        set(element, ink(look::TEXT)),
        Op::Text { element, text },
        into_root(element),
    ]);
}

/// An element that shows a surface.
fn shows(ops: &mut Vec<Op<'_>>, element: u32, surface: u64, at: Rect) {
    let kind = Element::Surface;
    ops.push(Op::Create { element, kind });
    ops.extend(place(element, at));
    ops.extend([
        set(element, Attribute::Surface(surface)),
        into_root(element),
    ]);
}

/// The operations of a window's document.
fn window_ops(at: usize) -> Vec<Op<'static>> {
    let mut ops = vec![];
    let [_, _, width, height] = look::WINDOWS[at];
    rect(&mut ops, 1, [0, 0, width, height], look::WINDOW_COLORS[at]);
    text(&mut ops, 2, (16, 40), look::WINDOW_TEXTS[at]);
    ops
}

fn window<const BUF: usize>(w: &mut Surface<'_, BUF>, at: usize) {
    w.draws(&window_ops(at));
}

/// The first window's document in a batch that is as long as one may be, and
/// then one that is longer.
fn large(p: &Process<'_, '_>, w: &mut Surface<'_, WIDE>) {
    /// It shows nothing.
    const WORDS: u32 = 4;
    let mut ops = window_ops(0);
    rect(&mut ops, 3, look::LARGE, look::LARGE_COLOR);
    ops.extend([
        Op::Create {
            element: WORDS,
            kind: Element::Desc,
        },
        into_root(WORDS),
    ]);
    let Some(mut octets) = batch::write(&ops) else {
        panic!("the interface has no form for a batch");
    };
    fill(&mut octets, WORDS, BATCH);
    w.changes(&octets);
    say!(p, "a batch of {} octets is taken", octets.len());
    fill(&mut octets, WORDS, BATCH + 64);
    let long = octets.len();
    say!(
        p,
        "one of {long} is refused by its server: {}",
        w.sends_unchecked(&octets)
    );
    say!(
        p,
        "one of {long} is refused by its client: {}",
        w.sends(&octets)
    );
}

/// The whole picture. `first` draws the first window.
fn draw<const BUF: usize>(
    p: &mut Process<'_, '_>,
    first: impl FnOnce(&Process<'_, '_>, &mut Surface<'_, BUF>),
) -> u64 {
    let mut screen = Screen::open(p);
    let (width, height) = screen.size;
    say!(p, "it has the screen, {width}x{height}");
    let whole = [0, 0, width, height];
    let mut a: Surface<'_, BUF> = screen.make(p, 1, Kind::WINDOW, look::WINDOWS[0]);
    let mut b: Surface<'_, ROOM> = screen.make(p, 2, Kind::WINDOW, look::WINDOWS[1]);
    let mut pad: Surface<'_, ROOM> = screen.make(p, 0, Kind::PAD, look::PAD);
    let mut root: Surface<'_, ROOM> = screen.make(p, 0, Kind::ROOT, whole);
    first(p, &mut a);
    window(&mut b, 1);
    let mut ops = vec![];
    let [_, _, w, h] = look::PAD;
    rect(&mut ops, 1, [0, 0, w, h], look::PAD_COLOR);
    pad.draws(&ops);
    // Nothing on the screen has changed so far.
    say!(p, "there is no root document yet");
    sleep_ms(BEFORE_MS);

    /// The element that shows the pad.
    const SHOWS_PAD: u32 = 20;
    let mut ops = vec![];
    rect(&mut ops, 1, whole, look::GROUND);
    rect(&mut ops, 2, look::BAR, look::BAR_COLOR);
    text(&mut ops, 3, (8, 22), look::BAR_TEXT);
    if let Some(console) = screen.console {
        let at = [0, look::CONSOLE_TOP, width, height - look::CONSOLE_TOP];
        shows(&mut ops, 4, console, at);
    }
    for (i, (at, number)) in (0..).zip(look::WINDOWS.into_iter().zip([a.number, b.number])) {
        let [x, y, w, h] = at;
        let edge = look::EDGE;
        let around = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
        rect(&mut ops, 10 + 2 * i, around, look::FRAME);
        shows(&mut ops, 11 + 2 * i, number, at);
    }
    shows(&mut ops, SHOWS_PAD, pad.number, look::PAD);
    let drawn = root.draws(&ops);
    root.hears("the root document", |t| t == Told::Shown(drawn));
    say!(p, "the root document is on the screen, and it is locked");

    let mut keyboard = Keyboard::new(p);
    keyboard.attention();
    screen.focus(pad.number);
    pad.hears("the pad's focus", |t| t == Told::Focus(true));
    screen.focus(a.number);
    a.hears("the window's focus", |t| t == Told::Focus(true));
    let drawn = root.draws(&[Op::Remove { element: SHOWS_PAD }]);
    root.hears("the open screen", |t| t == Told::Shown(drawn));
    sleep_ms(TEXT_MS);
    say!(p, "its picture is on the screen");
    p.ready();
    stay()
}

/// Shows nothing at all.
fn wait(p: &mut Process<'_, '_>) -> u64 {
    let mut screen = Screen::open(p);
    let mut a: Surface<'_, ROOM> = screen.make(p, 1, Kind::WINDOW, look::WINDOWS[0]);
    window(&mut a, 0);
    say!(p, "it has the screen, and shows nothing");
    p.ready();
    stay()
}
