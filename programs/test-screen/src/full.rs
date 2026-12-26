// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every limit of Display SVG's reached at once: all surfaces that there may be,
//! with all pixels, each of which has had both of its pictures drawn, and
//! documents that fill the memory. Then nobody gets any more, and the server
//! still answers the attention key.
//!
//! `fuzz/gate/tests/display_svg_heap.rs` does the same on the host, in arenas of
//! the program's sizes. Here are the pages that it takes, and the time that a
//! shutdown needs to clear them.

use alloc::vec;
use alloc::vec::Vec;

use aspis_display_svg::limits::{MADE, PIXELS};
use aspis_driver::{Process, say, stay};
use aspis_raster::Num;
use aspis_svg::{Attribute, Kind as Element, Op, limits::TEXT_OF_ONE};

use crate::look::{self, Rect};
use crate::ops::{ink, into_root, rect, set, shows};
use crate::picture::{FREE, Picture, window};
use crate::screen::Kind;
use crate::surface::{Surface, Told};
use crate::{ROOM, expected};

/// The first element of the texts, after all others of a document.
const TEXTS: u32 = 100;
/// How far a window lies below the one before it, so that some of each is seen.
const STEP: u32 = 20;

/// Texts out of sight, until one more is refused. How many there are.
fn fills(w: &mut Surface<'_, ROOM>) -> u32 {
    let words = [b'w'; TEXT_OF_ONE];
    let text = core::str::from_utf8(&words).unwrap_or_default();
    for n in 0.. {
        let element = TEXTS + n;
        let ops = [
            Op::Create {
                element,
                kind: Element::Text,
            },
            Op::Text { element, text },
            set(element, Attribute::Y(Num::from_raw(-900 << 12))),
            into_root(element),
        ];
        if let Err(why) = expected(w.tries_ops(&ops, 1)) {
            assert!(why == "over_limit", "a text is refused: {why}");
            return n;
        }
    }
    0
}

/// Draws all of a surface twice, so that both of its pictures have memory. The
/// root document shows it.
fn draws_twice(w: &mut Surface<'_, ROOM>, [_, _, width, height]: Rect) {
    let mut ops = vec![];
    rect(&mut ops, FREE, [0, 0, width, height], [9, 60, 90]);
    let first = expected(w.draws(&ops));
    expected(w.hears("a window", |t| matches!(t, Told::Shown(n) if n >= first)));
    let second = expected(w.draws(&[set(FREE, ink([90, 60, 9]))]));
    expected(w.hears(
        "a window again",
        |t| matches!(t, Told::Shown(n) if n >= second),
    ));
}

#[inline(never)]
pub fn full(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let (width, height) = picture.screen.size;
    let whole = [0, 0, width, height];
    // The pad may have as many pixels as the screen.
    let pad = picture.pad.number;
    assert_eq!(expected(picture.screen.resizes(pad, width, height)), Ok(()));

    // Beside the root, the pad and two windows.
    let count = MADE as u32 - 4;
    let pixels = |[_, _, w, h]: Rect| w * h;
    let left = PIXELS - look::WINDOWS.map(pixels).iter().sum::<u32>();
    let high = left / count / width;
    let mut windows: Vec<(Surface<'_, ROOM>, Rect)> = vec![];
    for n in 0..count {
        let at = [0, look::CONSOLE_TOP + STEP * n, width, high];
        // Two of them for each client.
        let made = picture.screen.make(p, 3 + n / 2, Kind::WINDOW, at);
        windows.push((expected(made), at));
    }
    let more = expected(picture.screen.refuses(9, 1, 1));
    say!(p, "one more surface is refused: {more}");
    let last = picture.a.number;
    let more = expected(picture.screen.resizes(last, width, 2 * high));
    say!(p, "more pixels are refused: {}", more.err().unwrap_or("no"));

    expected(picture.shows(|ops| {
        for (element, (w, at)) in (FREE..).zip(&windows) {
            shows(ops, element, w.number, *at);
        }
    }));
    expected(picture.opens());
    expected(picture.attention());
    draws_twice(&mut picture.pad, whole);
    expected(picture.leaves());
    p.ready();
    for (w, at) in &mut windows {
        draws_twice(w, *at);
    }
    draws_twice(&mut picture.a, look::WINDOWS[0]);
    draws_twice(&mut picture.b, look::WINDOWS[1]);
    say!(p, "all pixels are drawn");

    let mut texts = fills(&mut picture.root) + fills(&mut picture.pad);
    say!(p, "{texts} texts fill the window manager's part");
    texts += fills(&mut picture.a) + fills(&mut picture.b);
    for (w, _) in &mut windows {
        texts += fills(w);
    }
    say!(
        p,
        "{texts} texts of {TEXT_OF_ONE} octets fill the documents"
    );
    let took = expected(picture.attention());
    expected(picture.leaves());
    say!(p, "the pad came after {took} us");
    if picture.keyboard.is_there() {
        expected(picture.keyboard.press(crate::screen::ASKS));
    }
    say!(p, "every limit is reached");
    stay()
}
