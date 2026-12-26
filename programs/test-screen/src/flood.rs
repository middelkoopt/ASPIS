// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Three clients that ask for as much as they can, all at once, each as fast as
//! it can and on a thread of its own:
//!
//! - **pictures** as dear to draw as one may be, each of the whole surface;
//! - **batches** as dear to check as one may be;
//! - **texts to measure,** as long as one may be.
//!
//! Beside them the window manager answers the attention key as a login does, and
//! measures how long it takes until the pad is on the screen and has the keys.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_display_svg::limits::MEASURED;
use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_raster::{Color, Opacity};
use aspis_svg::{Attribute, Ink, Kind as Element, List, Op, ROOT, Rule, limits};

use crate::look::{self, Rect};
use crate::ops::{into_root, px, rect, set, shows};
use crate::picture::{FREE, Picture, window};
use crate::screen::{ASKS, Kind};
use crate::surface::{Ends, Surface};
use crate::threads::{self, Place};
use crate::{BATCHES_ARENA, HEAP, PICTURES_ARENA, ROOM, TEXTS_ARENA, WIDE, expected};

/// How often the attention key is pressed.
const TIMES: u32 = 20;
/// The longest that may pass from the key to the pad: the worst of 20 on the
/// development Mac in QEMU, 293 ms, times 1.6 for the machines that run the
/// tests on GitHub, times 2.
const BOUND_US: u64 = 940_000;
/// Which of these has its picture taken, and how long the pad stays for it.
const PICTURED: u32 = 10;
const PICTURE_MS: u64 = 3_000;
/// How long the floods go on without the pad, between two times.
const BETWEEN_MS: u64 = 150;

/// What each has done.
static PICTURES: AtomicU64 = AtomicU64::new(0);
static BATCHES: AtomicU64 = AtomicU64::new(0);
static TEXTS: AtomicU64 = AtomicU64::new(0);

/// The width and the height of a surface.
type Size = (u32, u32);

static TO_PICTURES: Place<(Ends, Size)> = Place::new();
static TO_BATCHES: Place<Ends> = Place::new();
static TO_TEXTS: Place<Ends> = Place::new();

extern "C" fn pictures(_: u64) -> ! {
    threads::begin(&TO_PICTURES, |calls, (ends, size)| {
        assert!(HEAP.inner().claim(PICTURES_ARENA), "no heap");
        let mut w: Surface<'_, ROOM> = Surface::new(calls, ends);
        dearest_picture(&mut w, size);
        loop {
            // The lowest of all, so everything is drawn again.
            let n = PICTURES.fetch_add(1, Relaxed);
            let color = Color::rgb(9, 9, n as u8);
            let ink = Attribute::Fill(Ink::Color(color));
            let taken = expected(w.tries_ops(&[set(1, ink)], 0));
            assert!(taken.is_ok(), "a color: {taken:?}");
        }
    })
}

extern "C" fn batches(_: u64) -> ! {
    threads::begin(&TO_BATCHES, |calls, ends| {
        assert!(HEAP.inner().claim(BATCHES_ARENA), "no heap");
        let mut w: Surface<'_, WIDE> = Surface::new(calls, ends);
        dearest_batch(&mut w);
        loop {
            let n = BATCHES.fetch_add(1, Relaxed);
            let color = Attribute::Color(Color::rgb(n as u8, 1, 2));
            let taken = expected(w.tries_ops(&[set(ROOT, color)], 0));
            assert!(taken.is_ok(), "a color: {taken:?}");
        }
    })
}

extern "C" fn texts(_: u64) -> ! {
    threads::begin(&TO_TEXTS, |calls, ends| {
        assert!(HEAP.inner().claim(TEXTS_ARENA), "no heap");
        let mut w: Surface<'_, ROOM> = Surface::new(calls, ends);
        let text = [b'm'; MEASURED];
        let text = core::str::from_utf8(&text).unwrap_or_default();
        loop {
            expected(w.measures(text));
            TEXTS.fetch_add(1, Relaxed);
        }
    })
}

/// Rectangles over all of it, half clear, until one more would be too much
/// work.
pub fn dearest_picture<const BUF: usize>(w: &mut Surface<'_, BUF>, (width, height): Size) {
    for element in 1.. {
        let mut ops = vec![];
        rect(&mut ops, element, [0, 0, width, height], [9, 9, 200]);
        ops.push(set(element, Attribute::FillOpacity(Opacity(0x7fff))));
        if expected(w.tries_ops(&ops, 1)).is_err() {
            return;
        }
    }
}

/// A document whose every element is held against every rule once more by the
/// smallest batch. Nothing of it is seen.
fn dearest_batch<const BUF: usize>(w: &mut Surface<'_, BUF>) {
    /// How many elements one batch makes.
    const AT_ONCE: u32 = 256;
    let classes: Vec<u32> = (0..limits::CLASSES as u32).collect();
    let sets = [Attribute::StrokeWidth(px(2))];
    let rule = Rule {
        kind: None,
        id: None,
        classes: List::new(&classes),
        sets: List::new(&sets),
    };
    let rules = vec![rule; limits::RULES];
    expected(w.draws(&[Op::Sheet(List::new(&rules))]));
    // One more fits.
    let count = (limits::STYLED / limits::RULES) as u32;
    for from in (1..count).step_by(AT_ONCE as usize) {
        let ops: Vec<_> = (from..count.min(from + AT_ONCE))
            .flat_map(|element| {
                [
                    Op::Create {
                        element,
                        kind: Element::Rect,
                    },
                    set(element, Attribute::Class(List::new(&classes))),
                    into_root(element),
                ]
            })
            .collect();
        expected(w.draws(&ops));
    }
}

/// Starts the three. Their surfaces, to show in the root document.
pub struct Floods {
    shown: [(u64, Rect); 2],
    ends: Option<[Ends; 3]>,
}

impl Floods {
    /// Their surfaces, of which the one that is dear to draw is as large as the
    /// console's.
    pub fn make<'p, const BUF: usize>(
        p: &mut Process<'p, '_>,
        picture: &mut Picture<'p, BUF>,
    ) -> Self {
        let (width, height) = picture.screen.size;
        let large = [0, look::CONSOLE_TOP, width, height - look::CONSOLE_TOP];
        let small = look::WINDOWS[0];
        let mut make = |client, at, room| {
            let made = picture.screen.ends(p, client, Kind::WINDOW, at, room);
            expected(made)
        };
        let ends = [
            make(3, large, ROOM),
            make(4, small, WIDE),
            make(5, small, ROOM),
        ];
        let [slow, checked, _] = &ends;
        Floods {
            shown: [(slow.number, large), (checked.number, small)],
            ends: Some(ends),
        }
    }

    pub fn shows(&self, ops: &mut Vec<Op<'_>>) {
        // Beside what a program may have at the first.
        for (element, (surface, at)) in (FREE + 1..).zip(self.shown) {
            shows(ops, element, surface, at);
        }
    }

    /// Returns when each of them has done something ten times.
    pub fn start(&mut self, p: &mut Process<'_, '_>) {
        let Some([slow, checked, measured]) = self.ends.take() else {
            panic!("floods twice");
        };
        let [_, _, width, height] = self.shown[0].1;
        threads::start(p, pictures, &TO_PICTURES, (slow, (width, height)));
        threads::start(p, batches, &TO_BATCHES, checked);
        threads::start(p, texts, &TO_TEXTS, measured);
        let until = now_ms() + STARTS_MS;
        while done().iter().any(|n| *n < 10) {
            assert!(now_ms() < until, "the floods don't begin: {:?}", done());
            sleep_ms(10);
        }
    }
}

/// How long the three have to make their documents, which took 18 s on a laptop.
const STARTS_MS: u64 = 120_000;

/// The pictures, the batches and the texts so far.
pub fn done() -> [u64; 3] {
    [&PICTURES, &BATCHES, &TEXTS].map(|n| n.load(Relaxed))
}

#[inline(never)]
pub fn flood(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let mut floods = Floods::make(p, &mut picture);
    expected(picture.shows(|ops| floods.shows(ops)));
    expected(picture.opens());
    p.ready();
    floods.start(p);
    let before = done();
    say!(p, "the floods have begun");
    let mut took = [0; TIMES as usize];
    for (n, took) in (1..).zip(&mut took) {
        *took = expected(picture.attention());
        say!(p, "the pad came after {took} us");
        assert!(*took <= BOUND_US, "that is more than {BOUND_US} us");
        if n == PICTURED {
            say!(p, "the pad is up for a picture of it");
            sleep_ms(PICTURE_MS);
        }
        expected(picture.leaves());
        // Not always at the same place of a round.
        sleep_ms(BETWEEN_MS + 7 * u64::from(n));
    }
    let after = done();
    took.sort_unstable();
    let [median, worst] = [took[took.len() / 2], took[took.len() - 1]];
    say!(
        p,
        "the pad came after {median} us, and after {worst} us at the most"
    );
    let [pictures, batches, texts] = [0, 1, 2].map(|i| after[i] - before[i]);
    say!(
        p,
        "the floods drew {pictures} pictures, had {batches} batches checked and {texts} texts measured"
    );
    assert!(
        pictures > 0 && batches > 0 && texts > 0,
        "a flood stood still"
    );
    // It says how long it was at one thing.
    expected(picture.keyboard.press(ASKS));
    say!(p, "the attention key was heard each time");
    stay()
}
