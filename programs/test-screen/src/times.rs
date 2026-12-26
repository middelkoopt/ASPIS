// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long things take: from a change to the frame that shows it, and from the
//! attention key to the pad, first while nothing else happens and then among the
//! floods. Each 20 times: the middle one and the worst, on the clock. After each
//! series the test build of Display SVG says what its threads did meanwhile
//! (`programs/display-svg/src/meter.rs`), and the display's driver.
//!
//! Nothing here judges a number.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use aspis_driver::{Process, say, sleep_ms, stay};
use aspis_svg::{Attribute, Kind as Element, Op};

use crate::flood::{Floods, done};
use crate::look::{self, Rect};
use crate::ops::{ink, into_root, px, rect, set, shows};
use crate::picture::{FREE, Picture, now_us, window};
use crate::screen::{ASKS, Kind};
use crate::surface::{Got, Surface, Told};
use crate::{ROOM, expected};

const TIMES: usize = 20;

/// A window full of text, as a terminal has it: 43 rows of 128 letters.
pub const TERMINAL: Rect = [0, 34, 1024, 700];
pub const ROWS: u32 = 43;
pub const LETTERS: usize = 128;
/// Of each row, and of its letters.
const HEIGHT: u32 = 16;
const SIZE: u32 = 13;

/// The rest between two, so that no budget is spent and no rate reached.
const REST_MS: u64 = 100;
/// And around a question to the servers.
const QUIET_MS: u64 = 500;

pub fn row_of(n: usize, letters: usize) -> String {
    let all = (0..letters).map(|i| char::from(b'!' + ((n * 7 + i) % 90) as u8));
    all.collect()
}

pub fn texts(rows: &[String]) -> Vec<Op<'_>> {
    let each = (1..).zip(rows);
    each.map(|(element, text)| Op::Text { element, text })
        .collect()
}

pub fn terminal(w: &mut Surface<'_, ROOM>) -> Got<()> {
    let [_, _, width, height] = TERMINAL;
    let mut ops = vec![];
    rect(
        &mut ops,
        FREE + ROWS,
        [0, 0, width, height],
        [0x10, 0x10, 0x18],
    );
    w.draws(&ops)?;
    for element in 1..=ROWS {
        w.draws(&[
            Op::Create {
                element,
                kind: Element::Text,
            },
            set(element, Attribute::Y(px(element * HEIGHT))),
            set(element, Attribute::FontSize(px(SIZE))),
            set(element, ink(look::TEXT)),
            into_root(element),
        ])?;
    }
    Ok(())
}

/// The time from a change to the frame that shows it.
pub fn change(w: &mut Surface<'_, ROOM>, ops: &[Op<'_>]) -> Got<u64> {
    let heard = w.listens()?;
    let from = now_us();
    let number = w.sends_once(ops)?;
    w.hears_on(
        heard,
        "a change",
        |t| matches!(t, Told::Shown(n) if n >= number),
    )?;
    Ok(now_us() - from)
}

/// The servers say what they did since they were asked last.
fn asks(picture: &mut Picture<'_, ROOM>) -> Got<()> {
    sleep_ms(QUIET_MS);
    picture.keyboard.press(ASKS)?;
    sleep_ms(QUIET_MS);
    Ok(())
}

fn series(
    p: &Process<'_, '_>,
    picture: &mut Picture<'_, ROOM>,
    what: &str,
    mut one: impl FnMut(&mut Picture<'_, ROOM>, usize) -> Got<u64>,
) {
    say!(p, "next: {what}");
    expected(asks(picture));
    let mut took = [0; TIMES];
    for (n, took) in took.iter_mut().enumerate() {
        *took = expected(one(picture, n));
        sleep_ms(REST_MS + 7 * n as u64);
    }
    expected(asks(picture));
    took.sort_unstable();
    let [median, worst] = [took[TIMES / 2], took[TIMES - 1]];
    say!(p, "time: {what}: {median} us, {worst} us at the most");
}

#[inline(never)]
pub fn times(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let made = picture.screen.make(p, 3, Kind::WINDOW, TERMINAL);
    let mut w: Surface<'_, ROOM> = expected(made);
    expected(terminal(&mut w));
    let number = w.number;
    expected(picture.shows(|ops| shows(ops, FREE, number, TERMINAL)));
    expected(picture.opens());
    p.ready();
    let rows = |from| -> Vec<String> {
        let of = |n: u32| row_of(from + n as usize, LETTERS);
        (0..ROWS).map(of).collect()
    };
    expected(change(&mut w, &texts(&rows(0))));

    let last = ROWS;
    series(p, &mut picture, "a letter in a full row", |_, n| {
        let text = row_of(99, LETTERS - TIMES + n);
        change(
            &mut w,
            &[Op::Text {
                element: last,
                text: &text,
            }],
        )
    });
    series(p, &mut picture, "a row of text", |_, n| {
        let text = row_of(n, LETTERS);
        change(
            &mut w,
            &[Op::Text {
                element: last,
                text: &text,
            }],
        )
    });
    series(
        p,
        &mut picture,
        "a window of 1024x700 that scrolls",
        |_, n| change(&mut w, &texts(&rows(n + 1))),
    );
    series(p, &mut picture, "the whole screen", |picture, n| {
        // The root's ground lies under all of it.
        change(&mut picture.root, &[set(1, ink([n as u8, 40, 90]))])
    });
    series(p, &mut picture, "the attention key", |picture, _| {
        let took = picture.attention()?;
        picture.leaves()?;
        Ok(took)
    });

    let mut floods = Floods::make(p, &mut picture);
    let mut ops = vec![];
    floods.shows(&mut ops);
    expected(picture.root.draws(&ops));
    floods.start(p);
    let before = done();
    series(
        p,
        &mut picture,
        "the attention key among floods",
        |picture, _| {
            let took = picture.attention()?;
            picture.leaves()?;
            Ok(took)
        },
    );
    let after = done();
    let [pictures, batches, texts] = [0, 1, 2].map(|i| after[i] - before[i]);
    say!(
        p,
        "the floods drew {pictures} pictures, had {batches} batches checked and {texts} texts measured"
    );
    say!(p, "all is measured");
    stay()
}
