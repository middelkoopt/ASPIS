// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a letter takes from a keyboard to the screen: 20 letters while
//! nothing else happens, and 20 while another client's window scrolls as fast as
//! it can. A run's script types them, one after the other.
//!
//! This says when it heard of each letter, when it had sent the change that has
//! the letter, and when that was on the screen. The test build of Display SVG
//! says when the driver took the key from the device
//! (`programs/display-svg/src/meter.rs`). Both go by the same clock, and
//! `xtask/src/letters.rs` joins the two. Nobody says which letter it was.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_svg::{Op, ROOT};

use crate::look;
use crate::ops::{shows, text};
use crate::picture::{FREE, Picture, now_us, window};
use crate::screen::Kind;
use crate::surface::{Ends, Got, Listening, Surface, Told};
use crate::threads::{self, Place};
use crate::times::{LETTERS, ROWS, TERMINAL, change, row_of, terminal, texts};
use crate::{BATCHES_ARENA, HEAP, ROOM, expected};

/// How many letters each series has. The script types as many.
const TIMES: usize = 20;
/// The element of the window that has the letters.
const LINE: u32 = 10;
/// The element of the root document that shows the first window's frame.
const FRAME: u32 = 10;
/// How long a series may take. The script needs 12 s for its letters.
const TYPED_MS: u64 = 120_000;
/// How long the other client has to begin.
const STARTS_MS: u64 = 60_000;

/// The changes of the window that scrolls which were on the screen.
static SCROLLED: AtomicU64 = AtomicU64::new(0);
static TO_SCROLL: Place<Ends> = Place::new();

extern "C" fn scrolls(_: u64) -> ! {
    threads::begin(&TO_SCROLL, |calls, ends| {
        assert!(HEAP.inner().claim(BATCHES_ARENA), "no heap");
        let mut w: Surface<'_, ROOM> = Surface::new(calls, ends);
        expected(terminal(&mut w));
        loop {
            let from = SCROLLED.load(Relaxed) as usize;
            let rows: Vec<String> = (0..ROWS as usize)
                .map(|n| row_of(from + n, LETTERS))
                .collect();
            expected(change(&mut w, &texts(&rows)));
            SCROLLED.fetch_add(1, Relaxed);
        }
    })
}

/// One letter's times, in microseconds, and the change that has it.
struct Letter {
    change: u64,
    heard: u64,
    sent: u64,
    shown: Option<u64>,
}

/// Has this many letters typed into the window, and says how long each took.
fn series(
    p: &Process<'_, '_>,
    w: &mut Surface<'_, ROOM>,
    heard: &mut Listening,
    what: &str,
) -> Got<()> {
    say!(p, "next: {TIMES} letters, {what}");
    let until = now_ms() + TYPED_MS;
    let mut line = String::with_capacity(TIMES);
    let mut all: Vec<Letter> = vec![];
    while all.len() < TIMES || all.iter().any(|l| l.shown.is_none()) {
        // More than one, if the host was slow.
        let mut typed = vec![];
        w.awaits(heard, |t| match t {
            Told::Typed(letter) => typed.push((letter, now_us())),
            Told::Shown(number) => {
                let waits = |l: &&mut Letter| l.shown.is_none() && l.change <= number;
                for l in all.iter_mut().filter(waits) {
                    l.shown = Some(now_us());
                }
            }
            _ => {}
        })?;
        if typed.is_empty() {
            assert!(now_ms() < until, "the letters don't come");
            continue;
        }
        line.extend(typed.iter().map(|(letter, _)| letter));
        let element = LINE;
        let change = w.sends_once(&[Op::Text {
            element,
            text: &line,
        }])?;
        w.puts_cursor(Some(cursor(line.chars().count() as u32)))?;
        let sent = now_us();
        all.extend(typed.iter().map(|&(_, heard)| Letter {
            change,
            heard,
            sent,
            shown: None,
        }));
    }
    for l in &all {
        let after = |t: u64| t.saturating_sub(l.heard);
        say!(
            p,
            "a letter was heard of at {} us, sent after {} us and shown after {} us",
            l.heard,
            after(l.sent),
            after(l.shown.unwrap_or(l.heard))
        );
    }
    say!(p, "its {TIMES} letters are on the screen, {what}");
    Ok(())
}

/// The text cursor behind so many letters.
fn cursor(letters: u32) -> look::Rect {
    let ((width, height), (x, y)) = (look::CURSOR, look::LINES_AT);
    [x + letters * width, y - look::ABOVE, width, height]
}

#[inline(never)]
pub fn echo(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| {
        let mut ops = window(0);
        text(&mut ops, LINE, look::LINES_AT, "");
        w.draws(&ops).map(|_| ())
    };
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let ends = expected(picture.screen.ends(p, 3, Kind::WINDOW, TERMINAL, ROOM));
    let number = ends.number;
    expected(picture.shows(|ops| {
        shows(ops, FREE, number, TERMINAL);
        // It lies below the windows.
        ops.pop();
        ops.push(Op::Insert {
            element: FREE,
            into: ROOT,
            before: Some(FRAME),
        });
    }));
    p.ready();
    expected(picture.opens());
    let mut heard = expected(picture.a.listens());
    expected(series(p, &mut picture.a, &mut heard, "and nothing else"));

    threads::start(p, scrolls, &TO_SCROLL, ends);
    let until = now_ms() + STARTS_MS;
    while SCROLLED.load(Relaxed) < 5 {
        assert!(now_ms() < until, "the other client doesn't begin");
        sleep_ms(10);
    }
    let before = SCROLLED.load(Relaxed);
    expected(series(
        p,
        &mut picture.a,
        &mut heard,
        "while another client scrolls",
    ));
    let rows = SCROLLED.load(Relaxed) - before;
    assert!(rows > 0, "the other client stood still");
    say!(p, "the other client scrolled {rows} times meanwhile");
    stay()
}
