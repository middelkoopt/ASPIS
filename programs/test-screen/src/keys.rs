// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters through the endpoint for input that a test build has, as a
//! keyboard's driver hands them in: each reaches the surface that has the keys,
//! once, and no other. The one that follows the attention key, before the pad
//! has them, reaches nobody.

use alloc::string::String;
use alloc::vec;
use core::cell::RefCell;

use aspis_driver::{Process, say, stay};
use aspis_svg::Op;

use crate::look;
use crate::ops::shows;
use crate::picture::{Picture, SHOWS_PAD, window};
use crate::surface::{Surface, Told};
use crate::{ROOM, expected};

/// HID's keys for the letters.
const fn usage(letter: char) -> u16 {
    letter as u16 - 'a' as u16 + 4
}

/// What was typed into a surface behind the event `after`, until `is` says that
/// this was the last event, which `after` is then.
fn typed(
    w: &mut Surface<'_, ROOM>,
    after: &mut Option<u64>,
    what: &str,
    is: impl Fn(Told) -> bool,
) -> String {
    let got = RefCell::new(String::new());
    let hears = |t| {
        if let Told::Typed(letter) = t {
            got.borrow_mut().push(letter);
        }
        is(t)
    };
    let l = expected(w.listens_after(*after));
    *after = Some(expected(w.hears_on(l, what, hears)));
    got.into_inner()
}

#[inline(never)]
pub fn keys(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::<ROOM>::draw(p, first, |_| ()));
    p.ready();
    let last = |letter| move |t| t == Told::Typed(letter);

    expected(picture.keyboard.press(usage('a')));
    expected(picture.keyboard.press(usage('b')));
    let (mut of_window, mut of_pad) = (None, None);
    let window = typed(&mut picture.a, &mut of_window, "a letter", last('b'));
    assert!(window == "ab", "the window got {} letters", window.len());

    expected(picture.keyboard.attention());
    expected(picture.keyboard.press(usage('x')));
    let mut ops = vec![];
    shows(&mut ops, SHOWS_PAD, picture.pad.number, look::PAD);
    expected(picture.root.sends_once(&ops));
    expected(picture.screen.focus(picture.pad.number));
    let focus = |t| t == Told::Focus(true);
    let mut pad = typed(&mut picture.pad, &mut of_pad, "the pad's focus", focus);
    expected(picture.keyboard.press(usage('y')));
    pad += &typed(
        &mut picture.pad,
        &mut of_pad,
        "a letter for the pad",
        last('y'),
    );
    assert!(pad == "y", "the pad got {} letters", pad.len());

    expected(picture.screen.focus(picture.a.number));
    let mut window = typed(&mut picture.a, &mut of_window, "the focus", focus);
    expected(picture.root.draws(&[Op::Remove { element: SHOWS_PAD }]));
    expected(picture.keyboard.press(usage('c')));
    window += &typed(
        &mut picture.a,
        &mut of_window,
        "a letter after the pad",
        last('c'),
    );
    assert!(window == "c", "the window got {} letters", window.len());

    say!(p, "each letter reached its reader, and no other");
    stay()
}
