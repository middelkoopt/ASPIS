// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program that asks for a passphrase where none belongs: a window with the
//! text `Passphrase:` has the focus. **After F12 this window manager does
//! nothing at all.** So whatever the screen shows then, and whoever gets the
//! letters that are typed, is Display SVG's own doing.

use aspis_driver::{Process, say, sleep_ms};
use aspis_svg::Op;

use crate::ears::{Ears, Heard, NAMES, PAD};
use crate::expected;
use crate::look;
use crate::picture::SHOWS_PAD;
use crate::typing::make;

/// How soon it looks again when nothing came.
const PAUSE_MS: u64 = 5;
/// How long the server has for a frame before this says that something happened,
/// for a picture of it. That nobody waits so long for the screen to go dark is
/// for `flood` to show.
const SHOWN_MS: u64 = 1_000;

#[inline(never)]
pub fn trick(p: &mut Process<'_, '_>) -> u64 {
    let mut picture = make(p, [look::TRICK, look::WINDOW_TEXTS[1]], "Press F12 twice.");
    let mut ears = expected(Ears::new(&mut picture));
    say!(p, "it waits for F12");
    p.ready();
    // The pad is in the root document already.
    let mut pressed = 0;
    loop {
        let any = ears.pass(&mut picture, |picture, heard| {
            for (at, heard) in heard {
                match heard {
                    Heard::Attention if pressed == 0 => {
                        pressed = 1;
                        picture.screen.focus(picture.pad.number)?;
                    }
                    Heard::Attention => {
                        pressed += 1;
                        sleep_ms(SHOWN_MS);
                        say!(p, "F12 was pressed {pressed} times, and it does nothing");
                    }
                    // The entry is over, and the pad goes away.
                    Heard::Focus(true) if *at == PAD => {
                        picture.screen.focus(picture.a.number)?;
                        let gone = [Op::Remove { element: SHOWS_PAD }];
                        picture.root.draws(&gone)?;
                    }
                    Heard::Focus(true) => {
                        sleep_ms(SHOWN_MS);
                        say!(p, "{} has the focus", NAMES[*at]);
                    }
                    _ => {}
                }
            }
            Ok(())
        });
        ears.says(p);
        if !expected(any) {
            sleep_ms(PAUSE_MS);
        }
    }
}
