// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The picture through the ends of others' runs: the display's driver's, which
//! this program doesn't notice, and Display SVG's, after which it opens the
//! screen again and draws all of it anew.
//!
//! **It goes on changing the picture**, twice a second. Each beat paints the
//! next cell of a strip ([`look::STRIP`]) in the color of its lap, and waits
//! until it is shown. So a frame that is lost on its way to the glass leaves a
//! cell of the lap before in the middle of this one's.

use core::convert::Infallible;

use aspis_driver::{Process, say, sleep_ms};
use aspis_svg::Op;

use crate::ROOM;
use crate::look;
use crate::ops::{ink, rect, set};
use crate::picture::{FREE, Picture, window};
use crate::surface::{Got, Lost, Told};

const BEAT_MS: u64 = 500;

#[inline(never)]
pub fn hold(p: &mut Process<'_, '_>) -> u64 {
    let mut is_ready = false;
    loop {
        let Err(Lost) = holds(p, &mut is_ready);
        say!(p, "its server is gone, and its picture with it");
    }
}

#[inline(never)]
fn holds(p: &mut Process<'_, '_>, is_ready: &mut bool) -> Got<Infallible> {
    let cells = 0..look::CELLS;
    let strip = |ops: &mut alloc::vec::Vec<Op<'_>>| {
        for cell in cells.clone() {
            rect(ops, FREE + cell, look::cell(cell), look::LAPS[1]);
        }
    };
    let mut picture = Picture::<ROOM>::draw(p, |_, w| w.draws(&window(0)).map(|_| ()), strip)?;
    say!(p, "its picture is on the screen");
    if !core::mem::replace(is_ready, true) {
        p.ready();
    }
    for lap in look::LAPS.into_iter().cycle() {
        for cell in cells.clone() {
            let drawn = picture.root.draws(&[set(FREE + cell, ink(lap))])?;
            picture
                .root
                .hears("a beat", |t| matches!(t, Told::Shown(n) if n >= drawn))?;
            say!(p, "beat {cell} is on the screen");
            sleep_ms(BEAT_MS);
        }
    }
    unreachable!("the laps don't end")
}
