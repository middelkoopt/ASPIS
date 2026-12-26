// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Judges what the runs of Display SVG show on the screen (C45a;
//! `programs/test-screen`, whose numbers these are).

use std::fs;
use std::path::Path;

use crate::ppm::Ppm;
use crate::screen_text::Reader;

#[allow(dead_code, reason = "the program uses the rest")]
#[path = "../../programs/test-screen/src/look.rs"]
mod look;

use look::{Rect, Rgb};

/// The ground of the kernel's console.
const CONSOLE: Rgb = [0x14, 0x18, 0x1f];

type Judged = Result<(), String>;

fn read(run: &Path, name: &str) -> Result<Ppm, String> {
    let path = run.join(name);
    let of = |e: String| format!("{}: {e}", path.display());
    let file = fs::read(&path).map_err(|e| of(e.to_string()))?;
    Ppm::parse(&file).map_err(of)
}

/// Whether each pixel of a rectangle is this color, or, where a text lies on
/// it, a mix of this color and the text's.
fn has(p: &Ppm, what: &str, [x, y, w, h]: Rect, color: Rgb) -> Judged {
    let (x, y) = (x as usize, y as usize);
    let part = || (y..y + h as usize).flat_map(|y| &p.row(y)[x..x + w as usize]);
    match part().find(|c| **c != color) {
        None => Ok(()),
        Some(c) => Err(format!("{what} has {c:02x?}, and not only {color:02x?}")),
    }
}

/// Whether there is text on this ground, whose own color is among its pixels.
fn has_text(p: &Ppm, what: &str, [x, y, w, h]: Rect, ground: Rgb) -> Judged {
    let (x, y) = (x as usize, y as usize);
    let part = || (y..y + h as usize).flat_map(|y| &p.row(y)[x..x + w as usize]);
    let count = |color: Rgb| part().filter(|c| **c == color).count();
    match (count(ground), count(look::TEXT)) {
        (g, t) if g > t && t > 10 => Ok(()),
        counts => Err(format!(
            "{what}: {counts:?} pixels of the ground and the text"
        )),
    }
}

/// The part of the console's surface that no window hides.
const LEFT: Rect = [
    0,
    look::CONSOLE_TOP,
    look::WINDOWS[0][0] - look::EDGE,
    768 - look::CONSOLE_TOP,
];

/// The bar, the frames, the windows and the ground between the bar and the
/// console. The first window has the rectangle of a long batch or not.
fn stand_ins(p: &Ppm, large: bool) -> Judged {
    if (p.width, p.height) != (1024, 768) {
        return Err(format!("a screen of {}x{}", p.width, p.height));
    }
    let [_, _, width, bar] = look::BAR;
    has(
        p,
        "the bar's end",
        [600, 0, width - 600, bar],
        look::BAR_COLOR,
    )?;
    has_text(p, "the bar's text", [0, 0, 400, bar], look::BAR_COLOR)?;
    let between = [0, bar, width, look::CONSOLE_TOP - bar];
    has(p, "the ground", between, look::GROUND)?;
    for (i, ([x, y, w, h], color)) in
        (look::WINDOWS.into_iter().zip(look::WINDOW_COLORS)).enumerate()
    {
        let edge = look::EDGE;
        for [x, y, w, h] in [
            [x - edge, y - edge, w + 2 * edge, edge],
            [x - edge, y + h, w + 2 * edge, edge],
            [x - edge, y, edge, h],
            [x + w, y, edge, h],
        ] {
            has(p, "a frame", [x, y, w, h], look::FRAME)?;
        }
        has_text(p, "a window's text", [x, y, w, 60], color)?;
        let below = [x, y + 60, w, h - 60];
        if i == 0 && large {
            let [lx, ly, lw, lh] = look::LARGE;
            let there = [x + lx, y + ly, lw, lh];
            has(p, "what the long batch draws", there, look::LARGE_COLOR)?;
        } else {
            has(p, "a window", below, color)?;
        }
    }
    Ok(())
}

/// The text rows of the console, whose cells are where the kernel had them. The
/// first is the kernel's first text row.
fn text(p: &Ppm) -> Result<Vec<String>, String> {
    Ok(Reader::built()?.rows(p, CONSOLE, look::CONSOLE_TOP as usize))
}

/// The screen is the kernel's console, with its title and what it wrote.
pub fn kernels_console(p: &Ppm) -> Judged {
    let rows = text(p)?;
    match rows.iter().any(|r| r.contains(SAID)) {
        true => Ok(()),
        false => Err(format!("no \"{SAID}\" of the kernel's: {rows:#?}")),
    }
}

/// What the console says in every boot. It leaves out what the UART has before a
/// record.
const SAID: &str = " cores online";

/// The pictures of the run `screen`: the kernel's console before the claim, the
/// stand-in's picture after it, and the same when the machine is off.
pub fn the_picture(run: &Path) -> Judged {
    let before = read(run, "console.ppm")?;
    kernels_console(&before)?;
    let picture = read(run, "picture.ppm")?;
    stand_ins(&picture, false)?;
    let after = read(run, "after.ppm")?;
    if picture != after {
        return Err("something was drawn after the claim".into());
    }
    let [x, y, w, h] = LEFT.map(|n| n as usize);
    let same = |y: usize| before.row(y)[x..x + w] == picture.row(y)[x..x + w];
    match (y..y + h).find(|y| !same(*y)) {
        None => Ok(()),
        Some(y) => Err(format!("the console's text isn't the kernel's in row {y}")),
    }
}

/// Those of `screen-nobody`: the kernel's console, and the same with more text.
pub fn the_kernels(run: &Path) -> Judged {
    let (before, after) = (read(run, "console.ppm")?, read(run, "after.ppm")?);
    kernels_console(&before)?;
    let is_last = |rows: &[String]| rows.iter().any(|r| r == LAST);
    let rows = text(&after)?;
    match (is_last(&text(&before)?), is_last(&rows)) {
        (false, true) => Ok(()),
        _ => Err(format!("the kernel didn't go on writing: {rows:#?}")),
    }
}

/// The last line that the kernel writes.
const LAST: &str = "off, reason 1";

/// The picture with the long batch in the first window.
pub fn large(p: &Ppm) -> Judged {
    stand_ins(p, true)
}
