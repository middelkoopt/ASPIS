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

/// The kernel's record of a thread that faults, which comes while nothing else
/// happens on the screen, as the console has it.
const FAULT: &str = "thread 0x";

/// The pictures of the run `screen`: the kernel's console before the claim, the
/// stand-in's picture after it, that with one more record in the console's text,
/// and the same when the machine is off.
pub fn the_picture(run: &Path) -> Judged {
    let before = read(run, "console.ppm")?;
    kernels_console(&before)?;
    let picture = read(run, "picture.ppm")?;
    stand_ins(&picture, false)?;
    let logged = read(run, "logged.ppm")?;
    stand_ins(&logged, false)?;
    let has = |p: &Ppm| text(p).map(|rows| rows.iter().any(|r| r.starts_with(FAULT)));
    if (has(&picture)?, has(&logged)?) != (false, true) {
        return Err("the console doesn't show the kernel's last record".into());
    }
    let after = read(run, "after.ppm")?;
    if logged != after {
        return Err("something was drawn after the claim".into());
    }
    let [x, y, w, h] = LEFT.map(|n| n as usize);
    let same = |y: usize| before.row(y)[x..x + w] == picture.row(y)[x..x + w];
    match (y..y + h).find(|y| !same(*y)) {
        None => Ok(()),
        Some(y) => Err(format!("the console's text isn't the kernel's in row {y}")),
    }
}

/// Those of `screen-dark`: the stand-in's picture, and then nothing at all.
pub fn the_dark(run: &Path) -> Judged {
    stand_ins(&read(run, "picture.ppm")?, false)?;
    let dark = read(run, "dark.ppm")?;
    let whole = [0, 0, dark.width as u32, dark.height as u32];
    has(&dark, "the screen", whole, [0; 3])
}

/// That of `screen-still`: all of the stand-in's picture, and the console's text.
pub fn the_still(run: &Path) -> Judged {
    let still = read(run, "still.ppm")?;
    stand_ins(&still, false)?;
    kernels_console(&still)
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

/// The picture while the pad is up: the root document with nothing of any
/// client's, nor the console.
pub fn the_pad(p: &Ppm) -> Judged {
    let mut want = vec![(look::BAR, None), (look::PAD, Some(look::PAD_COLOR))];
    for [x, y, w, h] in look::WINDOWS {
        let edge = look::EDGE;
        let frame = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
        want.push((frame, Some(look::FRAME)));
    }
    if (p.width, p.height) != (1024, 768) {
        return Err(format!("a screen of {}x{}", p.width, p.height));
    }
    has_text(
        p,
        "the bar's text",
        [0, 0, 400, look::BAR[3]],
        look::BAR_COLOR,
    )?;
    let inside = |x: usize, y: usize, [left, top, w, h]: Rect| {
        let (x, y) = (x as u32, y as u32);
        (left..left + w).contains(&x) && (top..top + h).contains(&y)
    };
    for y in 0..p.height {
        for (x, is) in p.row(y).iter().enumerate() {
            let part = want.iter().find(|(at, _)| inside(x, y, *at));
            let color = part.map_or(Some(look::GROUND), |(_, color)| *color);
            if color.is_some_and(|c| c != *is) {
                return Err(format!("{is:02x?} beside the pad, at {x},{y}"));
            }
        }
    }
    Ok(())
}

/// The strip of `hold`: the cells that this lap has painted, and then those of
/// the lap before. A cell between others of the other color is a change that
/// never came to the screen.
fn strip(p: &Ppm) -> Judged {
    let laps: Vec<usize> = (0..look::CELLS)
        .map(|n| {
            let [x, y, w, h] = look::cell(n);
            let is = p.row((y + h / 2) as usize)[(x + w / 2) as usize];
            let lap = look::LAPS.iter().position(|c| *c == is);
            lap.ok_or(format!("cell {n} of the strip has {is:02x?}"))
        })
        .collect::<Result<_, _>>()?;
    match laps.windows(2).filter(|w| w[0] != w[1]).count() {
        0 | 1 => Ok(()),
        _ => Err(format!("a change of the strip is missing: {laps:?}")),
    }
}

/// That of `screen-flood`.
pub fn the_pad_in_a_flood(run: &Path) -> Judged {
    the_pad(&read(run, "pad.ppm")?)
}

/// The pictures of the run `screen-restarts`: at first, after each restart, and
/// between two runs of the stand-in, when nobody has a root document.
pub fn the_restarts(run: &Path) -> Judged {
    for name in ["first", "driver", "server", "client"] {
        let of = |e: String| format!("{name}: {e}");
        let picture = read(run, &format!("{name}.ppm"))?;
        stand_ins(&picture, false).map_err(of)?;
        strip(&picture).map_err(of)?;
        kernels_console(&picture).map_err(of)?;
    }
    let nobody = read(run, "nobody.ppm")?;
    let whole = [0, 0, nobody.width as u32, nobody.height as u32];
    has(&nobody, "the screen without a root document", whole, NOBODY)
}

/// The screen between two window managers.
const NOBODY: Rgb = [0, 0, 0];

/// None of the stand-in's colors is left, so another picture has taken its
/// place. White is everybody's.
pub fn is_gone(p: &Ppm) -> Judged {
    let colors = [
        look::GROUND,
        look::BAR_COLOR,
        look::FRAME,
        look::WINDOW_COLORS[0],
        look::WINDOW_COLORS[1],
        look::PAD_COLOR,
        look::LAPS[0],
        look::LAPS[1],
    ];
    match p.find(|c| colors.contains(&c)) {
        Some(at) => Err(format!("{at}: the stand-in's picture is still there")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDTH: usize = 1024;

    /// A picture that a test paints.
    struct Paint(Vec<Rgb>);

    impl Paint {
        fn rect(&mut self, [x, y, w, h]: Rect, color: Rgb) {
            let [x, y, w, h] = [x, y, w, h].map(|n| n as usize);
            for y in y..y + h {
                self.0[y * WIDTH + x..][..w].fill(color);
            }
        }

        fn picture(&self) -> Ppm {
            let mut file = format!("P6\n{WIDTH} {}\n255\n", self.0.len() / WIDTH).into_bytes();
            file.extend(self.0.iter().flatten());
            Ppm::parse(&file).unwrap()
        }
    }

    /// The stand-in's picture, with a blot in place of each text.
    fn right() -> Paint {
        let mut p = Paint(vec![look::GROUND; WIDTH * 768]);
        p.rect(look::BAR, look::BAR_COLOR);
        p.rect([8, 10, 20, 8], look::TEXT);
        p.rect(LEFT, CONSOLE);
        for ([x, y, w, h], color) in look::WINDOWS.into_iter().zip(look::WINDOW_COLORS) {
            let edge = look::EDGE;
            let around = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
            p.rect(around, look::FRAME);
            p.rect([x, y, w, h], color);
            p.rect([x + 16, y + 28, 20, 8], look::TEXT);
        }
        laps(&mut p, 0..look::CELLS, 1);
        p
    }

    fn laps(p: &mut Paint, cells: impl IntoIterator<Item = u32>, lap: usize) {
        for n in cells {
            p.rect(look::cell(n), look::LAPS[lap]);
        }
    }

    #[test]
    fn the_stand_ins_picture_is_told_from_another() {
        let mut p = right();
        assert_eq!(stand_ins(&p.picture(), false), Ok(()));
        assert!(stand_ins(&p.picture(), true).is_err());
        let [x, y, ..] = look::WINDOWS[0];
        let [lx, ly, w, h] = look::LARGE;
        p.rect([x + lx, y + ly, w, h], look::LARGE_COLOR);
        assert_eq!(stand_ins(&p.picture(), true), Ok(()));
        // One pixel is enough, in each part.
        for (x, y) in [(700, 20), (5, 100), (637, 200), (800, 300), (983, 683)] {
            let mut p = right();
            p.rect([x, y, 1, 1], [0, 0, 0]);
            assert!(stand_ins(&p.picture(), false).is_err(), "{x} {y}");
        }
        assert!(stand_ins(&Paint(vec![look::GROUND; WIDTH]).picture(), false).is_err());
    }

    #[test]
    fn nothing_of_a_clients_is_beside_the_pad() {
        let locked = || {
            let mut p = Paint(vec![look::GROUND; WIDTH * 768]);
            p.rect(look::BAR, look::BAR_COLOR);
            p.rect([8, 10, 20, 8], look::TEXT);
            for [x, y, w, h] in look::WINDOWS {
                p.rect([x - 4, y - 4, w + 8, h + 8], look::FRAME);
            }
            p
        };
        assert!(the_pad(&locked().picture()).is_err());
        let up = || {
            let mut p = locked();
            p.rect(look::PAD, look::PAD_COLOR);
            p
        };
        assert_eq!(the_pad(&up().picture()), Ok(()));
        for (x, y) in [(0, 767), (700, 200), (400, 350), (500, 50)] {
            let mut p = up();
            p.rect([x, y, 1, 1], [9, 9, 200]);
            assert!(the_pad(&p.picture()).is_err(), "{x} {y}");
        }
        assert!(the_pad(&right().picture()).is_err());
    }

    #[test]
    fn one_pixel_of_the_picture_is_left() {
        let mut p = Paint(vec![CONSOLE; WIDTH * 768]);
        assert_eq!(is_gone(&p.picture()), Ok(()));
        p.rect([1023, 767, 1, 1], look::LAPS[1]);
        assert!(is_gone(&p.picture()).is_err());
        assert!(is_gone(&right().picture()).is_err());
    }

    #[test]
    fn a_change_that_is_missing_is_seen() {
        let mut p = right();
        assert_eq!(strip(&p.picture()), Ok(()));
        for n in 0..look::CELLS {
            laps(&mut p, [n], 0);
            assert_eq!(strip(&p.picture()), Ok(()), "{n}");
        }
        // Whichever is missing is seen once two more have come.
        for missing in 0..look::CELLS {
            let mut p = right();
            for n in (0..missing + 3).filter(|n| *n != missing) {
                laps(&mut p, [n % look::CELLS], (n / look::CELLS) as usize);
            }
            assert!(strip(&p.picture()).is_err(), "{missing}");
        }
        let mut p = right();
        p.rect(look::cell(3), [1, 2, 3]);
        assert!(strip(&p.picture()).is_err());
    }
}
