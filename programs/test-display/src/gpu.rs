// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of a virtio GPU's driver (C48). What it does, its variable `does`
//! says. A client can't see the device's screen, so it says when a picture is
//! there, and the run takes it (`xtask/src/gpu.rs`). It then waits until the boot
//! monitor starts it again: each of its runs does the next thing.
//!
//! - `draw`: frames, the pointer, and another mode. On a machine without the
//!   device the driver has no output, and it draws on the firmware's
//!   framebuffer.
//! - `hold`: it draws without end, while the driver is started again.
//! - `revoke`: [`crate::gpu_revoke`].

use aspis_boot::env;
use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_session::{Binder, Rt};

use crate::display::{Display, LONG, PixelFormat, Rect, Why};
use crate::draw::stand_at;
use crate::gpu_revoke;
use crate::look::{self, BAND, FIRST, FRAMES, HOT, LARGE, POINT, POINTER, Rgb, SECOND};
use crate::screen::{Canvas, Glass, Size};

/// How often `hold` draws, and after how many frames it says so.
const EVERY_MS: u64 = 100;
const SOME: u32 = 5;
/// The most time without a driver.
const WAIT_MS: u64 = 60_000;
/// How often the pointer moves.
const MOVES: u32 = 200;

/// A color as a pixel of the driver's format.
pub fn bgrx([r, g, b]: Rgb) -> [u8; 4] {
    [b, g, r, 0]
}

fn rects(of: &[look::Rect]) -> impl Iterator<Item = Rect> {
    of.iter().map(|&[x, y, width, height]| Rect {
        x,
        y,
        width,
        height,
    })
}

/// Presents this damage, which must be the frame `n`.
pub fn show<const BUF: usize>(
    display: &mut Display<'_, BUF>,
    buffer: u32,
    damage: &[look::Rect],
    n: u64,
) {
    let mut all = [const {
        Rect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }
    }; 4];
    for (to, r) in all.iter_mut().zip(rects(damage)) {
        *to = r;
    }
    let shown = display.present(buffer, &all[..damage.len()]);
    assert_eq!(shown, Ok(n), "{damage:?}");
}

/// A rival may do nothing while this session has the output, and has it for
/// itself otherwise.
fn has_a_rival(p: &Process<'_, '_>, display: &mut Display<'_, LONG>) {
    let mut rival = Binder::new(p.caller, p.named("rival"));
    let mut other = Display::open(&mut rival);
    // The kernel drew until now, on the firmware's framebuffer.
    assert!(matches!(other.claim(), Ok(Some(_))), "the first claim");
    assert_eq!(display.claim(), Err(Why::AlreadyClaimed));
    assert_eq!(display.move_pointer((1, 1), true), Err(Why::NotClaimed));
    assert!(other.close());
    assert_eq!(display.claim(), Ok(None));
    let mut other = Display::open(&mut rival);
    assert_eq!(other.claim(), Err(Why::AlreadyClaimed));
    assert_eq!(other.present(1, &[]), Err(Why::NotClaimed));
    assert_eq!(other.set_mode(SECOND.0, SECOND.1), Err(Why::NotClaimed));
    assert_eq!(other.move_pointer((1, 1), true), Err(Why::NotClaimed));
    assert!(other.close());
}

/// The first run: each of [`FRAMES`], and then the pointer.
fn frames(p: &mut Process<'_, '_>, display: &mut Display<'_, LONG>) {
    let (width, height) = FIRST;
    let size = Size::plain(width, height);
    let output = (width, height, PixelFormat::BGRX8888, POINTER);
    assert_eq!(display.outputs(), Ok(Some(output)));
    assert_eq!(display.modes(SECOND), Ok((FIRST, true)));
    has_a_rival(p, display);

    let points = match display.points() {
        Ok(points) => points,
        Err(e) => panic!("points: {e:?}"),
    };
    stand_at(&points, 0);
    let canvas = Canvas::make(p, size);
    // Without an IOMMU the device gets a list with each page.
    canvas.scatter();
    let first = canvas.import(display, &canvas.memory);
    let last = FRAMES.len();
    for (n, damage) in (1..last).zip(FRAMES) {
        // All of the buffer, though only the damage is shown.
        let from = damage.iter().map(|r| r[1]).min().unwrap_or(0);
        let to = damage.iter().map(|r| r[1] + r[3]).max().unwrap_or(0);
        canvas.draw_rows(from..to, |x, y| bgrx(look::after(n, x, y)));
        show(display, first, damage, n as u64);
        stand_at(&points, n as u64);
    }
    // The last frame's buffer has all that the others had.
    let other = Canvas::make(p, size);
    other.draw(height, |x, y| bgrx(look::after(last, x, y)));
    let second = other.import(display, &other.memory);
    show(display, second, FRAMES[last - 1], last as u64);
    assert_eq!(display.flip(second), Err(Why::NotSupported));
    say!(p, "its {last} frames are on the screen");

    // The image's corners are the only pixels that anybody sees.
    let mut image = [0; (POINTER * POINTER * 4) as usize];
    image[..4].copy_from_slice(&[0xff; 4]);
    let end = image.len() - 4;
    image[end..].copy_from_slice(&[0xff; 4]);
    let set = |d: &mut Display<'_, LONG>, octets: usize, side, hot| {
        d.set_pointer(Some(&image[..octets]), side, hot)
    };
    let all = image.len();
    for (octets, side, hot) in [
        (all, POINTER + 1, HOT),
        (all - 4, POINTER, HOT),
        (all, POINTER, (POINTER, 0)),
        (0, 0, (0, 0)),
    ] {
        let r = set(display, octets, side, hot);
        assert_eq!(r, Err(Why::BadPointer), "{octets}, {side}, {hot:?}");
    }
    assert_eq!(set(display, all, POINTER, HOT), Ok(()));
    for n in 0..MOVES {
        assert_eq!(display.move_pointer((n, 2 * n), true), Ok(()));
    }
    // Outside the screen, and then where it stays.
    assert_eq!(display.move_pointer((u32::MAX, 5), true), Ok(()));
    assert_eq!(display.move_pointer(POINT, true), Ok(()));
    // No move is a frame.
    stand_at(&points, last as u64);
    say!(p, "the pointer has moved {} times", MOVES + 2);
}

/// The second run: another mode, which takes the first run's pointer away.
fn mode(p: &Process<'_, '_>, display: &mut Display<'_, LONG>) {
    assert_eq!(display.claim(), Ok(None));
    assert_eq!(display.set_mode(1_000, 700), Err(Why::NotSupported));
    // What it has already changes nothing.
    assert_eq!(display.set_mode(FIRST.0, FIRST.1), Ok(()));
    assert_eq!(display.set_mode(SECOND.0, SECOND.1), Ok(()));
    let output = (SECOND.0, SECOND.1, PixelFormat::BGRX8888, POINTER);
    assert_eq!(display.outputs(), Ok(Some(output)));
    assert_eq!(display.modes(FIRST), Ok((SECOND, true)));
    say!(p, "the screen has another size, and is black");
}

/// The third run: a frame of that size.
fn large(p: &mut Process<'_, '_>, display: &mut Display<'_, LONG>) {
    assert_eq!(display.claim(), Ok(None));
    let (width, height) = SECOND;
    let canvas = Canvas::make(p, Size::plain(width, height));
    canvas.draw(height, |x, y| bgrx(look::pixel(LARGE, x, y)));
    let buffer = canvas.import(display, &canvas.memory);
    // Whatever the damage says, a client's first frame is a whole one.
    let n = FRAMES.len() as u64 + 1;
    show(display, buffer, &[[0, 0, 1, 1]], n);
    say!(p, "the large frame is on the screen");
}

/// A machine without the device: the driver has no output, and the other one
/// draws.
fn none(p: &mut Process<'_, '_>, display: &mut Display<'_, LONG>) {
    assert_eq!(display.claim(), Err(Why::NoSuchOutput));
    assert_eq!(display.modes(FIRST), Err(Why::NoSuchOutput));
    assert_eq!(display.set_mode(FIRST.0, FIRST.1), Err(Why::NoSuchOutput));
    let moved = display.move_pointer((1, 1), true);
    assert_eq!(moved, Err(Why::NoSuchOutput));
    say!(p, "the GPU's driver has no output, and refuses each");
    let glass = Glass::open(p);
    let canvas = Canvas::make(p, glass.size);
    let size = glass.size;
    let mut grant = Binder::new(p.caller, p.named("screen"));
    let mut screen = Display::open(&mut grant);
    assert!(matches!(screen.claim(), Ok(Some(_))), "the first claim");
    let color = |x, y| crate::screen::pixel(size.format, look::pixel(LARGE, x, y));
    canvas.draw(size.height, color);
    let buffer = canvas.import(&mut screen, &canvas.memory);
    assert_eq!(screen.present(buffer, &[size.whole()]), Ok(1));
    glass.shows("the other driver's frame", 1, color);
    say!(p, "the other driver's frame is on the screen");
    p.ready();
    // With its session, the claim would end.
    stay()
}

fn draw(p: &mut Process<'_, '_>) -> u64 {
    let mut grant = Binder::new(p.caller, p.named("display"));
    let mut display = match Display::with_pointer(p, &mut grant) {
        Ok(d) => d,
        Err(e) => panic!("no session: {e:?}"),
    };
    let there = match display.outputs() {
        Ok(o) => o.is_some(),
        Err(e) => panic!("outputs: {e:?}"),
    };
    match (there, p.run) {
        (false, _) => none(p, &mut display),
        (true, 1) => frames(p, &mut display),
        (true, 2) => mode(p, &mut display),
        (true, _) => large(p, &mut display),
    }
    p.ready();
    stay()
}

/// A session that has the output, once the driver gives one, and whether the
/// kernel drew its console until then.
pub fn claimed<'c>(
    p: &mut Process<'c, '_>,
    grant: &mut Binder<'c, Rt>,
) -> (Display<'c, LONG>, bool) {
    let until = now_ms() + WAIT_MS;
    loop {
        let bound = Display::with_pointer(p, grant);
        let got = bound.and_then(|mut d| d.claim().map(|console| (d, console.is_some())));
        match got {
            Ok(there) => return there,
            // The driver's run ended; or the next one is ready and the root
            // server hasn't minted this entry's grant there again (ADR 0082,
            // rule 4).
            Err(Why::Gone | Why::NotGranted) => {}
            Err(e) => panic!("no output: {e:?}"),
        }
        assert!(now_ms() < until, "no driver for {WAIT_MS} ms");
        sleep_ms(100);
    }
}

/// Changes a row of pixels at the top and at the bottom for as long as the
/// session lasts. `n` counts the colors of all sessions.
fn beats(
    p: &mut Process<'_, '_>,
    display: &mut Display<'_, LONG>,
    canvas: &Canvas,
    n: &mut u32,
    is_first: bool,
) -> Result<(), Why> {
    let size = canvas.size;
    let bands = [size.top(BAND), {
        let y = size.height - BAND;
        Rect {
            y,
            ..size.top(BAND)
        }
    }];
    let buffer = display.import(&canvas.memory, size.format, canvas.shape())?;
    if is_first {
        // The next run of the driver mustn't show it.
        let image = [0xff; (POINTER * POINTER * 4) as usize];
        display.set_pointer(Some(&image), POINTER, HOT)?;
        display.move_pointer(POINT, true)?;
    }
    for drawn in 1.. {
        *n += 1;
        for band in &bands {
            canvas.draw_rows(band.y..band.y + BAND, |_, _| bgrx(look::band(*n)));
        }
        let frame = display.present(buffer, &bands)?;
        if drawn == 1 {
            assert_eq!(frame, 1, "another run's frames");
        }
        if drawn == SOME {
            say!(p, "draws");
            if is_first {
                p.ready();
            }
        }
        sleep_ms(EVERY_MS);
    }
    Ok(())
}

fn hold(p: &mut Process<'_, '_>) -> u64 {
    let canvas = Canvas::make(p, Size::plain(FIRST.0, FIRST.1));
    canvas.draw(canvas.size.height, |x, y| bgrx(look::pixel(LARGE, x, y)));
    let mut grant = Binder::new(p.caller, p.named("display"));
    let (mut n, mut is_first) = (0, true);
    loop {
        let (mut display, console) = claimed(p, &mut grant);
        assert_eq!(console, is_first, "the kernel's console");
        match beats(p, &mut display, &canvas, &mut n, is_first) {
            Err(Why::Gone) => say!(p, "lost the driver"),
            other => panic!("it can't draw: {other:?}"),
        }
        is_first = false;
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    match env::get(p.start.environment(), "does") {
        Some(b"draw") => draw(p),
        Some(b"hold") => hold(p),
        Some(b"revoke") => gpu_revoke::run(p),
        other => panic!("does={other:?}"),
    }
}
