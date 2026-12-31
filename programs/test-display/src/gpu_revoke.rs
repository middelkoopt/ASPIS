// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of a virtio GPU's driver that takes its buffer's memory away: before
//! a frame, and at some moment of one, from a second thread. The driver answers
//! `buffer_lost` or the frame's number, and the screen shows the last frame that
//! has a number, whole.
//!
//! **What is taken away is overwritten at once** ([`POISON`]), as whoever got the
//! pages next would do. So a picture that was copied too late shows it.
//!
//! No client sees the middle of a frame, since the driver shows none. So the
//! second thread waits a little longer in each round, up to some more than a
//! frame takes. The rounds' answers are counted, and no number of them is
//! wrong: how many are cut is a matter of the host's speed.
//!
//! The second run presents one frame after the other, with a pointer that moves
//! among them, until the boot monitor or a shutdown stops it wherever it is. The third one draws as if nothing had been.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::{Process, say, stay};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::window::Rw;
use aspis_session::{Binder, Kernel, Rt};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use crate::display::{Display, LONG, Why};
use crate::gpu::{bgrx, claimed, show};
use crate::look::{FIRST, HOT, LARGE, POINTER, POISON, pixel, plain};
use crate::screen::{Canvas, Size};
use crate::thread::{self, Share};

/// The frames that lose their memory before they are presented.
const LOST: u32 = 50;
/// The rounds with a second thread.
const ROUNDS: u64 = 64;
/// Most time for one of them.
const ROUND_MS: u64 = 20_000;
/// The second run says that it presents after so many frames.
const SOME: u64 = 10;

/// The second thread's, beside the main one's (`tools/boot-manifest/src/
/// test_gpu.rs`).
const SHARE: Share = Share {
    core: 2,
    budget_us: 1_000,
    period_us: 10_000,
};

/// A frame is presented so long after its round has begun, when the second
/// thread has surely looked.
const LEAD_NS: u64 = 20_000_000;

/// The round, when the second thread takes the memory away in it, by the clock's
/// count, and the last one whose memory is gone and overwritten.
static ROUND: AtomicU64 = AtomicU64::new(0);
static WHEN: AtomicU64 = AtomicU64::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);

struct Taker {
    /// The capability that the driver's comes from.
    lent: CSlot,
    /// The memory, to overwrite it.
    pixels: Rw,
    size: Size,
}

static GIVEN: Handoff<Taker> = Handoff::new();

fn poison(pixels: &Rw, size: &Size) {
    let row = [bgrx(POISON); FIRST.0 as usize];
    for y in 0..u64::from(size.height) {
        assert!(pixels.write(y * size.stride, row.as_flattened()), "row {y}");
    }
}

extern "C" fn take(_: u64) -> ! {
    let (Some(t), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("a thread with nothing to do");
    };
    for round in 1..=ROUNDS {
        let comes = thread::comes(&ROUND, round, ROUND_MS);
        assert!(comes, "no round {round}");
        // It sleeps, so all of its share is left then.
        kernel.sleep_until(WHEN.load(Ordering::Acquire));
        assert!(kernel.revoke(t.lent), "the memory can't be taken back");
        poison(&t.pixels, &t.size);
        TAKEN.store(round, Ordering::Release);
    }
    stay()
}

/// A copy of the memory's capability, which is what the driver gets.
fn lend(p: &Process<'_, '_>, canvas: &Canvas, lent: CSlot) {
    if let Err(e) = p.caller.kernel.copy(canvas.memory, lent, Rights::READ) {
        panic!("no copy for the driver: {e:?}");
    }
}

fn first(p: &mut Process<'_, '_>, display: &mut Display<'_, LONG>) {
    let size = Size::plain(FIRST.0, FIRST.1);
    let height = size.height;
    let canvas = Canvas::make(p, size);
    let lent = p.slot();
    lend(p, &canvas, lent);
    let whole = [size.whole()];
    let mut frame = 0;
    // A frame that nothing happens to, for the time that one takes.
    canvas.draw(height, |_, _| bgrx(plain(0)));
    let buffer = canvas.import(display, &lent);
    let mut took = 0;
    for _ in 0..4 {
        frame += 1;
        let from = p.caller.kernel.now();
        show(display, buffer, &[[0, 0, FIRST.0, FIRST.1]], frame);
        took = (p.caller.kernel.now() - from).max(took);
    }
    // Before a frame. The buffer was shown already, and then it is a new one.
    canvas.draw(height, |_, _| bgrx(POISON));
    assert!(p.caller.kernel.revoke(lent));
    assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
    assert_eq!(display.drop_buffer(buffer), Ok(()));
    for _ in 0..LOST {
        let buffer = canvas.import(display, &lent);
        assert!(p.caller.kernel.revoke(lent));
        assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    say!(p, "frames of memory that is gone are lost");

    // Its pages can't go under a capability that stays: a device reads them
    // (ADR 0057, rule 8), so the client keeps them, and what is in them.
    canvas.draw(height, |_, _| bgrx(plain(0)));
    let buffer = canvas.import(display, &lent);
    let object = Memory::from(Slot(canvas.memory.address));
    if let Err(e) = memory::Calls::decommit(&object, 0, 1) {
        panic!("decommit: {e:?}");
    }
    frame += 1;
    assert_eq!(display.present(buffer, &whole), Ok(frame));
    assert_eq!(display.drop_buffer(buffer), Ok(()));

    // During one.
    let pages = Canvas::pages(&size);
    let pixels = match Rw::map_in(p.addresses(pages), object, 0) {
        Ok(rw) => rw,
        Err((_, e)) => panic!("can't map the buffer again: {e:?}"),
    };
    assert!(GIVEN.put(Taker { lent, pixels, size }).is_ok());
    thread::start(p, SHARE, take);
    let lead = match time::to_counts(LEAD_NS) {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let (mut shown, mut lost) = (0, 0);
    for round in 1..=ROUNDS {
        canvas.draw(height, |_, _| bgrx(plain(round as u32)));
        let buffer = canvas.import(display, &lent);
        let begins = p.caller.kernel.now() + lead;
        WHEN.store(begins + took * round / (ROUNDS - 8), Ordering::Release);
        ROUND.store(round, Ordering::Release);
        p.caller.kernel.sleep_until(begins);
        match display.present(buffer, &whole) {
            Ok(n) => {
                frame += 1;
                assert_eq!(n, frame, "a lost frame counted");
                shown = round;
            }
            Err(Why::BufferLost) => lost += 1,
            Err(e) => panic!("round {round}: {e:?}"),
        }
        assert!(thread::comes(&TAKEN, round, ROUND_MS), "round {round}");
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    say!(p, "{ROUNDS} rounds: {lost} frames lost");
    // The last frame of all is a lost one.
    let buffer = canvas.import(display, &lent);
    assert!(p.caller.kernel.revoke(lent));
    assert_eq!(display.present(buffer, &whole), Err(Why::BufferLost));
    say!(p, "the screen shows the frame of round {shown}");
}

fn without_a_pause(p: &mut Process<'_, '_>, display: &mut Display<'_, LONG>) -> ! {
    let size = Size::plain(FIRST.0, FIRST.1);
    let canvases = [Canvas::make(p, size), Canvas::make(p, size)];
    let buffers = [201, 202].map(|n| {
        let canvas = &canvases[n as usize - 201];
        canvas.draw(size.height, |_, _| bgrx(plain(n)));
        canvas.import(display, &canvas.memory)
    });
    let image = [0xff; (POINTER * POINTER * 4) as usize];
    let set = display.set_pointer(Some(&image), POINTER, HOT);
    assert_eq!(set, Ok(()), "the pointer");
    p.ready();
    let mut count = 0;
    loop {
        for buffer in buffers {
            let x = (count % 1_000) as u32;
            assert_eq!(display.move_pointer((x, x / 2), true), Ok(()));
            if let Err(e) = display.present(buffer, &[size.whole()]) {
                panic!("frame {count}: {e:?}");
            }
            count += 1;
            if count == SOME {
                say!(p, "presents whole frames without a pause");
            }
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut grant = Binder::new(p.caller, p.named("display"));
    let (mut display, _) = claimed(p, &mut grant);
    match p.run {
        1 => first(p, &mut display),
        2 => without_a_pause(p, &mut display),
        _ => {
            let size = Size::plain(FIRST.0, FIRST.1);
            let canvas = Canvas::make(p, size);
            canvas.draw(size.height, |x, y| bgrx(pixel(LARGE, x, y)));
            let buffer = canvas.import(&mut display, &canvas.memory);
            if let Err(e) = display.present(buffer, &[size.whole()]) {
                panic!("a frame: {e:?}");
            }
            say!(p, "the next run's frame is on the screen");
        }
    }
    p.ready();
    stay()
}
