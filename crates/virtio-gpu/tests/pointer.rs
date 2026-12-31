// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pointer's own layer.

mod common;

use aspis_display::Refusal;
use aspis_virtio_gpu::Fail;
use aspis_virtio_gpu::modes::FALLBACK;
use common::driver::Rng;
use common::{Bench, Did, SMALL, owner};

const BY: aspis_display::Owner<u8> = aspis_display::Owner {
    badge: 101,
    session: 1,
    grant: 1,
};

/// A white image of 12 by 20, which points with (1, 2), at (30, 20).
fn shown() -> Bench {
    let mut b = Bench::small();
    b.gpu.claim(BY, 0).unwrap();
    let pixels = [0xff; 12 * 20 * 4];
    b.gpu
        .set_pointer(BY.badge, 0, Some(&pixels), (12, 20), (1, 2))
        .unwrap();
    b.gpu.move_pointer(BY.badge, 0, (30, 20), true).unwrap();
    b.rest().unwrap();
    assert_eq!(b.back(|d| (d.on, d.place)), (true, (29, 18)));
    b
}

/// No picture is copied, nothing is flushed, and each move is one command.
#[test]
fn a_move_is_one_command() {
    let mut b = shown();
    b.did();
    b.gpu.move_pointer(BY.badge, 0, (31, 21), true).unwrap();
    b.gpu.move_pointer(BY.badge, 0, (31, 21), true).unwrap();
    b.gpu.move_pointer(BY.badge, 0, (0, 0), true).unwrap();
    // The corner of its picture is outside the screen then.
    let far = 0u32.wrapping_sub(1);
    assert!(matches!(
        b.did()[..],
        [Did::Cursor(false, (30, 19), n), Did::Cursor(false, (x, y), m)]
            if n == m && x == far && y == far - 1
    ));
    // Hidden, and shown again: only then does the device want its picture.
    b.gpu.move_pointer(BY.badge, 0, (5, 6), false).unwrap();
    b.gpu.move_pointer(BY.badge, 0, (5, 6), true).unwrap();
    assert!(matches!(
        b.did()[..],
        [Did::Cursor(true, _, 0), Did::Cursor(true, (4, 4), 1..)]
    ));
    // It doesn't leave the screen.
    b.gpu
        .move_pointer(BY.badge, 0, (u32::MAX, 5_000), true)
        .unwrap();
    assert_eq!(b.back(|d| d.place), (SMALL.width - 2, SMALL.height - 3));
}

#[test]
fn a_thousand_moves_end_at_the_last_place() {
    let mut b = shown();
    b.back(|d| d.slow = 40);
    b.did();
    let mut r = Rng::new(3);
    let mut last = (0, 0);
    for _ in 0..1_000 {
        last = (r.below(60) as u32 + 1, r.below(42) as u32 + 2);
        b.gpu.move_pointer(BY.badge, 0, last, true).unwrap();
        b.gpu.device().pass(1);
        b.gpu.look().unwrap();
    }
    b.rest().unwrap();
    assert_eq!(
        b.back(|d| (d.on, d.place)),
        (true, (last.0 - 1, last.1 - 2))
    );
    // One at a time, so few of the thousand reached the device.
    let told = b.did().len();
    assert!((10..=30).contains(&told), "{told}");
}

/// Whoever had the output: once it ends, no pointer stays.
#[test]
fn hidden_after_each_kind_of_end() {
    type End = fn(&mut Bench);
    let ends: [(&str, End); 9] = [
        ("the session", |b| b.gpu.settle(|_| false).unwrap()),
        ("a newer session", |b| {
            b.gpu.claim(owner(2, 1), 0).unwrap();
        }),
        ("dark", |b| b.gpu.darken().unwrap()),
        ("no image", |b| {
            b.gpu
                .set_pointer(BY.badge, 0, None, (0, 0), (0, 0))
                .unwrap();
        }),
        ("not shown", |b| {
            b.gpu.move_pointer(BY.badge, 0, (1, 1), false).unwrap();
        }),
        ("a reset", |b| {
            b.back(|d| d.lies.push((1, common::Lie::Type(0x1200))));
            let m = b.memory(SMALL.octets());
            let r = b.import(BY, m);
            assert_eq!(r, Err(Fail::No(Refusal::OutputGone)));
        }),
        ("the next run", |b| {
            // Its device is this one.
            let device = std::mem::replace(b, Bench::small());
            drop(device);
        }),
        ("the node's end", |b| {
            b.gpu.stop().unwrap();
            // A client's last call comes too late.
            let r = b.gpu.move_pointer(BY.badge, 0, (3, 3), true);
            assert_eq!(r, Err(Fail::No(Refusal::NotClaimed)));
        }),
        ("twice", |b| {
            b.gpu.settle(|_| false).unwrap();
            b.gpu.settle(|_| false).unwrap();
        }),
    ];
    for slow in [0, 30] {
        for (what, end) in ends {
            let mut b = shown();
            b.back(|d| d.slow = slow);
            // One is under way.
            b.gpu.move_pointer(BY.badge, 0, (9, 9), true).unwrap();
            end(&mut b);
            // These two return at once.
            if !matches!(what, "no image" | "not shown") {
                assert!(!b.back(|d| d.on), "{what}");
            }
            b.rest().unwrap();
            assert!(!b.back(|d| d.on), "{what}");
        }
    }
}

#[test]
fn another_mode_hides_it() {
    let mut b = Bench::start(None, |d| d.slow = 20).unwrap();
    b.gpu.claim(BY, 0).unwrap();
    b.gpu
        .set_pointer(BY.badge, 0, Some(&[9; 4]), (1, 1), (0, 0))
        .unwrap();
    b.gpu.move_pointer(BY.badge, 0, (1_000, 700), true).unwrap();
    b.rest().unwrap();
    assert!(b.back(|d| d.on));
    // The mode that it has, no.
    b.gpu
        .set_mode(BY.badge, 0, FALLBACK.width, FALLBACK.height)
        .unwrap();
    assert!(b.back(|d| d.on));
    b.gpu.set_mode(BY.badge, 0, 1280, 800).unwrap();
    assert!(!b.back(|d| d.on));
    b.gpu.move_pointer(BY.badge, 0, (1_279, 799), true).unwrap();
    b.rest().unwrap();
    assert!(!b.back(|d| d.on), "it has no image any more");
}

/// A new image under a pointer that is shown, or whose end hasn't arrived.
#[test]
fn new_images() {
    let mut b = shown();
    b.back(|d| d.slow = 10);
    for n in 1..9u8 {
        if n % 3 == 0 {
            b.gpu
                .set_pointer(BY.badge, 0, None, (0, 0), (0, 0))
                .unwrap();
        }
        b.gpu
            .set_pointer(BY.badge, 0, Some(&[n; 32]), (2, 4), (0, 0))
            .unwrap();
        b.rest().unwrap();
        let (on, image) = b.back(|d| (d.on, d.image.clone()));
        assert!(on);
        let color = u32::from_le_bytes([n; 4]);
        let set = |at: usize| at % 64 < 2 && at / 64 < 4;
        for (at, pixel) in image.iter().enumerate() {
            assert_eq!(*pixel, if set(at) { color } else { 0 }, "{at}");
        }
    }
    // Two for good, whatever happens.
    assert_eq!(b.back(|d| d.resources()), 2);
}

#[test]
fn a_bad_image_is_refused() {
    let mut b = shown();
    b.did();
    let pixels = [1; 33 * 33 * 4];
    let bad = Err(Fail::No(Refusal::BadPointer));
    for (octets, size, hot) in [
        (0, (0, 0), (0, 0)),
        (0, (0, 5), (0, 0)),
        (16, (2, 1), (0, 0)),
        (8, (2, 2), (0, 0)),
        (16, (2, 2), (2, 0)),
        (16, (2, 2), (0, 2)),
        (33 * 4, (33, 1), (0, 0)),
        (33 * 4, (1, 33), (0, 0)),
        (0, (1 << 31, 2), (0, 0)),
        (4, (u32::MAX, u32::MAX), (0, 0)),
    ] {
        let r = b
            .gpu
            .set_pointer(BY.badge, 0, Some(&pixels[..octets]), size, hot);
        assert_eq!(r, bad, "{size:?}");
    }
    let r = b.gpu.set_pointer(7, 0, Some(&[1; 4]), (1, 1), (0, 0));
    assert_eq!(r, Err(Fail::No(Refusal::NotClaimed)));
    let r = b.gpu.move_pointer(BY.badge, 3, (1, 1), true);
    assert_eq!(r, Err(Fail::No(Refusal::NoSuchOutput)));
    assert_eq!(b.did(), [], "the one that is there stays");
    // The device has no memory for a second picture.
    b.back(|d| d.most = 64 * 64 * 4);
    let r = b
        .gpu
        .set_pointer(BY.badge, 0, Some(&[1; 4]), (1, 1), (0, 0));
    assert_eq!(r, Err(Fail::No(Refusal::NoMemory)));
    b.rest().unwrap();
    assert_eq!(b.back(|d| (d.on, d.image[0])), (true, u32::MAX));
}
