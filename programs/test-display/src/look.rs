// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the client of a virtio GPU's driver draws ([`crate::gpu`],
//! [`crate::gpu_revoke`]), in numbers. `xtask/src/gpu.rs` includes this file: it
//! compares QEMU's pictures of the device's screen with them, and the device's
//! trace with the damage.

/// Red, green and blue.
pub type Rgb = [u8; 3];
/// Where it begins, from the left and from the top, and its width and height.
pub type Rect = [u32; 4];

/// The output's size at first, which is the firmware's framebuffer's, and the
/// one that the client sets then.
pub const FIRST: (u32, u32) = (1_024, 768);
pub const SECOND: (u32, u32) = (1_280, 1_024);

/// What each frame changes. The first shows everything. The fourth changes
/// nothing, and the last one comes from another buffer.
pub const FRAMES: [&[Rect]; 8] = [
    &[[0, 0, 1_024, 768]],
    &[[10, 20, 100, 50]],
    &[[500, 300, 33, 7], [0, 767, 1_024, 1]],
    &[],
    &[[1_023, 0, 1, 768]],
    &[[60, 40, 300, 200], [900, 700, 5, 5], [0, 0, 1, 1]],
    &[[61, 41, 2, 2]],
    &[[200, 600, 64, 64]],
];
/// The frame's own colors in the second size: no other one has them.
pub const LARGE: u32 = 77;

/// How long the pointer's sides are, which pixel of it points, and where it
/// points in the end.
pub const POINTER: u32 = 32;
pub const HOT: (u32, u32) = (3, 4);
pub const POINT: (u32, u32) = (700, 500);

/// The pixel that frame `n` draws at this place. No two frames below 256 have
/// the same one anywhere, nor has a pixel its neighbors'.
pub fn pixel(n: u32, x: u32, y: u32) -> Rgb {
    let mixed = (x >> 8) ^ (y >> 4) ^ n;
    [(x ^ n.wrapping_mul(29)) as u8, y as u8, mixed as u8]
}

/// What is there after the first `n` of [`FRAMES`].
pub fn after(n: usize, x: u32, y: u32) -> Rgb {
    let inside = |[left, top, width, height]: &Rect| {
        (*left..left + width).contains(&x) && (*top..top + height).contains(&y)
    };
    let mut there = [0; 3];
    for (frame, damage) in (1..).zip(FRAMES).take(n) {
        if damage.iter().any(inside) {
            there = pixel(frame, x, y);
        }
    }
    there
}

/// The rows at the top and at the bottom that the client changes for as long as
/// it runs. Both have one color in each frame.
pub const BAND: u32 = 16;

pub fn band(n: u32) -> Rgb {
    let [low, high, ..] = n.to_le_bytes();
    [low, high, 0x80]
}

/// A whole screen of one color, whose second number no other picture has
/// everywhere.
pub fn plain(n: u32) -> Rgb {
    [n as u8, 0xa0, !(n as u8)]
}

/// What a buffer has once its memory was taken away. No picture may show any of
/// it.
pub const POISON: Rgb = [0xff, 0x00, 0xff];
