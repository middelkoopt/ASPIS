// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each picture of the framebuffer's test changes on the screen. The test
//! kernel draws it and `xtask/src/pictures.rs` works it out again, so both take
//! this one file.

/// The places that one change covers, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// 64 bits that look like chance, from three numbers.
const fn mix(a: u32, b: u32, c: u32) -> u64 {
    let mut v = (a as u64) << 40 ^ (b as u64) << 20 ^ c as u64;
    let mut i = 0;
    while i < 3 {
        v = (v ^ v >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x9e37_79b9_7f4a_7c15;
        i += 1;
    }
    v ^ v >> 31
}

/// The place that change `n` covers on a screen of `width` by `height` pixels:
/// the whole of it, a pixel, a row, a column, or a rectangle anywhere. The
/// first, number 0, is the whole screen, so nothing else is on it after that.
pub fn change(n: u32, width: u32, height: u32) -> Change {
    let below = |of: u32, which: u32| (mix(n, of, which) % of.max(1) as u64) as u32;
    let (x, y) = (below(width, 1), below(height, 2));
    match n % 8 {
        0 => Change {
            x: 0,
            y: 0,
            w: width,
            h: height,
        },
        1 | 2 => Change { x, y, w: 1, h: 1 },
        3 => Change {
            x: 0,
            y,
            w: width,
            h: 1,
        },
        4 => Change {
            x,
            y: 0,
            w: 1,
            h: height,
        },
        _ => Change {
            x,
            y,
            w: 1 + below(width - x, 3),
            h: 1 + below(height - y, 4),
        },
    }
}

/// The color of a pixel after change `n`: red, green and blue. Neighbors and
/// changes that follow each other have other ones, so an old pixel shows.
pub fn color(n: u32, x: u32, y: u32) -> [u8; 3] {
    let v = mix(n.wrapping_add(1), x, y).to_le_bytes();
    // Its lowest bit says whether the change's number is odd.
    [v[0], v[1], v[2] & !1 | n as u8 & 1]
}
