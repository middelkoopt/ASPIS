// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of a virtio GPU's answers, `virtio-gpu-answers` (C48; ADR 0068,
//! rules 4 and 5): a device that says anything, at any time, while clients draw,
//! over `aspis-virtio-gpu`.
//!
//! An input is a script for the crate's own seeded runs, which
//! `crates/virtio-gpu/tests/common` plays. Octet 0 says what the device is like:
//!
//! | Bit | The device |
//! |---|---|
//! | 0 | lies |
//! | 1 | lies while the driver starts it, if it lies |
//! | 2 | says a changed EDID, and any length of it |
//! | 3 | has no IOMMU, so a buffer is in many pieces |
//! | 4 to 7 | is so slow |
//!
//! Then come steps until the input ends: an octet, modulo 16, that says what
//! happens, and what that takes. A client claims, imports, drops, takes memory
//! away, ends, moves the pointer or presents, or the device gets another lie for
//! its nth answer from now.
//!
//! What is held is what every run of the crate's tests holds, with a device and
//! a client that are modeled from QEMU's and from the interface alone:
//!
//! - **Nothing panics or hangs:** no call takes longer than it may.
//! - **The screen is one whole frame** after each command, and never has a page
//!   that isn't the client's any more.
//! - **No memory goes back** that the device can still read.
//! - **An honest device ends nothing,** and shows what the client drew last, with
//!   the pointer where the client wants it.
//! - **The heap has a bound,** the target's own.

#[path = "../../../crates/virtio-gpu/tests/common/mod.rs"]
mod common;

use common::driver::Rng;
use common::play;

/// The longest input: about 200 steps.
pub const GPU_MAX: usize = 1_024;

/// The most heap at once, in MiB.
pub const HEAP_MIB: u32 = 8;

/// What a run reaches: a frame, a frame of memory that is gone, a client that
/// loses everything since the device failed, the run's end, and a pointer that
/// moves.
pub const GPU_KINDS: &[&str] = &["frame", "lost", "gone", "ended", "moved"];

/// `virtio-gpu-answers`'s entry.
pub fn virtio_gpu_answers(data: &[u8]) {
    play(data);
}

/// What an input reaches.
pub fn virtio_gpu_kinds(data: &[u8]) -> Vec<&'static str> {
    let seen = play(data);
    let counts = [seen.frames, seen.lost, seen.gone, seen.ended, seen.moves];
    let all = GPU_KINDS.iter().zip(counts);
    all.filter_map(|(kind, n)| (n > 0).then_some(*kind))
        .collect()
}

/// The steps that the seeds have.
const CLAIM: u8 = 0;
const IMPORT: u8 = 1;
const REVOKE: u8 = 4;
const POINTER: u8 = 6;
const MOVE: u8 = 7;
const LIE: u8 = 9;
const PASS: u8 = 10;
const FRAME: u8 = 11;

/// A frame that changes one rectangle, of the client's first buffer.
fn frame(color: u8) -> Vec<u8> {
    vec![FRAME, 1, 3, 4, 20, 10, color, 0, 0, 0, 0]
}

/// The seeds: each lie about each command of a frame, memory that is taken away
/// at each step of one, a pointer, and runs by chance.
pub fn virtio_gpu_seeds() -> Vec<(String, Vec<u8>)> {
    let mut all = vec![("nothing".to_string(), Vec::new())];
    let start = |device: u8| vec![device, CLAIM, IMPORT, IMPORT];
    for lie in 0..12u8 {
        for nth in 0..4u8 {
            let mut script = start(1);
            script.extend(frame(1));
            script.extend([LIE, nth, lie, 40, 1, 0, 0, 3]);
            script.extend([frame(2), frame(3)].concat());
            all.push((format!("lie-{lie}-{nth}"), script));
        }
        let early = [
            vec![3, 0, lie, 40, 1, 0, 0, 3],
            vec![CLAIM, IMPORT],
            frame(1),
        ];
        all.push((format!("early-lie-{lie}"), early.concat()));
    }
    for step in 0..8u8 {
        for device in [0, 8] {
            let mut script = start(device);
            script.extend([frame(1), vec![REVOKE, step], frame(2), frame(3)].concat());
            all.push((format!("revoked-{device}-{step}"), script));
        }
    }
    let pointer = [POINTER, 1, 15, 15, 3, 4, MOVE, 30, 20, 1, PASS, 1];
    all.push((
        "pointer".into(),
        [start(0), frame(1), pointer.to_vec()].concat(),
    ));
    // The EDID has another octet in each half, and any length.
    let edid = vec![4, 2, 54, 1, 130, 7, 255, 255, 255, 255];
    all.push((
        "edid".into(),
        [edid, vec![CLAIM, IMPORT], frame(1)].concat(),
    ));
    for seed in 0..24 {
        let mut rng = Rng::new(seed);
        let mut script = vec![0; 200 + 40 * (seed as usize % 12)];
        script.fill_with(|| rng.next() as u8);
        script[0] = script[0] & !1 | u8::from(seed % 3 != 0);
        all.push((format!("run-{seed}"), script));
    }
    all
}
