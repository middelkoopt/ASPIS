// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Copies of many octets, 64 at a time: `memcpy` for every program, and what
//! the windows copy with ([`crate::window`]).
//!
//! **Why not what comes with Rust.** Its `memcpy` for `aarch64-unknown-none`
//! takes 8 octets at a time. And where the two sides aren't aligned alike, as
//! in a picture that is shown at an odd place, it puts each 8 together from
//! single octets, since that target promises no unaligned access. ASPIS's
//! kernel does: it leaves `SCTLR_EL1.A` clear, so a load or store of ordinary
//! memory, cached or not, may lie anywhere. Only device registers may not be
//! reached so, and those have [`Mmio`](crate::window::Mmio).
//!
//! **What it brings.** A picture of 1024 × 768 pixels, on an M5 Max, in
//! milliseconds (2026-12-30):
//!
//! | | QEMU's emulation | Apple's hypervisor |
//! |---|---|---|
//! | `memcpy` of Rust, and this one | 0.84, 0.39 | 0.11, 0.06 |
//! | the same, 4 octets apart | 1.82, 0.40 | 0.29, 0.06 |
//! | the same, both sides at one place of QEMU's address cache | 7.97, 1.21 | 0.11, 0.06 |
//! | a write into a window, before and now | 1.76, 0.38 | 0.33, 0.06 |
//!
//! The third row is why it loads 64 octets before it stores any. In QEMU's
//! emulation each change from one side to the other then misses that cache.
//!
//! **Only general registers.** What a program copies may be a secret, and so
//! none of it stays in the vector registers, which little else overwrites.
//!
//! **Unsafe code:** a copy from address to address can't be anything else, and
//! the compiler makes no pairs of volatile accesses, nor of loads that it must
//! take for unaligned. So the loops are assembly, the same on a host with this
//! processor, where the tests run them.

#[cfg(target_arch = "aarch64")]
use core::ffi::c_void;

/// How many octets the loops take at once.
const BLOCK: usize = 64;
/// A word that a window's side is read or written in as a whole.
const WORD: usize = 8;

/// Which side of a copy lies in a window. That one is read or written in whole
/// aligned words of 8 octets where it has them, each at once, since another
/// process may use it meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Window {
    From,
    To,
}

/// Copies `n` octets, with accesses that the compiler can't leave out, join or
/// repeat.
///
/// # Safety
///
/// Both ranges are the process's own, and don't overlap. The first can be read
/// and the second be written for as long as this runs, in ordinary memory and
/// not in a device's registers. Nothing else in this process writes either
/// meanwhile, and there is no reference to what somebody else may write. A load
/// may fault only on a thread that then never runs on from there.
pub(crate) unsafe fn copy(from: *const u8, to: *mut u8, n: usize, window: Window) {
    let lies = match window {
        Window::From => from.addr(),
        Window::To => to.addr(),
    };
    // Up to the window's first whole word.
    let head = (lies.wrapping_neg() % WORD).min(n);
    let blocks = (n - head) / BLOCK;
    let after = head + blocks * BLOCK;
    let words = (n - after) / WORD;
    let tail = after + words * WORD;
    // SAFETY: the four parts are the caller's `n` octets, each once, in order.
    unsafe {
        each::<u8>(from, to, head);
        copy_blocks(from.add(head), to.add(head), blocks);
        each::<[u8; WORD]>(from.add(after), to.add(after), words);
        each::<u8>(from.add(tail), to.add(tail), n - tail);
    }
}

/// So many octets, or words, one by one.
///
/// # Safety
///
/// As for [`copy`].
unsafe fn each<T: Piece>(from: *const u8, to: *mut u8, count: usize) {
    for at in (0..count).map(|i| i * size_of::<T>()) {
        // SAFETY: the caller's promise, for piece `at / size` of `count`.
        unsafe { T::copy(from.add(at), to.add(at)) };
    }
}

/// What is copied with one load and one store.
trait Piece {
    /// # Safety
    ///
    /// As for [`copy`], for one piece.
    unsafe fn copy(from: *const u8, to: *mut u8);
}

impl Piece for u8 {
    unsafe fn copy(from: *const u8, to: *mut u8) {
        // SAFETY: the caller's promise.
        unsafe { to.write_volatile(from.read_volatile()) };
    }
}

impl Piece for [u8; WORD] {
    unsafe fn copy(from: *const u8, to: *mut u8) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: the caller's promise. Both accesses may be unaligned (module
        // docs).
        unsafe {
            core::arch::asm!(
                "ldr {word}, [{from}]",
                "str {word}, [{to}]",
                word = out(reg) _,
                from = in(reg) from,
                to = in(reg) to,
                options(nostack, preserves_flags),
            );
        }
        #[cfg(not(target_arch = "aarch64"))]
        // SAFETY: the caller's promise. An array of octets may lie anywhere.
        unsafe {
            to.cast::<Self>()
                .write_volatile(from.cast::<Self>().read_volatile());
        }
    }
}

/// So many times 64 octets.
///
/// # Safety
///
/// As for [`copy`].
unsafe fn copy_blocks(from: *const u8, to: *mut u8, count: usize) {
    if count == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the caller's promise, for `count` times 64 octets, which isn't 0.
    // An access may be unaligned (module docs).
    unsafe {
        core::arch::asm!(
            "2:",
            "ldp {a}, {b}, [{from}]",
            "ldp {c}, {d}, [{from}, #16]",
            "ldp {e}, {f}, [{from}, #32]",
            "ldp {g}, {h}, [{from}, #48]",
            "add {from}, {from}, #64",
            "stp {a}, {b}, [{to}]",
            "stp {c}, {d}, [{to}, #16]",
            "stp {e}, {f}, [{to}, #32]",
            "stp {g}, {h}, [{to}, #48]",
            "add {to}, {to}, #64",
            "subs {count}, {count}, #1",
            "b.ne 2b",
            a = out(reg) _,
            b = out(reg) _,
            c = out(reg) _,
            d = out(reg) _,
            e = out(reg) _,
            f = out(reg) _,
            g = out(reg) _,
            h = out(reg) _,
            from = inout(reg) from => _,
            to = inout(reg) to => _,
            count = inout(reg) count => _,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    // SAFETY: the caller's promise.
    unsafe {
        each::<[u8; WORD]>(from, to, count * (BLOCK / WORD));
    }
}

/// `memcpy`, as the C standard has it, for all that the compiler makes one of:
/// in a program it takes the place of Rust's, which is weak.
///
/// It is naked, so that the compiler can't find a `memcpy` in it and call it.
/// The first 16 octets of a long copy are stored twice, in part, and what
/// follows begins at a multiple of 16 of the side that is written.
///
/// # Safety
///
/// `n` octets at `from` can be read, and as many at `to` be written. The two
/// don't overlap, unless they are the same.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(target_os = "none", unsafe(export_name = "memcpy"))]
#[unsafe(naked)]
pub unsafe extern "C" fn memcpy(to: *mut c_void, from: *const c_void, n: usize) -> *mut c_void {
    // x0 stays as it is, since it is the answer.
    core::arch::naked_asm!(
        "mov x3, x0",
        "cmp x2, #64",
        "b.lo 4f",
        // Up to the next multiple of 16.
        "ldp x4, x5, [x1]",
        "stp x4, x5, [x3]",
        "and x6, x3, #15",
        "mov x7, #16",
        "sub x6, x7, x6",
        "add x3, x3, x6",
        "add x1, x1, x6",
        "sub x2, x2, x6",
        "subs x2, x2, #64",
        "b.lo 3f",
        "2:",
        "ldp x4, x5, [x1]",
        "ldp x6, x7, [x1, #16]",
        "ldp x8, x9, [x1, #32]",
        "ldp x10, x11, [x1, #48]",
        "add x1, x1, #64",
        "stp x4, x5, [x3]",
        "stp x6, x7, [x3, #16]",
        "stp x8, x9, [x3, #32]",
        "stp x10, x11, [x3, #48]",
        "add x3, x3, #64",
        "subs x2, x2, #64",
        "b.hs 2b",
        // Fewer than 64 are left, and the low bits of x2 say how many, also
        // where 64 too many were taken off.
        "3:",
        "4:",
        "tbz x2, #5, 5f",
        "ldp x4, x5, [x1]",
        "ldp x6, x7, [x1, #16]",
        "add x1, x1, #32",
        "stp x4, x5, [x3]",
        "stp x6, x7, [x3, #16]",
        "add x3, x3, #32",
        "5:",
        "tbz x2, #4, 6f",
        "ldp x4, x5, [x1], #16",
        "stp x4, x5, [x3], #16",
        "6:",
        "tbz x2, #3, 7f",
        "ldr x4, [x1], #8",
        "str x4, [x3], #8",
        "7:",
        "tbz x2, #2, 8f",
        "ldr w4, [x1], #4",
        "str w4, [x3], #4",
        "8:",
        "tbz x2, #1, 9f",
        "ldrh w4, [x1], #2",
        "strh w4, [x3], #2",
        "9:",
        "tbz x2, #0, 10f",
        "ldrb w4, [x1]",
        "strb w4, [x3]",
        "10:",
        "ret",
    )
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "a test may panic")]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Copies of every length up to some, from and to every place of 16
    /// octets. Nothing beside them changes.
    fn copies(by: unsafe fn(*const u8, *mut u8, usize)) {
        const MOST: usize = 280;
        let from: Vec<u8> = (0..MOST + 32).map(|i| (i % 251) as u8 + 1).collect();
        let mut to = [0; MOST + 32];
        for (f, t) in (0..16).flat_map(|f| (0..16).map(move |t| (f, t))) {
            for n in (0..150).chain([191, 192, 193, 207, 208, 255, 256, 257, MOST]) {
                to.fill(0);
                // SAFETY: both ranges lie in the two arrays.
                unsafe { by(from.as_ptr().add(f), to.as_mut_ptr().add(t), n) };
                assert_eq!(to[t..t + n], from[f..f + n], "{n} octets from {f} to {t}");
                let beside = to[..t].iter().chain(&to[t + n..]);
                assert!(beside.copied().all(|o| o == 0), "{n} from {f} to {t}");
            }
        }
    }

    #[test]
    fn a_copy_has_every_octet_and_touches_no_other() {
        // SAFETY: `copies` calls it with such ranges.
        copies(|from, to, n| unsafe { copy(from, to, n, Window::From) });
        // SAFETY: the same.
        copies(|from, to, n| unsafe { copy(from, to, n, Window::To) });
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn memcpy_has_every_octet_touches_no_other_and_returns_its_first() {
        copies(|from, to, n| {
            // SAFETY: `copies` calls it with such ranges.
            let answer = unsafe { memcpy(to.cast(), from.cast(), n) };
            assert_eq!(answer, to.cast());
        });
        // To where it is already.
        let mut same: Vec<u8> = (0..200).collect();
        let at = same.as_mut_ptr();
        // SAFETY: the two are the same, as they may be.
        unsafe { memcpy(at.cast(), at.cast(), same.len()) };
        assert!(same.iter().copied().eq(0..200));
    }
}
