// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One access to a device's register: a load or a store of 8, 16, 32 or 64 bits
//! with its address in a register alone, and nothing else.
//!
//! A volatile access of Rust's leaves the instruction's form to the compiler,
//! which may join two into a pair, use a SIMD register, or move the address
//! register on in the same instruction. A processor describes none of these to
//! a hypervisor that has to play the device: `ESR_EL2.ISV` is 0 then, and QEMU
//! 11.1.3 on Apple's Hypervisor framework ends itself. So the kernel's drivers
//! of the interrupt controller, the SMMU and the UART come here, and the steps
//! that a display driver left for a panic, as `aspis-rt`'s device window does for
//! user programs. Memory needs none of this.
//!
//! Each access orders nothing but itself, as a volatile one. The compiler keeps
//! it, and keeps the order of all memory accesses around it, since the assembly
//! may read and write any memory.

use core::arch::asm;

macro_rules! reads {
    ($read:ident, $t:ty, $ldr:literal) => {
        /// Reads the register at `at`.
        ///
        /// # Safety
        ///
        /// `at` must be the aligned address of a device's register of this
        /// size, mapped as device memory, and reading it must do no harm.
        #[inline(always)]
        pub unsafe fn $read(at: u64) -> $t {
            let v: $t;
            // SAFETY: as the caller promises.
            unsafe { asm!($ldr, v = out(reg) v, at = in(reg) at, options(nostack, preserves_flags)) };
            v
        }
    };
}

macro_rules! writes {
    ($write:ident, $t:ty, $str:literal) => {
        /// Writes `v` to the register at `at`.
        ///
        /// # Safety
        ///
        /// `at` must be the aligned address of a device's register of this
        /// size, mapped as device memory, read-write, and the write must keep
        /// what the kernel relies on.
        #[inline(always)]
        pub unsafe fn $write(at: u64, v: $t) {
            // SAFETY: as the caller promises.
            unsafe { asm!($str, v = in(reg) v, at = in(reg) at, options(nostack, preserves_flags)) };
        }
    };
}

reads!(read8, u8, "ldrb {v:w}, [{at}]");
reads!(read32, u32, "ldr {v:w}, [{at}]");
reads!(read64, u64, "ldr {v:x}, [{at}]");
writes!(write8, u8, "strb {v:w}, [{at}]");
writes!(write16, u16, "strh {v:w}, [{at}]");
writes!(write32, u32, "str {v:w}, [{at}]");
writes!(write64, u64, "str {v:x}, [{at}]");
