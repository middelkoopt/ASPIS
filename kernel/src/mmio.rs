// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One access to a device's register: a load or a store of 32 or 64 bits with
//! its address in a register alone, and nothing else.
//!
//! A volatile access of Rust's leaves the instruction's form to the compiler,
//! which may join two into a pair, use a SIMD register, or move the address
//! register on in the same instruction. A processor describes none of these to
//! a hypervisor that has to play the device: `ESR_EL2.ISV` is 0 then, and QEMU
//! 11.1.3 on Apple's Hypervisor framework ends itself. So the kernel's drivers
//! of the interrupt controller, the SMMU and the UART come here, as `aspis-rt`'s
//! device window does for user programs. Memory needs none of this.
//!
//! Each access orders nothing but itself, as a volatile one. The compiler keeps
//! it, and keeps the order of all memory accesses around it, since the assembly
//! may read and write any memory.

use core::arch::asm;

macro_rules! accessors {
    ($read:ident, $write:ident, $t:ty, $ldr:literal, $str:literal) => {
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

accessors!(
    read32,
    write32,
    u32,
    "ldr {v:w}, [{at}]",
    "str {v:w}, [{at}]"
);
accessors!(
    read64,
    write64,
    u64,
    "ldr {v:x}, [{at}]",
    "str {v:x}, [{at}]"
);
