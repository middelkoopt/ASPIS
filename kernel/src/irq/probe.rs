// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asking `ICC_SRE_EL1` whether the GICv3's system registers are there, by an
//! access whose exception is caught (`kirq::sysregs` says when, and why).
//!
//! **What it does:** it reads the register, sets `SRE`, and reads it again, as
//! Linux's `gic_enable_sre` does. If `SRE` is 1 then, the interface works.
//! Linux trusts the device tree, and would take the exception as a fault.
//!
//! **How the exception is caught.** For these few instructions, with every
//! exception masked that can be, `VBAR_EL1` points at a vector table of the
//! probe's own. The kernel's real path isn't touched. The probe's table takes
//! one thing: a synchronous exception at one of the three accesses, whose class
//! is an undefined instruction (0) or a trapped system register (0x18). **All
//! else goes on to the kernel's own vector,** with every register but x9 and x10,
//! which hold nothing there, so a true fault keeps its report.
//!
//! The registers `ELR_EL1` and `SPSR_EL1` hold nothing in the kernel outside
//! an exception's entry and return.

use core::arch::global_asm;
use kirq::sysregs::Answer;

/// What [`aspis_gic_probe`] returns besides 0 and 1, `SRE` as read back.
const UNDEFINED: u64 = 2;

global_asm!(
    // One of the kernel's own vectors, by its place in the table.
    ".macro KERNELS n",
    ".balign 128",
    "    b aspis_vectors + \\n * 128",
    ".endm",
    "",
    ".section .text.gic_probe, \"ax\"",
    ".balign 2048",
    "aspis_gic_probe_vectors:",
    "    KERNELS 0",
    "    KERNELS 1",
    "    KERNELS 2",
    "    KERNELS 3",
    // A synchronous exception at EL1 with SP_EL1.
    ".balign 128",
    "    mrs x9, esr_el1",
    "    lsr x9, x9, #26",
    "    cbz x9, 1f",
    "    cmp x9, #0x18",
    "    b.ne 9f",
    "1:",
    "    mrs x9, elr_el1",
    "    adr x10, 3f",
    "    cmp x9, x10",
    "    b.eq 2f",
    "    adr x10, 4f",
    "    cmp x9, x10",
    "    b.eq 2f",
    "    adr x10, 5f",
    "    cmp x9, x10",
    "    b.ne 9f",
    "2:",
    "    mov x0, #{undefined}",
    "    adr x9, 6f",
    "    msr elr_el1, x9",
    "    eret",
    "9:",
    "    b aspis_vectors + 4 * 128",
    "    KERNELS 5",
    "    KERNELS 6",
    "    KERNELS 7",
    "    KERNELS 8",
    "    KERNELS 9",
    "    KERNELS 10",
    "    KERNELS 11",
    "    KERNELS 12",
    "    KERNELS 13",
    "    KERNELS 14",
    "    KERNELS 15",
    ".balign 128",
    "",
    // aspis_gic_probe() -> x0: SRE, or UNDEFINED. ICC_SRE_EL1 is
    // S3_0_C12_C12_5, and its bit 0 is SRE.
    ".global aspis_gic_probe",
    "aspis_gic_probe:",
    "    mrs x12, daif",
    "    msr daifset, #0xf",
    "    mrs x11, vbar_el1",
    "    adr x9, aspis_gic_probe_vectors",
    "    msr vbar_el1, x9",
    "    isb",
    "3:",
    "    mrs x9, s3_0_c12_c12_5",
    "    orr x9, x9, #1",
    "4:",
    "    msr s3_0_c12_c12_5, x9",
    "    isb",
    "5:",
    "    mrs x9, s3_0_c12_c12_5",
    "    and x0, x9, #1",
    "6:",
    "    msr vbar_el1, x11",
    "    isb",
    "    msr daif, x12",
    "    ret",
    undefined = const UNDEFINED,
);

unsafe extern "C" {
    fn aspis_gic_probe() -> u64;
}

/// Asks this core's `ICC_SRE_EL1` (module docs). If the register is there it
/// leaves `SRE` set, as the kernel wants it on a GICv3.
///
/// # Safety
///
/// An access to `ICC_SRE_EL1` that isn't allowed must be an exception to EL1:
/// the CPU's ID register names the registers, or the stub was entered at EL1.
/// And if the kernel drives a GICv2, through its CPU interface's frame, the ID
/// register names none: with `SRE` set, that frame would be out of use.
pub unsafe fn ask() -> Answer {
    // SAFETY: the function keeps every register that the calling convention
    // says, VBAR_EL1 and the masks, and touches no memory.
    match unsafe { aspis_gic_probe() } {
        1 => Answer::On,
        UNDEFINED => Answer::Undefined,
        _ => Answer::StaysOff,
    }
}
