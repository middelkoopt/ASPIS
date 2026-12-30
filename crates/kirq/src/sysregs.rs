// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether the GICv3's system registers (`ICC_*_EL1`) are there (ADR 0007,
//! rule 2; kernel specification, "The kernel's interrupt controller").
//!
//! `ID_AA64PFR0_EL1.GIC` says so, and a CPU that has them says so there. A
//! hypervisor may show the guest a GICv3 and leave the field at 0: QEMU
//! 11.1.3 does on Apple's Hypervisor framework, since it fills the field in
//! before it has made the interrupt controller. So where the device tree
//! names a GICv3 and the field is 0, the kernel asks `ICC_SRE_EL1` itself, by
//! an access whose exception it catches.
//!
//! **It asks only where the exception comes to EL1.** Entered at EL2, the stub
//! set `ICC_SRE_EL2` up only if the field isn't 0. Otherwise EL1's access may
//! be taken to EL2, where nobody answers, and the boot would hang with no
//! word. There the field is believed. So it is if nobody says at which level
//! the stub was entered.

use crate::layout::GicKind;
use crate::regs;

/// What `ICC_SRE_EL1` answered when the kernel read it, set `SRE` and read it
/// again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `SRE` is 1: the system-register interface is in use.
    On,
    /// `SRE` stayed 0: a higher exception level keeps the interface off.
    StaysOff,
    /// The access was an undefined instruction, or trapped: there is no such
    /// register here.
    Undefined,
}

/// How the kernel knows that the registers are there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// `ID_AA64PFR0_EL1.GIC` says so.
    ById,
    /// The field is 0, and `ICC_SRE_EL1` answered.
    ByAnswer,
}

/// Why the kernel takes the registers as missing. The field is 0 in each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// The device tree names a GICv2, which the kernel drives through its
    /// frames, so it didn't ask.
    NotAGicV3,
    /// The stub was entered at EL2, or nobody says where: asking may hang.
    CantAsk,
    /// [`Answer::StaysOff`].
    StaysOff,
    /// [`Answer::Undefined`].
    Undefined,
}

impl Missing {
    /// For the panic that ends the boot of a machine whose device tree names a
    /// GICv3.
    pub const fn why(self) -> &'static str {
        match self {
            Missing::NotAGicV3 => "the device tree names no GICv3",
            Missing::CantAsk => {
                "ID_AA64PFR0_EL1 names none, and the kernel asks ICC_SRE_EL1 itself only when the stub was entered at EL1"
            }
            Missing::StaysOff => "ID_AA64PFR0_EL1 names none, and ICC_SRE_EL1.SRE stays 0",
            Missing::Undefined => "ID_AA64PFR0_EL1 names none, and ICC_SRE_EL1 is undefined",
        }
    }
}

/// Whether the registers are there: from the kind of GIC that the device tree
/// names, `ID_AA64PFR0_EL1`, the exception level that the stub was entered at,
/// if that is known, and `ask`, which asks `ICC_SRE_EL1` and is called at most
/// once, and only where that is safe.
pub fn find(
    kind: GicKind,
    id_aa64pfr0: u64,
    entered_el: Option<u32>,
    ask: impl FnOnce() -> Answer,
) -> Result<Found, Missing> {
    if regs::cpu_has_gic_sysregs(id_aa64pfr0) {
        return Ok(Found::ById);
    }
    if kind != GicKind::V3 {
        return Err(Missing::NotAGicV3);
    }
    if entered_el != Some(1) {
        return Err(Missing::CantAsk);
    }
    match ask() {
        Answer::On => Ok(Found::ByAnswer),
        Answer::StaysOff => Err(Missing::StaysOff),
        Answer::Undefined => Err(Missing::Undefined),
    }
}
