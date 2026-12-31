// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a test build ends QEMU with an exit status (ADR 0036, rule 5).
//!
//! 1. **A line on the UART,** `test exit: N`. The host reads the status there.
//! 2. **Semihosting's `SYS_EXIT`,** by `HLT`. In emulation QEMU ends with the
//!    status N. The host holds both to be the same.
//! 3. **PSCI's `SYSTEM_OFF`,** if the machine has no semihosting. On a
//!    hypervisor `HLT` is an undefined instruction, taken to EL1, and QEMU ends
//!    with status 0 whatever happened: there the line is the only word.
//!
//! The panic handler ends a run too, so nothing here may panic, or wait for
//! ever: a UART that has stopped sending gets a second ([`say`]). The exception
//! of the `HLT` is known by its address and by the core ([`halt_came_back`]),
//! before anything else is done about it. Whatever else goes wrong ends in a
//! halt, and the host has the line by then, if the UART took it.

use crate::log::Line;
use crate::{smp, timer, uart};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use ksched::smp::psci::{Conduit, SYSTEM_OFF};

/// The core that ends the run, plus one; 0 while none does.
static ENDING: AtomicUsize = AtomicUsize::new(0);
/// The address of its `HLT`, once it is about to run it.
static HALT_AT: AtomicU64 = AtomicU64::new(0);

/// Ends QEMU with `code` as its exit status (module docs). A second call, from
/// another core or from a panic on the way, halts.
pub fn exit(code: u32) -> ! {
    // SAFETY: masking every exception, for good.
    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            options(nomem, nostack, preserves_flags)
        )
    };
    let me = crate::sched::percore::index() + 1;
    if ENDING
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        crate::halt()
    }
    // The machine goes at once after this, and the line must be out.
    say(code, timer::frequency());
    let block: [u64; 2] = [0x2_0026, code as u64]; // ADP_Stopped_ApplicationExit
    // SAFETY: a semihosting call, and QEMU ends the run; or an undefined
    // instruction, whose exception goes to `halt_came_back`. The address is
    // stored first, for that.
    unsafe {
        core::arch::asm!(
            "adr {at}, 2f",
            "str {at}, [{halt_at}]",
            "2:",
            "hlt #0xf000",
            at = out(reg) _,
            halt_at = in(reg) HALT_AT.as_ptr(),
            in("w0") 0x18u32,
            in("x1") &block,
            options(nostack)
        );
    }
    crate::halt()
}

/// Writes the line, and waits until the UART has sent it, for `wait` counts at
/// most altogether.
fn say(code: u32, wait: u64) {
    let until = timer::now().saturating_add(wait);
    let mut line = Line::new();
    let _ = writeln!(line, "test exit: {code}");
    uart::write_until(line.as_str(), until);
    while uart::busy() && timer::now() < until {
        core::hint::spin_loop();
    }
}

/// Turns the machine off if the exception at `elr`, with the syndrome `esr`, is
/// that of [`exit`]'s `HLT`: an undefined instruction, at that address, on the
/// core that ends the run. Returns for every other one.
///
/// Before the kernel has read which PSCI there is, as when it has no root
/// server, it takes `HVC`, a hypervisor's. If nothing does it, this core halts,
/// and the host ends QEMU at the run's time limit.
pub fn halt_came_back(esr: u64, elr: u64) {
    let is_halt = esr >> 26 == 0
        && elr == HALT_AT.load(Ordering::Relaxed)
        && ENDING.load(Ordering::Acquire) == crate::sched::percore::index() + 1;
    if !is_halt {
        return;
    }
    let conduit = smp::psci().map_or(Conduit::Hvc, |p| p.conduit);
    smp::psci::call(conduit, SYSTEM_OFF, 0, 0, 0);
    crate::halt()
}

mod tests {
    use super::*;

    crate::kernel_test!(a_stuck_uart_holds_no_end_up, {
        // With no limit on the line itself this never ends, and the run is
        // over only when the host gives up.
        let wait = timer::frequency() / 100;
        let start = timer::now();
        let ((), sent) = uart::with_stuck(|| say(0, wait));
        let took = timer::now() - start;
        assert!(!sent);
        assert!(took >= wait, "it gave the UART no time");
        // One wait for the line and its end. The rest is for a slow host.
        assert!(took < 2 * timer::frequency(), "it took {took} of the count");
    });
}
