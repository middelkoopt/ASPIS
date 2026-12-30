// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `test.pictures`: whether the machine's screen shows what was written into
//! the framebuffer (ADR 0036, rule 2).
//!
//! The framebuffer is mapped with no cache, and on a hypervisor the host reads
//! the same memory through its own caches. So a pixel that the host shows may be
//! an old one. The kernel changes pixels, says so on the UART, and waits for an
//! octet from the host, which takes a picture and compares each pixel
//! (`xtask/src/pictures.rs`). [`change`] says what each change is.
//!
//! The kernel's own console writes pixels in the same way: one 32-bit store
//! each, through a mapping as Normal memory without a cache, as the display
//! driver's is.

use crate::console::Rgb;
use crate::log::Line;
use crate::uart;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

mod change;

/// Whether the command line has `test.pictures`.
static NOTED: AtomicBool = AtomicBool::new(false);

pub fn note() {
    NOTED.store(true, Ordering::Relaxed);
}

pub fn noted() -> bool {
    NOTED.load(Ordering::Relaxed)
}

/// Waits for the host's next octet: false if it wants no more changes.
fn goes_on() -> bool {
    let mut one = [0];
    loop {
        match uart::read(&mut one) {
            Some((1, _)) if one[0] == b'n' => return true,
            Some((1, _)) if one[0] == b'q' => return false,
            Some(_) => core::hint::spin_loop(),
            None => panic!("no UART to wait for the host with"),
        }
    }
}

/// Draws change after change, each once the host asks for it, then ends the
/// run. The boot core has the kernel lock all the time, so nobody else draws.
pub fn run() -> ! {
    let say = |text: core::fmt::Arguments<'_>| {
        let mut line = Line::new();
        let _ = writeln!(line, "pictures: {text}");
        uart::write(line.as_str());
    };
    let mut size = None;
    crate::with_console(|c| size = Some(c.size()));
    let Some((width, height)) = size else {
        panic!("no screen to draw on");
    };
    say(format_args!("ready, {width}x{height}"));
    let mut n = 0;
    while goes_on() {
        let at = change::change(n, width, height);
        crate::with_console(|c| {
            for y in at.y..at.y + at.h {
                for x in at.x..at.x + at.w {
                    let [r, g, b] = change::color(n, x, y);
                    c.fill_rect(x, y, 1, 1, Rgb(r, g, b));
                }
            }
        });
        // The pixels before the line that says so. Nothing else is done for the
        // host, as a display driver does nothing else.
        // SAFETY: a barrier only.
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
        say(format_args!("drew {n}"));
        n += 1;
    }
    super::exit(0)
}
