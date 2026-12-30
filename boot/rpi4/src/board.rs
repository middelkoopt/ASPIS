// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the loader finds out about the board and leaves it with: whether there is an SD card, an empty page
//! for the disk's key, the watchdog, and a person who presses Enter.
//!
//! **It asks for no passphrase, and has no secret.** The unlock service does that once the node runs (ADR
//! 0106).

use aspis_driver::Registers;
use aspis_driver::pm_wdt::PmWdt;
use aspis_rpi4::DISK_KEY_AT;
use aspis_sdcard::{Card, Failed, Unusable};
use bootinfo::{BootKeys, PAGE_SIZE};
use core::fmt::Write as _;

use crate::{Slot, Uart, counter, take};

/// Whether there is an SD card, which only the card can say. ASPIS's driver starts it anew.
///
/// Any failure but an empty slot ends the boot: the driver would fail too, and the node would start again and
/// again.
pub fn card() -> Result<bool, &'static str> {
    match Card::new(Slot).start() {
        Ok(facts) => {
            say!("aspis loader: an SD card of {} sectors", facts.sectors);
            Ok(true)
        }
        Err(why @ (Failed::NoCard | Failed::Unusable(Unusable::Size))) => {
            say!("aspis loader: no SD card is used: {why}");
            Ok(false)
        }
        Err(why) => {
            say!("aspis loader: the SD card: {why}");
            Err("what this node stores may be on the card, which can't be used")
        }
    }
}

/// The page that the storage server gets with the disk's key, if the `image` has that program: of zeros, for
/// the unlock service to fill. The kernel keeps such a page out of the caches, and the root server clears it
/// last (ADR 0097, rules 6 and 8).
///
/// # Safety
///
/// Call it once, with the caches on. The page must be free RAM.
pub unsafe fn key_page(image: &[u8]) -> Result<BootKeys, &'static str> {
    let image = initfs::Image::parse(image).map_err(|_| "the initial image is malformed")?;
    if image.has_executable(initfs::KEY_SERVICE_NAME) {
        return Err("the image has the key service, whose page nobody could fill");
    }
    match (
        image.has_executable(initfs::STORAGE_SERVER_NAME),
        image.has_executable(initfs::UNLOCK_NAME),
    ) {
        (true, true) => {
            // SAFETY: the caller's contract.
            unsafe { take(DISK_KEY_AT, PAGE_SIZE) };
            Ok(BootKeys {
                disk: Some(DISK_KEY_AT),
                slot: None,
            })
        }
        (true, false) => Err("the image has storage, and nobody who asks for its passphrase"),
        (false, _) => Ok(BootKeys::default()),
    }
}

/// The watchdog, whose other registers nothing here touches.
struct Power;

impl Power {
    const AT: u64 = 0xfe10_0000;

    fn watchdog() -> PmWdt<Self> {
        PmWdt::adopt(Power, counter().1)
    }
}

impl Registers for Power {
    fn read(&self, at: u64) -> u32 {
        // SAFETY: a register of the board's, which nothing else uses before the kernel runs; the tables
        // map its block.
        unsafe { ((Self::AT + at) as *const u32).read_volatile() }
    }

    fn write(&self, at: u64, value: u32) {
        // SAFETY: as above.
        unsafe { ((Self::AT + at) as *mut u32).write_volatile(value) };
    }
}

/// Has the board reset if ASPIS doesn't get as far as its watchdog's driver within 15 s (`HARDWARE_S`).
/// That takes it 4 s, and the root server then has the driver go on, or turn it off (ADR 0082, rules 7 and 8).
pub fn watch() {
    // It counts no longer than that, whatever is asked for.
    let _ = Power::watchdog().arm(u32::MAX, 0);
}

/// Keeps what was said on the serial port until somebody presses Enter. The board can't reset by itself
/// meanwhile.
pub fn stay() {
    Power::watchdog().disarm();
    // What was typed before counts for nothing, and a line that floods doesn't hold this up for good.
    for _ in 0..1024 {
        if Uart::typed().is_none() {
            break;
        }
    }
    say!("Press Enter to start this board again.");
    while !matches!(Uart::typed(), Some(Some(b'\r' | b'\n'))) {}
}
