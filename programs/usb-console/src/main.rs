// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A second console, on the Raspberry Pi 4's USB-C port: the board is a serial
//! port of the computer that powers it. This driver sends it the kernel's log
//! ring (ADR 0042, rule 5), and hands the lines that are typed there to the root
//! server's boot monitor (ADR 0073, rule 11). How the port works is
//! [`aspis_driver::usb_serial`]'s, and what is on its screen
//! [`aspis_driver::typing`]'s.
//!
//! **In test builds alone.** The log can show how memory is laid out, and the
//! monitor can stop any program, so only a test build's manifest may give an
//! entry either (ADR 0073, rule 5). And whoever has this controller's registers
//! could have it reach all memory, since nothing on this board confines a
//! device. This program has no unsafe code, and keeps that off.
//!
//! **It begins with the oldest record there is,** once a program on the computer
//! opens the port, so one that is opened late shows the boot from its first line.
//! Closed and opened again, it goes on where it was. Records that were
//! overwritten meanwhile are said to be lost.
//!
//! **It shows what the kernel shows on its own serial port:** the same lines, but
//! those of the level `debug`.
//!
//! **It logs little,** since each of its lines goes out too: that it is ready, and
//! that the port was opened or closed, but nothing about a packet, and nothing of
//! what is typed.
//!
//! Nothing waits for it, and a node goes on without it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_boot::typed;
use aspis_driver::irq::Irq;
use aspis_driver::typing::Screen;
use aspis_driver::usb_serial::{Line, Serial};
use aspis_driver::{Process, say, sleep_ms, with};
use aspis_rt::interfaces::log_ring::v1::{self as log_ring, types::Level};
use aspis_rt::kernel::{LogRing, LogStream, Memory};
use aspis_rt::start::Start;
use aspis_rt::window::{Mmio, Rw};
use idl_rt::kernel::Slot;

aspis_boot::typed_page! {
    /// The page that the boot monitor reads lines from.
    Monitor
}

/// Maps it.
fn monitor(p: &mut Process<'_, '_>) -> Monitor {
    let page = Memory::from(Slot(p.named("typed").address));
    match Rw::map_in(p.addresses(1), page, 0) {
        Ok(page) => Monitor(page),
        Err((_, e)) => panic!("the boot monitor's page can't be mapped: {e:?}"),
    }
}

/// The port of the log.
const LOG: usize = 0;
/// The registers take 64 KiB, with the FIFOs.
const REGISTER_BITS: u8 = 16;

/// How long it waits for the controller at the most before it looks at the log.
/// Nothing else says that the log has more: a thread waits for one thing.
const LOOKS_MS: u64 = 20;

/// Starts the port, or ends the driver: the root server then tries again.
fn start(usb: &mut Serial<Mmio>) {
    if let Err(why) = usb.start(|| sleep_ms(1)) {
        panic!("the USB controller doesn't start: {why}");
    }
}

/// The next record to show, as a line, if there is one.
fn next(records: &mut LogStream, line: &mut Line) -> bool {
    loop {
        match records.try_next() {
            Ok(Some(r)) if r.value.level == Level::DEBUG => {}
            Ok(Some(r)) => {
                line.record(r.lost, r.value.tag.as_str(), r.value.text.as_str());
                return true;
            }
            Ok(None) => return false,
            Err(e) => panic!("the log can't be read: {e:?}"),
        }
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut usb = Serial::new(p.registers("mmio0", REGISTER_BITS), 1);
    let mut irq = Irq::named(p, "irq0");
    let ring = LogRing::from(Slot(p.named("records").address));
    let mut records = match log_ring::Calls::read(&ring, None) {
        Ok(r) => r,
        Err(e) => panic!("the log can't be read: {e:?}"),
    };
    let monitor = monitor(p);
    start(&mut usb);
    p.ready();
    say!(
        p,
        "ready: the log on the USB-C port, and the boot monitor's commands"
    );

    let mut screen = Screen::new();
    let mut was_open = false;
    loop {
        if let Err(why) = usb.poll() {
            say!(p, "the USB controller is started again: {why}");
            start(&mut usb);
        }
        if usb.is_open(LOG) != was_open {
            was_open = usb.is_open(LOG);
            let now = if was_open { "open" } else { "closed" };
            say!(p, "the port is {now}");
            if !was_open {
                screen.closed();
            }
        }
        if let Some(packet) = usb.typed(LOG)
            && was_open
        {
            screen.typed(packet.octets(), |line| {
                // It is no longer than the monitor takes.
                typed::put(&monitor, line);
            });
        }
        while usb.has_room(LOG) && screen.more(|line| next(&mut records, line)) {
            let sent = usb.send(LOG, screen.left());
            screen.went(sent);
        }
        irq.done();
        irq.wait_for(LOOKS_MS);
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "usb-console", run)
}

aspis_rt::entry!(main);
