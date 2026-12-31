// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver leaves for a panic, played as the kernel plays it: the driver
//! does nothing any more, and somebody who knows nothing of the device makes the
//! accesses of the list.

mod common;

use std::rc::Rc;

use aspis_virtio::Registers;
use aspis_virtio::restart::{Access, MOST, Restart};
use aspis_virtio_gpu::Gpu;
use aspis_virtio_gpu::modes::Mode;
use common::driver::{Rng, each};
use common::{Bench, Did, Lie, Memory, PAGE, Picture, Port, SMALL, device, owner, rect};

const KERNELS: Mode = Mode {
    width: 80,
    height: 31,
};

/// A device on a machine with a framebuffer of the kernel's, which is memory 0.
fn beside(mode: Mode, scattered: bool) -> Bench {
    let (device, world) = device(|_| {});
    let octets = mode.octets().next_multiple_of(PAGE as u64);
    let mut w = world.borrow_mut();
    w.scattered = scattered;
    w.memories.push(Memory {
        words: vec![0x55; octets as usize / 4],
        gone: false,
    });
    w.kernels = Some((mode, 0));
    drop(w);
    let port = Port(Rc::clone(&world), device.back(|d| Rc::clone(&d.given)));
    let gpu = Gpu::start(device, port, Some(SMALL)).unwrap();
    Bench { gpu, world }
}

/// Makes the accesses. Nobody waits for more than a moment.
fn play(b: &mut Bench, list: &Restart) {
    let mut registers = b.gpu.device().registers();
    for s in list.steps() {
        match s.access {
            Access::Write8 => registers.write8(list.bar, s.at, s.value as u8),
            Access::Write16 => registers.write16(list.bar, s.at, s.value as u16),
            Access::Write32 => registers.write32(list.bar, s.at, s.value),
            Access::Await8 => {
                let is = registers.read8(list.bar, s.at);
                assert_eq!(u32::from(is), s.value, "at {:#x}", s.at);
            }
        }
    }
}

/// The report is on the screen, and nothing else.
fn shows(b: &mut Bench, report: &Picture) {
    assert!(b.screen().as_ref() == Some(report), "no report");
    b.back(|d| {
        assert!(!d.on, "a pointer on the report");
        assert_eq!(d.resources(), 1);
    });
}

/// The kernel's report, which it draws after the driver has stopped.
fn report(b: &mut Bench) -> Picture {
    let mut report = Picture::of(KERNELS, 0x0014_181f);
    report.fill(&rect(0, 5, 60, 20), |x, y| x * y);
    b.write(0, &report);
    report
}

/// The device is told, in this order, what puts the framebuffer on the screen,
/// whichever pages it lies in.
#[test]
fn the_report_is_shown() {
    for scattered in [false, true] {
        let mut b = beside(KERNELS, scattered);
        let list = *b.gpu.for_panic().expect("a list");
        assert!(list.steps().len() <= MOST);
        assert_eq!(list.bar, 4);
        let by = owner(1, 1);
        let (_, buffer) = b.client(by, 0x10);
        b.gpu
            .set_pointer(by.badge, 0, Some(&[0xff; 8 * 8 * 4]), (8, 8), (0, 0))
            .unwrap();
        b.gpu.move_pointer(by.badge, 0, (5, 5), true).unwrap();
        let whole = [rect(0, 0, SMALL.width, SMALL.height)];
        b.gpu.present(by.badge, 0, buffer, whole).unwrap();
        b.rest().unwrap();
        assert!(b.back(|d| d.on), "no pointer before");
        let report = report(&mut b);
        b.did();
        play(&mut b, &list);
        shows(&mut b, &report);
        let all = (0, 0, 80, 31);
        let did = b.did();
        let entries = if scattered { 3 } else { 1 };
        assert_eq!(did[0], Did::Reset);
        assert!(did.contains(&Did::Cursor(false, (0, 0), 0)));
        let commands: Vec<_> = did[1..]
            .iter()
            .filter(|d| !matches!(d, Did::Cursor(..)))
            .collect();
        let wanted = [
            Did::Create(1, 80, 31),
            Did::Attach(1, entries),
            Did::Transfer(1, all),
            Did::SetScanout(1),
            Did::Flush(1, all),
        ];
        assert_eq!(commands, wanted.iter().collect::<Vec<_>>());
    }
}

/// At any moment: with commands that the device still has, after a start anew,
/// before the first claim and while a device hangs.
#[test]
fn it_is_shown_at_any_moment() {
    each(200, |rng: &mut Rng| {
        let mut b = beside(KERNELS, rng.once_in(2));
        let list = *b.gpu.for_panic().expect("a list");
        let by = owner(1, 1);
        if rng.once_in(4) {
            b.world.borrow_mut().console = Some("the kernel's");
            let _ = b.gpu.mirror();
        } else {
            let (_, buffer) = b.client(by, 0x10);
            for _ in 0..rng.below(6) {
                // A device that never answers makes the driver start it anew.
                let lie = (1 + rng.below(6) as u32, Lie::Never);
                let is_lying = rng.once_in(3);
                b.back(|d| {
                    d.slow = rng.below(3) * 10;
                    if is_lying {
                        d.lies.push(lie);
                    }
                });
                let place = (rng.below(60) as u32, rng.below(40) as u32);
                let _ = b.gpu.move_pointer(by.badge, 0, place, true);
                let whole = [rect(0, 0, SMALL.width, SMALL.height)];
                let _ = b.gpu.present(by.badge, 0, buffer, whole);
            }
        }
        b.back(|d| d.lies.clear());
        // The accesses are the same after each start.
        if let Some(now) = b.gpu.for_panic() {
            assert_eq!(now.steps(), list.steps());
        }
        let report = report(&mut b);
        b.back(|d| (d.slow, d.slow_all) = (0, 0));
        play(&mut b, &list);
        shows(&mut b, &report);
    });
}

/// No list without a framebuffer, or with one in more pieces than there is room
/// for.
#[test]
fn no_list_for_what_the_device_cannot_read() {
    assert!(Bench::small().gpu.for_panic().is_none());
    for (pages, is_there) in [(128, true), (129, false)] {
        let mode = Mode {
            width: 1024,
            height: pages,
        };
        let gpu = beside(mode, true).gpu;
        assert_eq!(gpu.for_panic().is_some(), is_there, "{pages} pages");
    }
}
