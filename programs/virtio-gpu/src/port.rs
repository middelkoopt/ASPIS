// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver asks the kernel for, besides its device: the clients'
//! buffers, which the device reads by itself, the eventcounts of its frames,
//! and that the kernel stops drawing its console.

#[cfg(aspis_test_build)]
use aspis_boot::env;
use aspis_display::{BUFFERS, NotMapped, PAGE, StillMapped};
use aspis_driver::lent::LentCount;
use aspis_driver::net::Events as _;
use aspis_driver::virtio::IO_BASE;
use aspis_driver::{Calls, Log, Process, say};
use aspis_rt::interfaces::boot_framebuffer::v1 as boot_framebuffer;
use aspis_rt::interfaces::device::v1 as device;
use aspis_rt::interfaces::memory::v1 as memory;
#[cfg(aspis_test_build)]
use aspis_rt::interfaces::sched_context::v1 as sched_context;
#[cfg(aspis_test_build)]
use aspis_rt::kernel::SchedContext;
use aspis_rt::kernel::{BootFramebuffer, Device, DeviceMemory, Memory};
use aspis_rt::slots::CSlot;
use aspis_virtio::restart::{Access, MOST, Restart};
use aspis_virtio_gpu::link::PAGES;
use aspis_virtio_gpu::modes::Mode;
use aspis_virtio_gpu::screen::Outside;
use idl_rt::kernel::Slot;

use boot_framebuffer::errors::Error as Refused;
use boot_framebuffer::plain::Console;
use boot_framebuffer::types::Action;
use device::errors::Error;

/// `memory/info`'s flags word (`aspis.kernel.memory`): the kind, and what a
/// client's buffer may not be: destroyed, still being made, a clone, whose pages
/// a device can't have, or an object of the boot's.
const KIND: u64 = 0b11;
const ANONYMOUS: u64 = 1;
const NOT_A_BUFFER: u64 = 1 << 9 | 1 << 11 | 1 << 12 | 1 << 13;

/// Where the clients' buffers are in the device's address space: 4 MiB after
/// what the driver shares with it. The addresses are fixed, so all tables that
/// the device's mappings ever need fit into the 14 pages that its kernel object
/// has for them.
const WINDOW_AT: u64 = IO_BASE + 4 * 1024 * 1024;

/// Where the framebuffer that the kernel draws on is there, behind what the driver
/// shares with the device. It fits if it has up to 3.7 MiB, as one of 1024x768
/// does.
const KERNELS_AT: u64 = IO_BASE + PAGES * PAGE;

/// A client's memory, and where the device sees it.
struct Held {
    memory: CSlot,
    io: u64,
}

pub struct Port<'c> {
    caller: &'c Calls<'c>,
    pub log: Log,
    /// None on a machine without the device: then nobody can import a buffer.
    device: Option<Device>,
    /// The kernel's console, if the firmware set up a framebuffer.
    console: Option<BootFramebuffer>,
    /// The size of that, and where it begins in its first page, if the device
    /// reads it.
    kernels: Option<(Mode, u64)>,
    held: [Option<Held>; BUFFERS],
    /// The frames that reached the screen, and those whose buffer is free
    /// again.
    pub presented: LentCount<'c>,
    pub released: LentCount<'c>,
    /// Whether each buffer and each frame is logged, for a test that holds the
    /// device's own trace against that.
    #[cfg(aspis_test_build)]
    pub says_frames: bool,
    /// The main thread's context, whose processor time a test build says.
    #[cfg(aspis_test_build)]
    main: u64,
}

impl<'c> Port<'c> {
    pub fn new(p: &mut Process<'c, '_>, device: Option<Device>) -> Port<'c> {
        // A route to what the machine hasn't is left out of CAPS (ADR 0073,
        // rule 5).
        let console = p.start.cap("boot_framebuffer");
        let console = console.map(|c| BootFramebuffer::from(Slot(c)));
        let pixels = p.start.cap("framebuffer").map(|c| Memory::from(Slot(c)));
        let kernels = match (&device, &console, &pixels) {
            (Some(device), Some(console), Some(pixels)) => {
                let kernels = gives_kernels(device, console, pixels);
                if kernels.is_none() {
                    say!(p, "the kernel's console can't be shown on this device");
                }
                kernels
            }
            _ => None,
        };
        Port {
            caller: p.caller,
            log: p.log(),
            device,
            console,
            kernels,
            held: [const { None }; BUFFERS],
            presented: LentCount::make(p),
            released: LentCount::make(p),
            #[cfg(aspis_test_build)]
            says_frames: env::get(p.start.environment(), "says-frames").is_some(),
            #[cfg(aspis_test_build)]
            main: p.start.block.self_.main_sc,
        }
    }

    /// The processor time that both threads have had since the process started, as
    /// `bootfb` says it: for whoever measures the driver from outside. The kernel
    /// adds to it when a thread leaves its core, so the call under way isn't in
    /// it.
    #[cfg(aspis_test_build)]
    pub fn says_what_it_used(&self) {
        let [worker, _] = aspis_driver::worker::made();
        let used = |context: u64| {
            let context = SchedContext::from(Slot(context));
            let counts = sched_context::Calls::consumed(&context).unwrap_or(0);
            aspis_rt::time::to_nanos(counts).unwrap_or(0) / 1_000
        };
        let (calls, waits) = (used(worker), used(self.main));
        self.log.say(format_args!(
            "measured: processor time: calls {calls} us, beside them {waits} us"
        ));
    }

    /// In how many pieces the device finds the buffer at `place`.
    #[cfg(aspis_test_build)]
    fn says_buffer(&mut self, place: usize, pages: u64) {
        if !self.says_frames {
            return;
        }
        let (mut at, mut pieces) = (0, 0);
        while at < pages * PAGE
            && let Some((_, octets)) = self.find(place, at)
        {
            (at, pieces) = (at + octets, pieces + 1);
        }
        let log = &self.log;
        log.say(format_args!("a buffer of {pages} pages in {pieces} pieces"));
    }

    /// Leaves the kernel what shows a panic's report on the device, whose registers
    /// these are. Whether it took it: it doesn't for a device that no IOMMU stands
    /// before, since that could then write anywhere.
    pub fn leaves_for_panic(&self, registers: &DeviceMemory, steps: &Restart) -> bool {
        let Some(console) = &self.console else {
            return false;
        };
        let mut all = [boot_framebuffer::plain::Step {
            offset: 0,
            value: 0,
            action: Action::WRITE8,
        }; MOST];
        let mut count = 0;
        for (to, s) in all.iter_mut().zip(steps.steps()) {
            *to = boot_framebuffer::plain::Step {
                offset: s.at,
                value: s.value,
                action: match s.access {
                    Access::Write8 => Action::WRITE8,
                    Access::Write16 => Action::WRITE16,
                    Access::Write32 => Action::WRITE32,
                    Access::Await8 => Action::AWAIT8,
                },
            };
            count += 1;
        }
        let steps = all.get(..count).unwrap_or_default();
        let r = boot_framebuffer::Calls::on_panic(
            console,
            registers.slot(),
            self.device().slot(),
            steps,
        );
        r.is_ok()
    }

    /// The mode that the firmware's framebuffer has, if this driver has it too.
    pub fn firmwares(&self) -> Option<Mode> {
        let i = boot_framebuffer::Calls::info(self.console.as_ref()?).ok()?;
        Mode::of(i.width, i.height)
    }

    fn device(&self) -> &Device {
        match &self.device {
            Some(d) => d,
            None => panic!("there is no device"),
        }
    }

    /// Where the device finds one of its own addresses.
    fn reach(&self, io: u64) -> Option<(u64, u64)> {
        let r = device::Calls::resolve(self.device(), io).ok()?;
        Some((r.device_address, r.contiguous))
    }

    fn at(&self, place: usize) -> Option<&Held> {
        self.held.get(place)?.as_ref()
    }
}

/// Lets the device read the framebuffer that the kernel draws on, for as long as
/// this run lives. None if the device has no picture of its form, or no room.
fn gives_kernels(
    device: &Device,
    console: &BootFramebuffer,
    pixels: &Memory,
) -> Option<(Mode, u64)> {
    let i = boot_framebuffer::Calls::info(console).ok()?;
    let mode = Mode {
        width: i.width,
        height: i.height,
    };
    let is_plain = i.format == boot_framebuffer::types::PixelFormat::BGRX8888
        && i.stride == i.width
        && i.width > 0
        && i.height > 0;
    let end = i.offset.checked_add(mode.octets())?;
    let pages = end.div_ceil(PAGE);
    if !is_plain || end > i.octets || KERNELS_AT + pages * PAGE > WINDOW_AT {
        return None;
    }
    let access = device::types::Access::READ;
    let mapped = device::Calls::map(device, pixels.slot(), KERNELS_AT, 0, pages, access);
    mapped.ok().map(|_| (mode, i.offset))
}

impl Outside for Port<'_> {
    /// The slot that a request's capability came in. None if it was no memory
    /// at all.
    type Memory = Option<CSlot>;
    type Console = Console;

    fn claim(&mut self) -> Option<Console> {
        match boot_framebuffer::Calls::claim(self.console.as_ref()?) {
            Ok(c) => c.on_screen.then_some(c),
            // It is retired: nobody draws there any more. This driver draws
            // elsewhere.
            Err(e) if matches!(e.app(), Some(Refused::InvalidArgument(_))) => None,
            Err(e) => panic!("the kernel's claim: {e:?}"),
        }
    }

    fn kernels(&mut self) -> Option<Mode> {
        let (mode, _) = self.kernels?;
        let r = boot_framebuffer::Calls::state(self.console.as_ref()?).ok()?;
        (r == boot_framebuffer::types::State::KERNEL).then_some(mode)
    }

    fn framebuffer(&mut self) -> Option<Mode> {
        self.kernels.map(|(mode, _)| mode)
    }

    fn find_kernels(&mut self, at: u64) -> Option<(u64, u64)> {
        let (_, offset) = self.kernels?;
        self.reach(KERNELS_AT + offset + at)
    }

    fn pages(&mut self, memory: &Option<CSlot>) -> Option<u64> {
        let memory = Memory::from(Slot(memory.as_ref()?.address));
        // Not memory, or gone.
        let i = memory::Calls::info(&memory).ok()?;
        (i.flags & (KIND | NOT_A_BUFFER) == ANONYMOUS).then_some(i.pages)
    }

    /// The kernel makes the pages that were never written, of zeros.
    fn map(
        &mut self,
        place: usize,
        at: u64,
        memory: Option<CSlot>,
        pages: u64,
    ) -> Result<(), NotMapped> {
        let from = memory.ok_or(NotMapped::Memory)?;
        let Calls { kernel, space, .. } = self.caller;
        // The runtime deletes what is left in the request's slot.
        let Ok(kept) = space.keep(kernel, from) else {
            return Err(NotMapped::Memory);
        };
        let (io, object) = (WINDOW_AT + at, Slot(kept.address));
        let access = device::types::Access::READ;
        if let Err(e) = device::Calls::map(self.device(), object, io, 0, pages, access) {
            let why = match e.app() {
                Some(Error::NoMemory(_) | Error::Busy(_) | Error::AtLimit(_)) => {
                    NotMapped::NoMemory
                }
                // The client's memory, or its capability, which it may have
                // taken away meanwhile.
                Some(
                    Error::ObjectDestroyed(_)
                    | Error::InvalidCapability(_)
                    | Error::WrongKind(_)
                    | Error::MissingRight(_)
                    | Error::InvalidArgument(_)
                    | Error::Unavailable(_),
                ) => NotMapped::Memory,
                _ => panic!("no mapping for the device: {e:?}"),
            };
            space.discard(kernel, kept);
            return Err(why);
        }
        if let Some(held) = self.held.get_mut(place) {
            *held = Some(Held { memory: kept, io });
        }
        #[cfg(aspis_test_build)]
        self.says_buffer(place, pages);
        Ok(())
    }

    fn unmap(&mut self, place: usize) -> Result<(), StillMapped> {
        let held = self.held.get_mut(place).and_then(Option::take);
        let held = held.ok_or(StillMapped)?;
        let ended = match device::Calls::unmap(self.device(), held.io) {
            Ok(()) => Ok(()),
            // Its client has ended it already.
            Err(e) if matches!(e.app(), Some(Error::InvalidArgument(_))) => Ok(()),
            Err(e) => {
                let log = &self.log;
                log.say(format_args!("a buffer can't be unmapped: {e:?}"));
                Err(StillMapped)
            }
        };
        self.caller.space.discard(&self.caller.kernel, held.memory);
        ended
    }

    fn is_mapped(&mut self, place: usize) -> bool {
        self.find(place, 0).is_some()
    }

    fn find(&mut self, place: usize, at: u64) -> Option<(u64, u64)> {
        self.reach(self.at(place)?.io + at)
    }

    fn presented(&mut self, _: u64) {
        // Each counts every frame from the first, so each stands at its
        // number. The device has a copy, so the buffer is free too.
        self.presented.advance();
        self.released.advance();
    }
}
