// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver asks the kernel for, besides its device: the clients'
//! buffers, which the device reads by itself, the eventcounts of its frames,
//! and that the kernel stops drawing its console.

#[cfg(aspis_test_build)]
use aspis_boot::env;
#[cfg(aspis_test_build)]
use aspis_display::PAGE;
use aspis_display::{BUFFERS, NotMapped, StillMapped};
use aspis_driver::lent::LentCount;
use aspis_driver::net::Events as _;
use aspis_driver::virtio::IO_BASE;
use aspis_driver::{Calls, Log, Process};
use aspis_rt::interfaces::boot_framebuffer::v1 as boot_framebuffer;
use aspis_rt::interfaces::device::v1 as device;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::{BootFramebuffer, Device, Memory};
use aspis_rt::slots::CSlot;
use aspis_virtio_gpu::modes::Mode;
use aspis_virtio_gpu::screen::Outside;
use idl_rt::kernel::Slot;

use boot_framebuffer::errors::Error as Refused;
use boot_framebuffer::plain::Console;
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
    held: [Option<Held>; BUFFERS],
    /// The frames that reached the screen, and those whose buffer is free
    /// again.
    pub presented: LentCount<'c>,
    pub released: LentCount<'c>,
    /// Whether each buffer and each frame is logged, for a test that holds the
    /// device's own trace against that.
    #[cfg(aspis_test_build)]
    pub says_frames: bool,
}

impl<'c> Port<'c> {
    pub fn new(p: &mut Process<'c, '_>, device: Option<Device>) -> Port<'c> {
        // A route to what the machine hasn't is left out of CAPS (ADR 0073,
        // rule 5).
        let console = p.start.cap("boot_framebuffer");
        Port {
            caller: p.caller,
            log: p.log(),
            device,
            console: console.map(|c| BootFramebuffer::from(Slot(c))),
            held: [const { None }; BUFFERS],
            presented: LentCount::make(p),
            released: LentCount::make(p),
            #[cfg(aspis_test_build)]
            says_frames: env::get(p.start.environment(), "says-frames").is_some(),
        }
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

    fn at(&self, place: usize) -> Option<&Held> {
        self.held.get(place)?.as_ref()
    }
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
        let r = device::Calls::resolve(self.device(), self.at(place)?.io + at).ok()?;
        Some((r.device_address, r.contiguous))
    }

    fn presented(&mut self, _: u64) {
        // Each counts every frame from the first, so each stands at its
        // number. The device has a copy, so the buffer is free too.
        self.presented.advance();
        self.released.advance();
    }
}
