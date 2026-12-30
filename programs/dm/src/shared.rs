// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What lies between the threads: the heap, and memory for long messages.

use aspis_dm::shares;
use aspis_driver::Process;
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::window::Rw;
use aspis_session::{Buffer, Caller, Kernel, Rt};
use idl_rt::kernel::Slot;

pub const PAGE: u64 = 4_096;

/// The arenas, by their threads. The main one has none.
pub const WORKS: usize = 0;
pub const BINDS: usize = 1;
const ARENAS: usize = 2;

pub struct Arenas;

impl Sizes<ARENAS> for Arenas {
    const OCTETS: [usize; ARENAS] = shares::HEAP;
    /// A page is taken when a window or an answer needs it.
    const TOUCHED: [bool; ARENAS] = [false; ARENAS];
}

/// Every block is cleared when it is freed, since a passphrase may be typed
/// anywhere.
#[global_allocator]
pub static HEAP: Clearing<Crossing<ThreadPointer, Arenas, ARENAS, { total::<Arenas, ARENAS>() }>> =
    Clearing::new(Crossing::new());

/// The time in nanoseconds since the node started.
pub fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Advances an eventcount of this process's.
pub fn ring(kernel: &Rt, bell: CSlot) {
    assert!(kernel.advance(bell), "the kernel refused an eventcount");
}

/// Memory for a message of so many octets, with a window onto it.
pub type Room = (CSlot, Rw);

pub fn room(p: &mut Process<'_, '_>, octets: u64) -> Room {
    let pages = octets.div_ceil(PAGE);
    let memory = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
        panic!("no memory for a message: {e:?}");
    }
    let area = p.addresses(pages);
    match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
        Ok(window) => (memory, window),
        Err((_, e)) => panic!("can't map a message: {e:?}"),
    }
}

/// The same as a buffer of the calling thread's.
pub fn buffer<'a>(caller: &Caller<'a, Rt>, (memory, window): Room) -> Buffer<'a, Rt> {
    match Buffer::new(&caller.kernel, caller.space, memory, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer: {e:?}"),
    }
}
