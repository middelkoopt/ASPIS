// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What lies between the threads: the heap, the two rings, the claim's
//! console, the eventcounts that wake each thread, and what the thread that
//! draws is doing.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aspis_display_svg::limits::{DRAWING_HEAP, KEYS_HEAP};
use aspis_display_svg::{Size, ToDesk, ToStudio};
use aspis_driver::Process;
use aspis_rt::handoff::Ring;
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel, Rt};
use klog::Level;
use klog::screen::OnScreen;

/// The arenas, by their threads. A block may be freed by either of them: a
/// client's batch is made by the one, and dropped by the other.
pub const DRAWING_ARENA: usize = 0;
pub const KEYS_ARENA: usize = 1;
const ARENAS: usize = 2;

pub struct Arenas;

impl Sizes<ARENAS> for Arenas {
    const OCTETS: [usize; ARENAS] = [DRAWING_HEAP, KEYS_HEAP];
    /// The pictures take their pages when there are surfaces. The thread that
    /// takes keys never waits for a page.
    const TOUCHED: [bool; ARENAS] = [false, true];
}

/// Every block is cleared when it is freed.
#[global_allocator]
pub static HEAP: Clearing<Crossing<ThreadPointer, Arenas, ARENAS, { total::<Arenas, ARENAS>() }>> =
    Clearing::new(Crossing::new());

/// What the thread that draws says.
pub enum FromDrawing {
    Studio(ToDesk),
    /// The display is this process's now. With the kernel's console, if that
    /// was on the screen until then.
    Claimed(Option<Kernels>),
    /// The output has another size than before.
    Resized(Size),
}

/// The kernel's console, as the claim says it.
#[derive(Clone, Copy)]
pub struct Kernels {
    pub on_screen: OnScreen,
    pub cell_height: u32,
    pub level: Level,
}

/// Messages on their way at one time. What finds no place stays in the
/// sender's outbox, which has room for all that there can be
/// (`aspis_display_svg::Message::MOST`), and is offered again after
/// [`AGAIN_NS`].
const ON_THEIR_WAY: usize = 64;
pub const AGAIN_NS: u64 = 5_000_000;

pub static TO_DRAWING: Ring<ToStudio, ON_THEIR_WAY> = Ring::new();
pub static FROM_DRAWING: Ring<FromDrawing, ON_THEIR_WAY> = Ring::new();

/// The end of [`TO_DRAWING`] and that of [`FROM_DRAWING`] that a thread has.
pub type Sends<T> = aspis_rt::handoff::Sender<'static, T, ON_THEIR_WAY>;
pub type Receives<T> = aspis_rt::handoff::Receiver<'static, T, ON_THEIR_WAY>;

/// The eventcounts between the threads. Whoever has left something for a
/// thread advances its own afterwards, so nothing is missed.
#[derive(Clone, Copy)]
pub struct Bells {
    /// Bound to the thread that takes keys, so that it ends its receive.
    pub keys: CSlot,
    pub drawing: CSlot,
    /// The thread that draws has stopped for good.
    pub rests: CSlot,
}

impl Bells {
    pub fn make(p: &mut Process<'_, '_>, keys: CSlot) -> Bells {
        Bells {
            keys,
            drawing: p.make(Object::Eventcount),
            rests: p.make(Object::Eventcount),
        }
    }
}

/// Advances an eventcount of this process's.
pub fn ring(kernel: &Rt, bell: CSlot) {
    assert!(kernel.advance(bell), "the kernel refused an eventcount");
}

/// The time since the machine started, in nanoseconds: the desk's and the
/// studio's time.
pub fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The node shuts down: nothing more is drawn.
pub static STOPS: AtomicBool = AtomicBool::new(false);

/// Since when the thread that draws has been at one pass, in nanoseconds, or 0
/// while it sleeps or waits for the display's driver.
static AT_WORK: AtomicU64 = AtomicU64::new(0);

/// The thread that draws begins a pass, or a part of one.
pub fn works() {
    #[cfg(aspis_test_build)]
    crate::meter::passed(AT_WORK.load(Ordering::Relaxed));
    AT_WORK.store(now().max(1), Ordering::Relaxed);
}

/// It waits for something that has an end of its own.
pub fn waits() {
    #[cfg(aspis_test_build)]
    crate::meter::passed(AT_WORK.load(Ordering::Relaxed));
    AT_WORK.store(0, Ordering::Relaxed);
}

/// Whether it has been at the same pass for longer than this.
pub fn hangs(ns: u64) -> bool {
    match AT_WORK.load(Ordering::Relaxed) {
        0 => false,
        since => now().saturating_sub(since) > ns,
    }
}
