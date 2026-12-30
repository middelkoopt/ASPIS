// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Large`]: one large block at a time, in a memory object of its own. For a
//! program that needs much memory now and then, such as the provider's 64 MiB
//! for the hash of a passphrase (C38).
//!
//! An arena keeps each page that it ever used, and gives out no block of 32
//! MiB or more. Here **the pages are the process's only while the block
//! lives:** when it is freed, the kernel takes them back, and gives the next
//! block pages of zeros.
//!
//! - A block of [`Large::FROM`] octets or more comes from the object, and never
//!   from the allocator under it. A smaller one never comes from the object.
//! - A second large block while the first one lives can't be had. Nor can one
//!   that is longer than the object, or one before [`Large::lend`].
//! - A page is taken from the process's job when it is first written to, as
//!   everywhere. **Whoever wants to be sure of them reserves them** for the
//!   job: a thread that finds the job without a page ends.
//!
//! [`Clearing`](super::Clearing) goes over it, so a large block is cleared
//! before its pages go back.
//!
//! ```ignore
//! #[global_allocator]
//! static HEAP: Clearing<Large<Arenas<ThreadPointer, { 1 << 20 }, 0>>> =
//!     Clearing::new(Large::new(Arenas::new()));
//! // In `main`, once:
//! HEAP.inner().lend(area, memory).expect("memory for the large block");
//! ```

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{null_mut, with_exposed_provenance_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aspis_interfaces::aspis::kernel::memory::v1::Calls as _;
use idl_rt::kernel::Slot;

use crate::kernel::Memory;
use crate::window::{Area, Rw, WindowError};

const PAGE: usize = 4096;

/// An allocator with a place for one large block beside `A` (module docs).
pub struct Large<A> {
    under: A,
    /// The object's slot, its address in the process, and its octets, which
    /// are 0 until there is one. They are written once, the length last.
    memory: AtomicU64,
    base: AtomicUsize,
    len: AtomicUsize,
    /// Whether [`Large::lend`] was called.
    lent: AtomicBool,
    /// Whether a block has the object.
    taken: AtomicBool,
}

impl<A> Large<A> {
    /// The octets from which on a block is a large one. No arena can have such
    /// a block, so nothing is taken away from one.
    pub const FROM: usize = 32 << 20;

    /// `under` has every smaller block. There is no object yet.
    pub const fn new(under: A) -> Self {
        Large {
            under,
            memory: AtomicU64::new(0),
            base: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
            lent: AtomicBool::new(false),
            taken: AtomicBool::new(false),
        }
    }

    /// The allocator under it.
    pub const fn inner(&self) -> &A {
        &self.under
    }

    /// Maps `memory` over the whole of `area`, for good. The large block is
    /// there from then on. [`WindowError::Taken`] if there is an object
    /// already.
    ///
    /// The process made `memory` for this. **What this can't check is that
    /// nobody else has a capability to it, or uses this one,** as with
    /// [`Only`](crate::window::Only).
    pub fn lend(&self, area: Area, memory: Memory) -> Result<(), (Area, WindowError)> {
        if self.lent.swap(true, Ordering::Relaxed) {
            return Err((area, WindowError::Taken));
        }
        let octets = area.pages().saturating_mul(PAGE as u64);
        let window = match Rw::map_in(area, memory, 0) {
            Ok(window) => window,
            Err(e) => {
                self.lent.store(false, Ordering::Relaxed);
                return Err(e);
            }
        };
        // A window that is dropped stays mapped, and keeps its area.
        let base = usize::try_from(window.address()).unwrap_or(0);
        self.memory.store(memory.slot().0, Ordering::Relaxed);
        self.base.store(base, Ordering::Relaxed);
        let len = usize::try_from(octets).unwrap_or(0);
        self.len.store(len, Ordering::Release);
        Ok(())
    }

    /// The object as a block, if `layout` has room there and nobody has it.
    fn take(&self, layout: Layout) -> *mut u8 {
        let len = self.len.load(Ordering::Acquire);
        if layout.size() > len || layout.align() > PAGE || self.taken.swap(true, Ordering::Acquire)
        {
            return null_mut();
        }
        with_exposed_provenance_mut(self.base.load(Ordering::Relaxed))
    }

    /// Takes the block back. Its pages go to the job.
    fn give_back(&self) {
        let memory = Memory::from(Slot(self.memory.load(Ordering::Relaxed)));
        let pages = (self.len.load(Ordering::Relaxed) / PAGE) as u64;
        // If the kernel refuses, the pages stay, and are as good.
        let _ = memory.decommit(0, pages);
        self.taken.store(false, Ordering::Release);
    }
}

// SAFETY: a small block is `A`'s, with its layout. The large one is the whole
// object, which is mapped read-write for the process's life in an area that
// nobody else maps in, and whose capability its maker gave up (`lend`). So it
// is valid for reads and writes and overlaps nothing of `A`'s. `taken` lets one
// block at a time have it, aligned to a page. Nothing here unwinds unless `A`
// does.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Large<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= Self::FROM {
            return self.take(layout);
        }
        // SAFETY: the caller's promise, passed on.
        unsafe { self.under.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() >= Self::FROM {
            return self.give_back();
        }
        // SAFETY: the caller's promise, passed on: a block of this size came
        // from there.
        unsafe { self.under.dealloc(ptr, layout) }
    }
}
