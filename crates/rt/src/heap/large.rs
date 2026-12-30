// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Large`]: one large block at a time, in a memory object of its own. For a
//! program that needs much memory now and then, such as the provider's 64 MiB
//! for the hash of a passphrase (C38).
//!
//! An arena gives out no block of 32 MiB or more.
//!
//! - A block of [`Large::FROM`] octets or more comes from the object, and never
//!   from the allocator under it. A smaller one never comes from the object.
//! - A second large block while the first one lives can't be had. Nor can one
//!   that is longer than the object, or one before [`Large::lend`].
//! - A page is taken from the process's job when it is first written to, as
//!   everywhere, **and stays the process's.** Whoever wants to be sure of them
//!   reserves them for the job: a thread that finds the job without a page
//!   ends. Pages that are reserved are nobody else's in any case, so giving
//!   them back would only cost their making once more, which took longer than
//!   the hash itself.
//! - **[`Large::warm`] takes them ahead,** a few at a time, so that the first
//!   block doesn't wait for them.
//!
//! [`Clearing`](super::Clearing) goes over it, so nothing of a large block is
//! left when it is freed.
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
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::kernel::Memory;
use crate::window::{Area, Rw, WindowError};

const PAGE: usize = 4096;

/// An allocator with a place for one large block beside `A` (module docs).
pub struct Large<A> {
    under: A,
    /// The object's address in the process, and its octets, which are 0 until
    /// there is one. They are written once, the length last.
    base: AtomicUsize,
    len: AtomicUsize,
    /// Whether [`Large::lend`] was called.
    lent: AtomicBool,
    /// Whether a block has the object.
    taken: AtomicBool,
    /// How many of its pages [`Large::warm`] has taken.
    warm: AtomicUsize,
}

impl<A> Large<A> {
    /// The octets from which on a block is a large one. No arena can have such
    /// a block, so nothing is taken away from one.
    pub const FROM: usize = 32 << 20;

    /// `under` has every smaller block. There is no object yet.
    pub const fn new(under: A) -> Self {
        Large {
            under,
            base: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
            lent: AtomicBool::new(false),
            taken: AtomicBool::new(false),
            warm: AtomicUsize::new(0),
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

    /// Has the process take so many pages more of the object, by writing to
    /// them. Whether some are left to take. While a block has the object
    /// nothing is done: that block takes them itself.
    pub fn warm(&self, pages: usize) -> bool {
        let all = self.len.load(Ordering::Acquire) / PAGE;
        let from = self.warm.load(Ordering::Relaxed);
        if from >= all {
            return false;
        }
        if self.taken.swap(true, Ordering::Acquire) {
            return true;
        }
        let to = all.min(from.saturating_add(pages));
        let base = self.base.load(Ordering::Relaxed);
        for page in from..to {
            let at = with_exposed_provenance_mut::<u8>(base + page * PAGE);
            // SAFETY: the octet is in the object, which `lend` mapped
            // read-write for good, and `taken` keeps every block out of it
            // meanwhile. A free object is zeros, so nothing changes.
            unsafe { at.write_volatile(0) };
        }
        self.warm.store(to, Ordering::Relaxed);
        self.taken.store(false, Ordering::Release);
        to < all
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
            // Its pages stay (module docs).
            return self.taken.store(false, Ordering::Release);
        }
        // SAFETY: the caller's promise, passed on: a block of this size came
        // from there.
        unsafe { self.under.dealloc(ptr, layout) }
    }
}
