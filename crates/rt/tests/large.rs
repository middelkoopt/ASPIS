// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One large block in a memory object of its own (`aspis_rt::heap::large`).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::memory_v1;
use aspis_rt::heap::{Clearing, large::Large};
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::{Area, WindowError};
use common::{Answer, recorder};
use idl_rt::kernel::Slot;

const PAGE: usize = 4096;
/// The object: 34 MiB, a little more than the shortest large block.
const PAGES: usize = 34 << 8;
const LEN: usize = PAGES * PAGE;
const OBJECT: u64 = 0x30;
/// `no_memory` of `aspis.kernel.memory`.
const NO_MEMORY: u16 = 17;

type Heap = Clearing<Large<System>>;

fn layout(size: usize) -> Layout {
    Layout::from_size_align(size, 8).unwrap()
}

/// Memory of the tests' own in place of what the kernel would map.
struct Pages(*mut u8);

impl Pages {
    fn new() -> Pages {
        // SAFETY: a layout that isn't empty.
        Pages(unsafe { System.alloc_zeroed(Layout::from_size_align(LEN, PAGE).unwrap()) })
    }

    fn area(&self, pages: usize) -> Area {
        let space = AddressSpace::from(Slot(0x20));
        let base = self.0.expose_provenance() as u64;
        // SAFETY: the memory is the test's own, page-aligned, and is there for
        // as long as the test runs.
        unsafe { Area::new(space, base, pages as u64) }.unwrap()
    }

    fn is_clear(&self) -> bool {
        // SAFETY: no block has the memory now.
        let all = unsafe { std::slice::from_raw_parts(self.0, LEN) };
        all.iter().all(|octet| *octet == 0)
    }
}

/// A kernel whose object has [`PAGES`] pages, and what it was asked. Its map
/// fails while `refuses`.
fn kernel(refuses: Rc<Cell<bool>>) -> Rc<std::cell::RefCell<Vec<common::Seen>>> {
    recorder(move |c| match c.method {
        memory_v1::info::INDEX => Answer {
            word: 0,
            output: vec![PAGES as u64, 0, 0],
        },
        memory_v1::map::INDEX if refuses.get() => Answer {
            word: Error::own(NO_MEMORY).word(),
            output: vec![],
        },
        _ => Answer::default(),
    })
}

fn lent(pages: &Pages) -> Heap {
    let heap = Clearing::new(Large::new(System));
    let lent = heap
        .inner()
        .lend(pages.area(PAGES), Memory::from(Slot(OBJECT)));
    lent.unwrap();
    heap
}

#[test]
fn a_large_block_is_the_object_and_nothing_of_it_is_left() {
    let seen = kernel(Rc::default());
    let pages = Pages::new();
    let heap = lent(&pages);
    let mapped = seen.borrow().len();
    for size in [LEN, Large::<System>::FROM] {
        // SAFETY: each block is live from `alloc` to `dealloc`.
        unsafe {
            let block = heap.alloc(layout(size));
            assert_eq!(block, pages.0);
            block.write_bytes(0xa5, size);
            assert!(!pages.is_clear());
            heap.dealloc(block, layout(size));
        }
        assert!(pages.is_clear(), "cleared when it is freed");
    }
    // The pages stay.
    assert_eq!(seen.borrow().len(), mapped);
}

#[test]
fn one_large_block_at_a_time_and_none_that_does_not_fit() {
    kernel(Rc::default());
    let pages = Pages::new();
    let from = Large::<System>::FROM;
    let none = Clearing::new(Large::new(System));
    // SAFETY: each block is live from `alloc` to `dealloc`.
    unsafe {
        assert!(none.alloc(layout(from)).is_null(), "nothing was lent yet");
        let heap = lent(&pages);
        assert!(heap.alloc(layout(LEN + 1)).is_null(), "too long");
        let aligned = Layout::from_size_align(from, 2 * PAGE).unwrap();
        assert!(heap.alloc(aligned).is_null(), "the object is page-aligned");
        let block = heap.alloc(layout(from));
        assert_eq!(block, pages.0);
        assert!(heap.alloc(layout(from)).is_null(), "it is taken");
        // A smaller block is the other allocator's, whatever happens here.
        let small = heap.alloc(layout(from - 1));
        assert!(!small.is_null() && small != pages.0);
        heap.dealloc(small, layout(from - 1));
        heap.dealloc(block, layout(from));
        let again = heap.alloc(layout(from));
        assert_eq!(again, pages.0);
        heap.dealloc(again, layout(from));
    }
}

/// The pages are taken before a block needs them, once each, and never under a
/// block.
#[test]
fn the_pages_can_be_taken_ahead() {
    kernel(Rc::default());
    let pages = Pages::new();
    let none = Clearing::new(Large::new(System));
    assert!(!none.inner().warm(1), "nothing was lent yet");
    let heap = lent(&pages);
    let large = heap.inner();
    assert!(large.warm(PAGES / 2));
    // SAFETY: the block is live from `alloc` to `dealloc`.
    unsafe {
        let block = heap.alloc(layout(LEN));
        block.write_bytes(0xa5, LEN);
        assert!(large.warm(PAGES), "a block has them");
        let all = std::slice::from_raw_parts(block, LEN);
        assert!(all.iter().all(|octet| *octet == 0xa5));
        heap.dealloc(block, layout(LEN));
    }
    assert!(large.warm(PAGES / 2 - 1));
    assert!(!large.warm(PAGES));
    assert!(!large.warm(PAGES), "all are there");
    assert!(pages.is_clear());
}

#[test]
fn a_program_lends_one_object_and_an_error_leaves_none() {
    let refuses = Rc::new(Cell::new(true));
    kernel(refuses.clone());
    let pages = Pages::new();
    let heap = Clearing::new(Large::new(System));
    let object = || Memory::from(Slot(OBJECT));
    let (area, why) = heap.inner().lend(pages.area(PAGES), object()).unwrap_err();
    assert!(matches!(why, WindowError::Map(_)), "{why:?}");
    let from = Large::<System>::FROM;
    // SAFETY: a layout that isn't empty.
    assert!(unsafe { heap.alloc(layout(from)) }.is_null());
    refuses.set(false);
    // More addresses than the object has pages.
    let more = pages.area(PAGES + 1);
    let (_, why) = heap.inner().lend(more, object()).unwrap_err();
    assert_eq!(why, WindowError::BadRange);
    heap.inner().lend(area, object()).unwrap();
    let (_, why) = heap.inner().lend(pages.area(PAGES), object()).unwrap_err();
    assert_eq!(why, WindowError::Taken);
}
