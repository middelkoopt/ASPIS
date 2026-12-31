// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The arenas whose blocks any thread may free (`aspis_rt::heap::crossing`),
//! with real threads. Every wait here has an end: a test that breaks fails.

use std::alloc::{GlobalAlloc, Layout};
use std::ops::Deref;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use aspis_rt::heap::crossing::{Crossing, PAGE, PIECE, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer, takes};

const ARENAS: usize = 4;

struct Rooms;
impl Sizes<ARENAS> for Rooms {
    const OCTETS: [usize; ARENAS] = [256 << 10, 64 << 10, 64 << 10, 128 << 10];
}
type Heap = Clearing<Crossing<ThreadPointer, Rooms, ARENAS, { total::<Rooms, ARENAS>() }>>;

/// A heap at an address of its own, as a static has.
struct Placed(&'static Heap);

impl Placed {
    fn new() -> Placed {
        // SAFETY: a heap is valid when all of it is zeros, as its docs say of
        // a static, and nothing else has this memory.
        let heap = unsafe {
            let at = std::alloc::alloc_zeroed(Layout::new::<Heap>()).cast::<Heap>();
            assert!(!at.is_null());
            at.write(Heap::new(Crossing::new()));
            &*at
        };
        Placed(heap)
    }
}

impl Deref for Placed {
    type Target = Heap;
    fn deref(&self) -> &Heap {
        self.0
    }
}

fn layout(size: usize, align: usize) -> Layout {
    Layout::from_size_align(size, align).unwrap()
}

/// A block on its way, by its address.
#[derive(Clone, Copy, Debug)]
struct Block {
    at: usize,
    layout: Layout,
    tag: u8,
}

impl Block {
    fn new(h: &Heap, layout: Layout, tag: u8) -> Option<Block> {
        // SAFETY: no size here is 0.
        let p = unsafe { h.alloc(layout) };
        if p.is_null() {
            return None;
        }
        assert_eq!(p.addr() % layout.align(), 0);
        for i in 0..layout.size() {
            // SAFETY: the test's own live block.
            unsafe { p.add(i).write((i as u8).wrapping_add(tag) | 1) };
        }
        Some(Block {
            at: p.expose_provenance(),
            layout,
            tag,
        })
    }

    fn pointer(&self) -> *mut u8 {
        std::ptr::with_exposed_provenance_mut(self.at)
    }

    fn free(self, h: &Heap) {
        let p = self.pointer();
        for i in 0..self.layout.size() {
            // SAFETY: a live block, which whoever calls this has alone.
            let is = unsafe { p.add(i).read() };
            assert_eq!(is, (i as u8).wrapping_add(self.tag) | 1, "{self:?} at {i}");
        }
        // SAFETY: as above, and nobody uses it afterwards.
        unsafe { h.dealloc(p, self.layout) };
    }

    fn arena(&self, h: &Heap) -> usize {
        let all = h.inner().addresses();
        all.iter().position(|a| a.contains(&self.at)).unwrap()
    }
}

/// Runs `f` on a thread that has the arena, and waits for it.
fn on<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    thread::scope(|s| s.spawn(f).join().unwrap())
}

#[test]
fn a_thread_has_the_arena_that_it_named_and_no_other() {
    let h = Placed::new();
    let heap = h.inner();
    assert!(!heap.claim(ARENAS), "there is none");
    assert!(heap.claim(2));
    assert!(heap.claim(2), "it has it already");
    assert!(!heap.claim(1), "it has another");
    on(|| {
        assert!(!heap.claim(2), "the first thread has it");
        assert!(heap.claim(1));
        let one = Block::new(&h, layout(100, 8), 1).unwrap();
        assert_eq!(one.arena(&h), 1);
        one.free(&h);
    });
    let two = Block::new(&h, layout(100, 8), 2).unwrap();
    assert_eq!(two.arena(&h), 2);
    two.free(&h);
}

#[test]
fn a_thread_without_an_arena_gets_nothing_and_may_free() {
    let h = Placed::new();
    assert!(Block::new(&h, layout(8, 8), 1).is_none());
    assert!(h.inner().claim(0));
    let b = Block::new(&h, layout(500, 16), 7).unwrap();
    on(|| {
        assert!(Block::new(&h, layout(8, 8), 1).is_none());
        b.free(&h);
    });
    assert_eq!(h.inner().used(0), takes(b.layout), "not taken back yet");
    h.inner().collect();
    assert_eq!(h.inner().used(0), 0);
}

/// All that the arena has is given out, freed by another thread, and there
/// again: in blocks of every size that matters, the smallest too.
#[test]
fn what_another_thread_frees_comes_back_whole() {
    let h = Placed::new();
    assert!(h.inner().claim(1));
    let mut most = 0;
    for (size, align) in [
        (1, 1),
        (16, 8),
        (17, 1),
        (40, 64),
        (3_000, 4_096),
        (60_000, 8),
    ] {
        let l = layout(size, align);
        let mut first = None;
        for _ in 0..3 {
            let mut all = Vec::new();
            while let Some(b) = Block::new(&h, l, all.len() as u8) {
                all.push(b);
            }
            let n = *first.get_or_insert(all.len());
            assert!(n > 0 && all.len() == n, "{l:?}: {n}, then {}", all.len());
            assert_eq!(h.inner().used(1), n * takes(l));
            most = most.max(n * takes(l));
            on(|| all.into_iter().for_each(|b| b.free(&h)));
            // The next allocation finds them, with no other call.
        }
        h.inner().collect();
        assert_eq!(h.inner().used(1), 0, "{l:?}");
    }
    assert_eq!(h.inner().most(1), most);
    assert_eq!(h.inner().most(0), 0);
}

/// A release of the owner's own finds them too.
#[test]
fn a_release_takes_back_what_others_freed() {
    let h = Placed::new();
    assert!(h.inner().claim(3));
    let [a, b] = [1, 2].map(|t| Block::new(&h, layout(700, 8), t).unwrap());
    on(|| a.free(&h));
    assert_eq!(h.inner().used(3), 2 * takes(a.layout));
    b.free(&h);
    assert_eq!(h.inner().used(3), 0);
}

/// Of a freed block, what the list needs is left, and no more.
#[test]
fn a_block_that_another_thread_frees_is_cleared() {
    let h = Placed::new();
    assert!(h.inner().claim(0));
    let l = layout(5_000, 8);
    let b = Block::new(&h, l, 3).unwrap();
    on(|| {
        b.free(&h);
        // SAFETY: the arena's own memory, which its thread leaves alone
        // meanwhile.
        let left = unsafe { std::slice::from_raw_parts(b.pointer(), l.size()) };
        assert!(left[16..].iter().all(|o| *o == 0));
    });
    // The list's link has no octet of the block's either.
    let b = Block::new(&h, l, 3).unwrap();
    on(|| {
        b.free(&h);
        // SAFETY: as above.
        let link = unsafe { std::slice::from_raw_parts(b.pointer(), 16) };
        // No other block is on the list; what it takes; its alignment.
        assert_eq!(link[..8], [0; 8]);
        assert_eq!(link[8..12], (takes(l) as u32).to_ne_bytes());
        assert_eq!(link[12..], 8u32.to_ne_bytes());
    });
}

/// xorshift64*, so that a seed repeats each thread's own choices.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n as u64) as usize
    }
}

/// Five threads, one of them without an arena, send each other blocks and
/// free what they get. Nothing is ever lost or in two hands.
#[test]
fn seeded_threads_that_send_each_other_blocks() {
    const OPS: usize = 20_000;
    const THREADS: usize = ARENAS + 1;
    for seed in 1..=6u64 {
        let h = Placed::new();
        let mail: [Mutex<Vec<Block>>; THREADS] = Default::default();
        let (start, sent) = (Barrier::new(THREADS), Barrier::new(THREADS));
        let crossed = AtomicUsize::new(0);
        thread::scope(|s| {
            for me in 0..THREADS {
                let (h, mail, start, sent, crossed) = (&h, &mail, &start, &sent, &crossed);
                s.spawn(move || {
                    let mut r = Random(seed * 0x9e37_79b9 + me as u64 + 1);
                    let has = me < ARENAS;
                    assert_eq!(h.inner().claim(me), has);
                    let mut mine: Vec<Block> = Vec::new();
                    let free = |b: Block| {
                        if b.arena(h) != me {
                            crossed.fetch_add(1, Ordering::Relaxed);
                        }
                        b.free(h);
                    };
                    start.wait();
                    for op in 0..OPS {
                        match r.below(4) {
                            0 | 1 if has => {
                                let most = if r.below(16) == 0 { 9_000 } else { 300 };
                                let l = layout(1 + r.below(most), 1 << r.below(8));
                                mine.extend(Block::new(h, l, op as u8));
                            }
                            2 if !mine.is_empty() => {
                                let b = mine.swap_remove(r.below(mine.len()));
                                mail[r.below(THREADS)].lock().unwrap().push(b);
                            }
                            _ => {
                                let came = std::mem::take(&mut *mail[me].lock().unwrap());
                                came.into_iter().for_each(free);
                                if !mine.is_empty() && r.below(2) == 0 {
                                    mine.swap_remove(r.below(mine.len())).free(h);
                                }
                            }
                        }
                    }
                    mine.into_iter().for_each(|b| b.free(h));
                    sent.wait();
                    // Nobody sends any more. On a busy machine, whose threads ran one
                    // after another, most of what was sent is still here.
                    let came = std::mem::take(&mut *mail[me].lock().unwrap());
                    came.into_iter().for_each(free);
                    sent.wait();
                    if has {
                        h.inner().collect();
                        assert_eq!(h.inner().used(me), 0, "seed {seed}, arena {me}");
                        assert!(h.inner().most(me) > 0);
                        // It is one piece again.
                        let all = layout(Rooms::OCTETS[me] / 16 * 15, 8);
                        Block::new(h, all, 1).expect("in one piece").free(h);
                    }
                });
            }
        });
        assert!(crossed.into_inner() > 1_000, "seed {seed}: hardly any did");
    }
}

/// An arena that is touched and one that isn't, both larger than a piece.
struct Halls;
impl Sizes<2> for Halls {
    const OCTETS: [usize; 2] = [40 << 20, 84 << 20];
    const TOUCHED: [bool; 2] = [true, false];
}
type Large = Crossing<ThreadPointer, Halls, 2, { total::<Halls, 2>() }>;

/// One at an address of its own, which stays there.
fn large() -> &'static Large {
    let layout = Layout::new::<Large>();
    // SAFETY: as in [`Placed::new`]. Its memory is all zeros already, and is
    // too large to be put together on a stack.
    unsafe {
        let at = std::alloc::alloc_zeroed(layout).cast::<Large>();
        assert!(!at.is_null());
        &*at
    }
}

/// Every page is written when its thread takes the arena, or none but those
/// where a piece begins and ends.
#[test]
fn a_claim_touches_the_pages_or_leaves_them() {
    const MARK: u8 = 0xa5;
    for arena in 0..2 {
        // Another heap for each: a new thread may have an old one's number.
        let h = large();
        let addresses = h.addresses()[arena].clone();
        let octet = |at| std::ptr::with_exposed_provenance_mut::<u8>(at);
        let pages = || addresses.clone().step_by(PAGE);
        for page in pages() {
            // SAFETY: nobody has the arena yet, and it has these octets.
            unsafe { octet(page).write(MARK) };
        }
        let written = on(|| {
            assert!(h.claim(arena));
            // SAFETY: the arena is this thread's, and nothing in it is given
            // out.
            pages()
                .filter(|p| unsafe { octet(*p).read() } != MARK)
                .count()
        });
        let all = Halls::OCTETS[arena] / PAGE;
        match arena {
            0 => assert_eq!(written, all),
            _ => assert!(written <= 2 * all.div_ceil(PIECE / PAGE), "{written}"),
        }
    }
}

/// All of a large arena can be had, but no block of more than a piece. What
/// another thread frees joins again, as far as the piece goes.
#[test]
fn a_large_arena_is_used_whole_in_its_pieces() {
    const ARENA: usize = 1;
    let h = large();
    assert!(h.claim(ARENA));
    let at = |addresses: &[usize]| {
        let start = h.addresses()[ARENA].start;
        let mut pieces: Vec<_> = addresses.iter().map(|a| (a - start) / PIECE).collect();
        pieces.sort_unstable();
        pieces
    };
    // As the lists round up, one of 32 MiB finds none.
    let ask = |mib: usize| {
        let l = layout(mib << 20, 4096);
        // SAFETY: the size isn't 0.
        let p = unsafe { h.alloc(l) };
        (!p.is_null()).then(|| (p.expose_provenance(), l))
    };
    assert!(ask(33).is_none() && ask(32).is_none());
    for _ in 0..3 {
        // Three pieces, of 32, 32 and 20 MiB, less their two headers.
        let three: Vec<_> = [30, 30, 18].map(|n| ask(n).unwrap()).into();
        let of = three.iter().map(|b| b.0).collect::<Vec<_>>();
        assert_eq!(at(&of), [0, 1, 2]);
        assert!(ask(18).is_none());
        let small: Vec<_> = std::iter::from_fn(|| ask(1)).collect();
        assert!((3..=6).contains(&small.len()), "{}", small.len());
        let used = h.used(ARENA);
        assert!(used >= (78 + small.len()) << 20 && used <= Halls::OCTETS[ARENA]);
        on(|| {
            for (at, l) in three.into_iter().chain(small) {
                let p = std::ptr::with_exposed_provenance_mut(at);
                // SAFETY: a live block, which nobody uses.
                unsafe { h.dealloc(p, l) };
            }
        });
    }
    h.collect();
    assert_eq!(h.used(ARENA), 0);
}

/// Another program's block, or one of an arena that nobody has, ends the
/// process.
#[test]
fn a_block_that_is_nobodys_ends_the_process() {
    const WHICH: &str = "ASPIS_TEST_CROSSING";
    if let Ok(which) = std::env::var(WHICH) {
        let h = Placed::new();
        assert!(h.inner().claim(0));
        let mut own = 0u64;
        let p = match which.as_str() {
            "outside" => (&raw mut own).cast::<u8>(),
            _ => {
                let at = h.inner().addresses()[1].start + 64;
                std::ptr::with_exposed_provenance_mut(at)
            }
        };
        // SAFETY: none: it is what the test is about. Nothing is written
        // before the process ends.
        unsafe { h.inner().dealloc(p, layout(8, 8)) };
        return;
    }
    for which in ["outside", "unclaimed"] {
        let me = std::env::current_exe().unwrap();
        let out = Command::new(me)
            .args(["--exact", "a_block_that_is_nobodys_ends_the_process"])
            .env(WHICH, which)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{which}");
    }
}
