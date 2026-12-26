// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the key service leaves of the genesis slot's key and of what is
//! sealed under it (ADR 0086, rule 6): the key's one copy in the heap goes
//! wherever the service forgets the slot, and neither reading nor writing a
//! slot leaves a secret on the stack or in freed memory. The seal by itself is
//! `seal_secrets.rs`'.

#[path = "../../keys/tests/common/mod.rs"]
mod common;
mod used_stack;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::hint::black_box;

use aspis_keys::service::{Client, Phase, Problem};
use aspis_keys::{Purpose, SealingKey, Slot, slot::SlotKey};
use common::model::*;
use common::*;
use used_stack::{depth, found, on_own_stack, want};

const NOTHING: Vec<String> = Vec::new();

/// A block that was freed: where it was, and what was in it.
type Freed = (usize, Vec<u8>);

thread_local! {
    /// What this thread freed, while somebody wants it.
    static FREED: Cell<Option<Vec<Freed>>> = const { Cell::new(None) };
    /// Where each block of 32 octets was made, while somebody wants it.
    static MADE: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The system's allocator, which can keep a copy of each block as it is
/// freed (`seal_secrets.rs`), and where the last one of a key's size is.
struct Watching;

// SAFETY: every block is the system allocator's.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on, here and below. The block
        // is made of zeros, so that `dealloc` never reads what nobody wrote.
        let p = unsafe { System.alloc_zeroed(l) };
        if l.size() == 32 {
            let _ = MADE.try_with(|made| made.set(Some(p.addr())));
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // While a block is kept there is no list, so keeping it doesn't
        // come back here for its own memory.
        if let Some(mut list) = FREED.try_with(Cell::take).ok().flatten() {
            // SAFETY: the block is the caller's until it is freed below, and
            // every octet of it was written.
            let octets = unsafe { std::slice::from_raw_parts(p, l.size()) };
            list.push((p.addr(), octets.to_vec()));
            FREED.set(Some(list));
        }
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static HEAP: Watching = Watching;

/// What `run` frees.
fn freed(run: impl FnOnce()) -> Vec<Freed> {
    FREED.set(Some(Vec::with_capacity(1 << 12)));
    run();
    FREED.take().unwrap()
}

/// The key in the heap, and its block's address.
fn sealing_key(octets: &[u8; 32]) -> (SealingKey, usize) {
    MADE.set(None);
    let key = SealingKey::of(SlotKey::new(octets).unwrap());
    (key, MADE.take().expect("a key has a block of its own"))
}

/// Every end of the slot in a run: the key's block is freed there, as zeros,
/// while the service still lives and answers.
#[test]
fn the_key_goes_with_the_slot() {
    type End = fn(&World, &mut Service);
    let copied: End = |world, keys| {
        world.sim().become_a_copy();
        world.sim().look();
        until(keys, "the mark", |k| k.wants_reboot());
        assert!(world.see().disk.slot().unwrap().must_renew);
    };
    // The realm's root key goes at the same moment (`root_key_stack.rs`).
    let with_a_root_key: End = |world, keys| {
        until(keys, "a spare", |k| k.status().spare);
        keys.make_root(Client(1), about_root()).unwrap();
        assert!(keys.status().root_key);
        world.sim().become_a_copy();
        world.sim().look();
        until(keys, "the mark", |k| k.wants_reboot());
        assert!(!keys.status().root_key);
    };
    let unmarked: End = |world, keys| {
        world.sim().trouble = Some(Box::new(|op| {
            (op == Op::Replace).then_some(Trouble::Offline)
        }));
        world.sim().become_a_copy();
        world.sim().look();
        until(keys, "the end", |k| k.wants_reboot());
        assert!(!world.see().disk.slot().unwrap().must_renew);
    };
    let damaged: End = |world, keys| {
        world.sim().trouble = Some(Box::new(|op| {
            (op == Op::Replace).then_some(Trouble::Never { made: false })
        }));
        keys.create(Purpose::Tree).unwrap_err();
        world.sim().trouble = None;
        world.sim().disk.slot[0][100] ^= 1;
        until(keys, "a failure", |k| k.phase() == Phase::Failed);
    };
    let renounced: End = |world, keys| {
        let node = world.see().disk.slot().unwrap().authority();
        keys.renounce(&node).unwrap();
    };
    let cleared: End = |_, keys| keys.clear();
    let ends = [
        ("a copy", copied),
        ("a copy with a root key open", with_a_root_key),
        ("a copy that isn't marked", unmarked),
        ("a failure", damaged),
        ("an identity that was given up", renounced),
        ("clear", cleared),
    ];
    for (how, end) in ends {
        let world = World::new(60);
        let (key, block) = sealing_key(&SLOT_KEY);
        let mut keys = world.start_sealed::<Cheap>(true, Some(key));
        let of_key = |all: &[Freed]| -> Vec<Vec<u8>> {
            let mine = all.iter().filter(|(at, _)| *at == block);
            mine.map(|(_, octets)| octets.clone()).collect()
        };
        let before = freed(|| drop(settle(&mut keys)));
        assert!(of_key(&before).is_empty(), "{how}: gone too early");
        let at_end = freed(|| end(&world, &mut keys));
        // Another block may lie there afterwards, and be freed too.
        let first = of_key(&at_end).into_iter().next();
        assert_eq!(first, Some(vec![0; 32]), "{how}");
        drop(keys.status());
    }
}

/// The same for a start that can't use the slot.
#[test]
fn a_key_that_opens_nothing_goes_too() {
    let (made, keys, _) = with_tree(61);
    drop(keys);
    let disk = made.see().disk.clone();
    let mut other = SLOT_KEY;
    other[7] ^= 1;
    for (slot, octets, problem) in [
        (disk.slot[0].clone(), &other, Problem::Sealed),
        (golden("open-slot-full"), &SLOT_KEY, Problem::UnknownFormat),
        (vec![0, 1], &SLOT_KEY, Problem::Damaged),
    ] {
        let world = World::new(62);
        world.sim().disk = disk.clone();
        world.sim().disk.set_slot(slot);
        let (key, block) = sealing_key(octets);
        let mut keys = world.start_sealed::<Cheap>(true, Some(key));
        let all = freed(|| until(&mut keys, "a failure", |k| k.phase() == Phase::Failed));
        assert_eq!(keys.status().problem, Some(problem));
        let first = all.iter().find(|(at, _)| *at == block);
        assert_eq!(first.map(|(_, o)| &o[..]), Some(&[0; 32][..]));
    }
}

/// Reading a slot and writing it, each on a stack of its own: neither leaves a
/// private key, a wrapping key or the slot's key, on the stack or in what it
/// freed.
#[test]
fn reading_and_writing_a_slot_leave_no_secret() {
    let mut wanted = HashMap::new();
    want(&mut wanted, "the slot's key", &SLOT_KEY);
    want(&mut wanted, "the genesis key", &key("genesis").private);
    for row in 0..8 {
        want(&mut wanted, "a wrapping key", &wrapping_octets(row));
    }
    let octets = golden("slot-next");
    let slot = next_slot(REALM);
    let run = |name: &str, run: &mut dyn FnMut()| {
        let mut all = Vec::new();
        let stack = on_own_stack(|| {
            drop(black_box(Box::new(0u8)));
            all = freed(&mut *run);
        });
        println!("{name}: {} octets down", depth(&stack));
        assert_eq!(found(&stack, &wanted), NOTHING, "{name}: the stack");
        for (_, block) in &all {
            assert_eq!(found(block, &wanted), NOTHING, "{name}: freed memory");
        }
        let most = all.iter().map(|(_, block)| block.len()).max();
        assert!(most > Some(3000), "the contents were in the heap");
    };
    // The first run in a process can go deeper.
    for _ in 0..2 {
        run("encode", &mut || {
            assert!(slot.encode(slot_key()).unwrap().octets() == octets);
        });
        run("decode", &mut || {
            drop(black_box(Slot::decode(&octets, slot_key()).unwrap()));
        });
        // Something wrong behind a right tag, in its last octet.
        let mut inside = opened(&octets).unwrap();
        *inside.last_mut().unwrap() = 200;
        let wrong = seal_by_hand(&SLOT_KEY, &inside, Some(&emergency_octets().1));
        run("decode, refused", &mut || {
            assert!(Slot::decode(&wrong, slot_key()).is_err());
        });
    }
}
