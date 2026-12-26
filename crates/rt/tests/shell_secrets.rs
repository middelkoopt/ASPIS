// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the shell leaves of a passphrase that somebody typed at the wrong place:
//! as a command, as an argument, at a question, in the middle of a line with a
//! fault, ahead of time, and into the input line before a Tab. Once the line has
//! ended it is in no block that the shell has, and no block that was freed has it
//! either, with the allocator of `programs/shell`. The pad still shows it, and
//! `dm_secrets` looks at that.
//!
//! It is here because an allocator takes `unsafe` code, which that crate
//! forbids. The stack isn't searched: `programs/shell` overwrites it.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashMap,
};

use aspis_pad::taste::Action;
use aspis_rt::heap::Clearing;
use common::desk::{Desk, IN_SHELL};

#[path = "../../shell/tests/common/mod.rs"]
mod common;

const PHRASE: &str = "Mellon-7";

thread_local! {
    /// The shell's blocks, by their place, while they are followed.
    static BLOCKS: Cell<Option<HashMap<usize, usize>>> = const { Cell::new(None) };
    /// How many blocks had the passphrase when their owner freed them, and how
    /// many still had it when the system got them back.
    static FREED: Cell<[usize; 2]> = const { Cell::new([0; 2]) };
}

fn has(block: &[u8]) -> bool {
    let mut windows = block.windows(PHRASE.len());
    windows.any(|w| w[0] == PHRASE.as_bytes()[0] && w == PHRASE.as_bytes())
}

/// An allocator, which looks at each block that it is given back. The outer one
/// sees what the owner left, and the inner one what [`Clearing`] left.
struct Watching<A, const LEVEL: usize>(A);

/// Changes the list of blocks. While that is changed there is no list, so its
/// own memory doesn't come here.
fn with_blocks<R>(does: impl FnOnce(&mut HashMap<usize, usize>) -> R) -> Option<R> {
    let mut blocks = BLOCKS.try_with(Cell::take).ok().flatten()?;
    let done = does(&mut blocks);
    BLOCKS.set(Some(blocks));
    Some(done)
}

// SAFETY: every block is `A`'s.
unsafe impl<A: GlobalAlloc, const LEVEL: usize> GlobalAlloc for Watching<A, LEVEL> {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on, here and below. The block is
        // made of zeros, so nothing is read that nobody wrote.
        let p = unsafe { self.0.alloc_zeroed(l) };
        if LEVEL == 0 && IN_SHELL.try_with(Cell::get).unwrap_or(false) {
            with_blocks(|blocks| blocks.insert(p.addr(), l.size()));
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        with_blocks(|blocks| {
            if LEVEL == 0 {
                blocks.remove(&p.addr());
            }
            // SAFETY: the block is the caller's until it is freed below, and
            // every octet of it was written.
            if has(unsafe { std::slice::from_raw_parts(p, l.size()) }) {
                let mut freed = FREED.get();
                freed[LEVEL] += 1;
                FREED.set(freed);
            }
        });
        // SAFETY: as above.
        unsafe { self.0.dealloc(p, l) }
    }
}

#[global_allocator]
static HEAP: Watching<Clearing<Watching<System, 1>>, 0> = Watching(Clearing::new(Watching(System)));

/// The sizes of the shell's blocks that have the passphrase now.
fn held() -> Vec<usize> {
    let has = |(at, size): (&usize, &usize)| {
        // SAFETY: nobody has freed the block, and no other thread has it.
        let block = unsafe {
            std::slice::from_raw_parts(std::ptr::with_exposed_provenance::<u8>(*at), *size)
        };
        has(block).then_some(*size)
    };
    with_blocks(|blocks| blocks.iter().filter_map(has).collect()).expect("they are followed")
}

/// Runs this in a new shell. What it leaves in its own blocks, and how many had
/// it when they were freed, before and after they were cleared.
fn leaves(does: impl FnOnce(&mut Desk)) -> (Vec<usize>, [usize; 2]) {
    BLOCKS.set(Some(HashMap::new()));
    FREED.set([0; 2]);
    let mut desk = Desk::new();
    does(&mut desk);
    desk.run();
    assert!(desk.is_running());
    desk.forgets();
    let held = held();
    drop(BLOCKS.take());
    (held, FREED.get())
}

/// What somebody types.
type Case = Box<dyn FnOnce(&mut Desk)>;

#[test]
fn a_passphrase_at_the_wrong_place_is_in_no_memory_afterwards() {
    let line = |text: String| move |desk: &mut Desk| drop(desk.line(&text));
    // It comes through the memory for long answers then, and not in a message.
    let long = |text: &str| format!("{} {text}", "ld x;".repeat(400));
    let long_line = long(PHRASE);
    let long_tab = long(&format!("crd {PHRASE}"));
    let early = long_line.clone();
    let cases: [(&str, Case); 10] = [
        ("a command", Box::new(line(PHRASE.into()))),
        ("a fault", Box::new(line(format!("ld | {PHRASE} | 'x")))),
        (
            "a text to look for",
            Box::new(line(format!("logs | fpat {PHRASE}"))),
        ),
        (
            "an option's value",
            Box::new(line(format!("logs -level {PHRASE}"))),
        ),
        (
            "an answer",
            Box::new(|desk| {
                desk.answered("shut", &[PHRASE]);
                assert!(desk.town.stand.borrow().shut.is_none());
            }),
        ),
        (
            "typed ahead of a question",
            Box::new(|desk| {
                desk.enter("shut");
                desk.enter(PHRASE);
                desk.shared.answers(desk.pad, "y");
                desk.run();
            }),
        ),
        ("a long line", Box::new(line(long_line))),
        (
            "a long line, typed ahead of a question",
            Box::new(move |desk| {
                desk.enter("shut");
                desk.enter(&early);
                desk.shared.answers(desk.pad, "y");
                desk.run();
            }),
        ),
        (
            "a Tab in a long line",
            Box::new(move |desk| {
                desk.shared.types(desk.pad, &long_tab);
                desk.shared.acts(desk.pad, Action::Complete);
                desk.run();
            }),
        ),
        (
            "a Tab",
            Box::new(|desk| {
                desk.shared.types(desk.pad, &format!("crd {PHRASE}"));
                desk.shared.acts(desk.pad, Action::Complete);
                desk.run();
            }),
        ),
    ];
    for (name, does) in cases {
        let (held, [before, after]) = leaves(does);
        println!("{name}: {held:?}, {before} freed");
        assert_eq!(held, [0; 0], "{name}");
        assert_eq!(after, 0, "{name}");
        // Without the allocator there would be some, so the search finds it.
        assert!(before > 0, "{name}");
    }
}

/// A name that a command failed with is what `stcode` says, and so the shell has
/// it until the next login. The search finds it there.
#[test]
fn a_name_that_stcode_keeps_is_found() {
    let (held, [_, after]) = leaves(|desk| drop(desk.line(&format!("ld {PHRASE}"))));
    assert!(!held.is_empty());
    assert_eq!(after, 0);
}
