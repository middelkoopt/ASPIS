// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-dm` leaves of a login: after the logout nothing that somebody
//! typed, copied or read is in a block that it still has, nor in one that it
//! has freed. And its heap doesn't grow while programs write as much as they
//! can. It is here because an allocator takes `unsafe` code, which that crate
//! forbids.
//!
//! People type passphrases into the wrong line, so each of dm's lines has one
//! here. The stack isn't searched.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashMap,
};

use aspis_dm::{pads::Mode, person::Up, shares::HEAP};
use stage::{INSIDE, Stage};
use world::{ENTER, ESCAPE, NAME, PHRASE, TAB, World, f};

#[path = "../../dm/tests/common/stage.rs"]
mod stage;
#[path = "../../dm/tests/common/world.rs"]
mod world;

/// What is looked for. Each is somewhere else in dm.
const TYPED: &str = "typed-into-a-pad";
const ENTERED: &str = "entered-in-a-pad";
const IN_LINE: &str = "typed-on-dms-line";
const COMMAND: &str = "entered-on-dms-line";
const WRITTEN: &str = "written-by-a-program";
const TITLE: &str = "a-programs-title";
const PROMPT: &str = "a-programs-prompt";
/// These are typed on the login pad: a name that isn't the person's, a wrong
/// passphrase, a new one twice, one with a mistake in it, a code, and one that is
/// left there.
const OTHER_NAME: &str = "somebody-elses-name";
const WRONG: &str = "a wrong passphrase of mine";
const NEW: &str = "my very own new passphrase";
const NOT_SAME: &str = "my very own nev passphrase";
const CODE: &str = "0123-4567-89ab-cdef-0123-4567-89ab-cdef";
const LEFT_THERE: &str = "typed, and then I went away";
/// The place of the first of these.
const ON_PAD: usize = 8;
const SECRETS: [&str; 14] = [
    TYPED, ENTERED, IN_LINE, WRITTEN, TITLE, PROMPT, PHRASE, COMMAND, OTHER_NAME, WRONG, NEW,
    NOT_SAME, CODE, LEFT_THERE,
];

thread_local! {
    /// dm's blocks, by their place, while they are followed.
    static BLOCKS: Cell<Option<HashMap<usize, usize>>> = const { Cell::new(None) };
    /// How many blocks had each secret when dm freed them.
    static LEFT: Cell<[usize; SECRETS.len()]> = const { Cell::new([0; SECRETS.len()]) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
    /// The octets of dm's own blocks while they are followed: now, and at most.
    static OWN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// The system's allocator, which looks at each block that dm frees.
struct Watching;

fn has(block: &[u8], secret: &str) -> bool {
    let secret = secret.as_bytes();
    let mut rest = block;
    while let Some(at) = rest.iter().position(|b| *b == secret[0]) {
        if rest[at..].starts_with(secret) {
            return true;
        }
        rest = &rest[at + 1..];
    }
    false
}

/// Changes the list of blocks. While that is changed there is no list, so its
/// own memory doesn't come here.
fn with_blocks(change: impl FnOnce(&mut HashMap<usize, usize>)) {
    if let Some(mut blocks) = BLOCKS.try_with(Cell::take).ok().flatten() {
        change(&mut blocks);
        BLOCKS.set(Some(blocks));
    }
}

// SAFETY: every block is the system allocator's.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.set(LIVE.get() + l.size() as isize);
        // SAFETY: the caller's promise, passed on, here and below. The block
        // is made of zeros, so nothing is read that nobody wrote.
        let p = unsafe { System.alloc_zeroed(l) };
        if INSIDE.get() {
            with_blocks(|blocks| {
                blocks.insert(p.addr(), l.size());
                let (now, most) = OWN.get();
                OWN.set((now + l.size(), most.max(now + l.size())));
            });
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.set(LIVE.get() - l.size() as isize);
        with_blocks(|blocks| {
            if blocks.remove(&p.addr()).is_some() {
                let (now, most) = OWN.get();
                OWN.set((now - l.size(), most));
                // SAFETY: the block is the caller's until it is freed below,
                // and every octet of it was written.
                let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
                let mut left = LEFT.get();
                for (count, secret) in left.iter_mut().zip(SECRETS) {
                    *count += usize::from(has(block, secret));
                }
                LEFT.set(left);
            }
        });
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static WATCHING: Watching = Watching;

/// How many of dm's blocks have each secret now.
fn held() -> [usize; SECRETS.len()] {
    let mut held = [0; SECRETS.len()];
    with_blocks(|blocks| {
        for (at, size) in blocks.iter() {
            // SAFETY: nobody has freed the block, and no other thread has it.
            let block = unsafe {
                std::slice::from_raw_parts(std::ptr::with_exposed_provenance::<u8>(*at), *size)
            };
            for (count, secret) in held.iter_mut().zip(SECRETS) {
                *count += usize::from(has(block, secret));
            }
        }
    });
    held
}

/// A login in which each secret is where people and programs put them.
fn a_login(w: &mut World) {
    // Into the line for the name first, by mistake. A letter more, here and
    // below, shows what a line leaves behind when it grows.
    w.f12();
    w.types(PHRASE);
    w.types("!");
    w.log_in();
    let by = w.shell(1);
    for _ in 0..3 {
        w.types(ENTERED);
        w.tap(ENTER, 0);
    }
    w.with(|_, cx| cx.pads.set_title(by, TITLE.as_bytes()))
        .unwrap();
    w.with(|_, cx| cx.pads.set_prompt(by, PROMPT.as_bytes()))
        .unwrap();
    for _ in 0..300 {
        w.write(by, WRITTEN);
    }
    // Read by the program, brought back, marked, cut, pasted and undone.
    assert!(w.pads.read(by, 0).unwrap().1.is_some());
    assert!(w.pads.read(by, 1).unwrap().1.is_some());
    w.types(TYPED);
    w.types("!");
    w.tap(f(5), 0);
    w.tap(0x7_0004, 2);
    w.tap(f(6), 1);
    assert_eq!(w.dm.copied().text(), format!("{TYPED}!"));
    for _ in 0..3 {
        w.tap(f(7), 0);
    }
    w.tap(f(7), 1);
    w.tap(world::UP, 0);
    w.tap(f(8), 0);
    // dm's line: left, and pasted into.
    w.tap(f(1), 0);
    w.types(IN_LINE);
    w.types("!");
    w.tap(ESCAPE, 0);
    w.tap(f(1), 0);
    w.tap(f(7), 0);
    w.tap(ESCAPE, 0);
    // Entered there, by mistake too.
    w.command(COMMAND);
    // A second pad, closed again, and one whose keys go to the program.
    w.command("cp");
    w.types(TYPED);
    w.tap(f(10), 0);
    w.command("cp");
    w.command("wfull");
    w.write(by, WRITTEN);
    w.rest();
    assert!(w.dm.alarm().is_some());
    w.command("ap");
    // A change whose end nobody hears of. It is said elsewhere.
    w.with(|_, cx| cx.pads.changing(by, TITLE.as_bytes()))
        .unwrap();
    w.command("pp -2");
    w.pads.set_mode(by, Mode::Keys).unwrap();
    w.types(TYPED);
    assert_eq!(w.dm.person().up(), Up::Windows);
}

#[test]
fn a_logout_leaves_nothing() {
    BLOCKS.set(Some(HashMap::new()));
    let mut w = World::new(Stage::small(1024, 768));
    a_login(&mut w);
    // The search finds what is there. The passphrase is wiped already, and
    // dm's line is empty again.
    let before = held();
    println!("held in the login: {before:?}");
    for (count, secret) in before.iter().zip(SECRETS).take(6) {
        assert!(*count > 0 || secret == IN_LINE, "{secret}");
    }
    assert_eq!(before[6], 0, "the passphrase after the login began");
    w.log_out();
    assert_eq!(w.dm.person().up(), Up::LogIn);
    let (held, left) = (held(), LEFT.get());
    println!("held after it: {held:?}, freed with it: {left:?}");
    assert_eq!(held, [0; SECRETS.len()], "{SECRETS:?}");
    // A command that was entered is read by `aspis-words`, which every shell
    // shares and which wipes nothing. So the blocks that this frees have it,
    // and only an allocator that clears them helps (`aspis-rt`'s `heap`).
    assert_eq!(left[..7], [0; 7], "{SECRETS:?}");
    // The person's name goes from the screen as well.
    assert!(!w.seen().contains(NAME));
    drop(BLOCKS.take());
}

/// Every way out of an entry: Escape, F12, a wrong passphrase, a new one that
/// isn't the same twice, a lost answer, a lock, and the time that passes. The
/// calls are dropped as whoever makes them drops them.
#[test]
fn the_login_pad_leaves_nothing() {
    BLOCKS.set(Some(HashMap::new()));
    let mut w = World::new(Stage::small(1024, 768));
    let entry = |w: &mut World, name: &str, phrase: &str| {
        w.f12();
        w.types(name);
        w.tap(TAB, 0);
        w.types(phrase);
    };
    let nothing = |w: &mut World, when: &str| {
        w.asked.clear();
        let (held, left) = (held(), LEFT.get());
        assert_eq!(held[ON_PAD..], [0; 6], "held after {when}: {SECRETS:?}");
        assert_eq!(left[ON_PAD..], [0; 6], "freed by {when}: {SECRETS:?}");
        assert_eq!((held[6], left[6]), (0, 0), "{when}");
    };
    entry(&mut w, OTHER_NAME, WRONG);
    // The name is on the screen, and the passphrase in its line.
    let there = held();
    println!("held on the pad: {there:?}");
    assert!(there[ON_PAD] > 0 && there[ON_PAD + 1] > 0);
    w.tap(ESCAPE, 0);
    nothing(&mut w, "Escape");
    entry(&mut w, OTHER_NAME, WRONG);
    w.f12();
    nothing(&mut w, "F12");
    entry(&mut w, OTHER_NAME, WRONG);
    w.tap(ENTER, 0);
    assert!(w.answer(false));
    nothing(&mut w, "a wrong passphrase");
    // The code, and a new passphrase.
    entry(&mut w, OTHER_NAME, CODE);
    for new in ["", NEW, NOT_SAME, NEW, NEW] {
        w.types(new);
        w.tap(ENTER, 0);
    }
    assert!(w.next_ask().is_some(), "the new one was sent");
    nothing(&mut w, "a call that nobody answers");
    w.f12();
    entry(&mut w, NAME, PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    w.lock();
    w.f12();
    w.types(WRONG);
    w.lock();
    nothing(&mut w, "a lock");
    w.f12();
    w.types(LEFT_THERE);
    assert!(held()[ON_PAD + 5] > 0);
    w.stage.now += aspis_login::taste::LOCKS_AFTER;
    w.rest();
    nothing(&mut w, "15 minutes");
    drop(BLOCKS.take());
}

/// dm keeps no queue of what is to be drawn, whatever sixteen programs write, and
/// a sixth of its heap is free at least when all pads are full. More of the node's
/// memory that nobody may debug isn't left for it. Of the 18 MB that it takes, 17
/// are the transcripts, which are never larger.
#[test]
fn a_flood_takes_no_more_memory() {
    BLOCKS.set(Some(HashMap::new()));
    let mut w = World::logged_in(Stage::small(1024, 768));
    while w.pads.iter().len() < aspis_dm::limits::PADS {
        w.command("cp");
    }
    let programs: Vec<_> = (1..=16).map(|n| w.shell(n)).collect();
    // Until every transcript is full.
    let mut lines = 0;
    while w.pads.iter().any(|p| p.text().transcript().gone() == 0) {
        lines += w.flood(&programs, 100, 100);
    }
    lines += w.flood(&programs, 500, 100);
    w.rest();
    let before = (LIVE.get(), w.pads.memory());
    lines += w.flood(&programs, 1_000, 100);
    w.rest();
    let after = (LIVE.get(), w.pads.memory());
    println!("{lines} lines, {before:?} and {after:?} octets");
    assert_eq!(before.1, after.1);
    // The rows on the screen are other ones now.
    assert!((after.0 - before.0).abs() < 128 << 10);
    drop(BLOCKS.take());
    let most = OWN.get().1;
    println!("dm's own blocks: at most {most} octets of {}", HEAP[0]);
    assert!(most > 16 << 20 && most <= HEAP[0] / 6 * 5);
    w.check();
}

/// The control: what is freed without being wiped is found.
#[test]
fn the_search_finds_what_is_left() {
    BLOCKS.set(Some(HashMap::new()));
    INSIDE.set(true);
    let text = String::from(TYPED);
    assert_eq!(held()[0], 1);
    drop(text);
    INSIDE.set(false);
    assert_eq!(LEFT.get()[0], 1);
    drop(BLOCKS.take());
}
