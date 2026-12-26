// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread: it runs commands, and may wait for any manager. What it
//! decides is [`Worker`]'s. Here it is made, with slots of its own for the
//! sessions of a line, and a share of its own.

use core::mem::ManuallyDrop;

use aspis_call::MAX_INLINE;
use aspis_call::limits::Timing;
use aspis_dm::keys;
use aspis_driver::worker::Budget;
use aspis_driver::{Process, limit};
#[cfg(not(aspis_test_build))]
use aspis_names::resolve::Variables;
use aspis_rt::exit::exit;
use aspis_rt::handoff::{Handoff, InPlace};
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Tls};
use aspis_rt::window::{Copier, Rw};
#[cfg(not(aspis_test_build))]
use aspis_session::Rt as Its;
use aspis_session::manager::Configure;
use aspis_session::{Buffer, Caller, Long, Shelf, Space};
use aspis_shell::between::{Bells, Receives, Said, Sends, Work};
use aspis_shell::hands::{Hands, Parts};
use aspis_shell::limits::{COMMAND_ANSWER, PAD_ANSWER, REQUEST};
use aspis_shell::pad::Pad;
use aspis_shell::shares::{CORE, SECOND};
use aspis_shell::work::Worker;
use aspis_words::help::Key;

use crate::budget;
use crate::first::{PAGE, copier, room, wipe};
use crate::shared::{BETWEEN, HEAP, SECOND_ARENA};
#[cfg(aspis_test_build)]
use crate::spoiled::Spoiled as Its;

/// The thread's stack. Every page of it is there from the start, since a fault
/// in the middle of a command would need the memory server.
pub const STACK: u64 = 512 << 10;
/// Its slots: the sessions of a line, and what is kept of one whose close
/// nobody answered.
const SLOTS: u64 = 64;
/// The process's exit code if the thread can't start.
const NOT_STARTED: u64 = 3;

/// Room for the answers of its session with dm, and for those of the managers.
static PAD_ROOM: InPlace<[u8; PAD_ANSWER]> = InPlace::new([0; PAD_ANSWER]);
static ROOM: InPlace<[u8; COMMAND_ANSWER]> = InPlace::new([0; COMMAND_ANSWER]);

/// Memory and addresses for its long messages, which only a [`Process`] can get.
pub struct Rooms {
    pad: ((CSlot, Rw), Copier),
    commands: ((CSlot, Rw), Copier),
}

impl Rooms {
    pub fn new(p: &mut Process<'_, '_>) -> Rooms {
        Rooms {
            pad: (room(p, REQUEST), copier(p, PAD_ANSWER)),
            commands: (room(p, REQUEST), copier(p, COMMAND_ANSWER)),
        }
    }
}

/// What the first thread gives it.
pub struct Given {
    /// A session with dm, which is the thread's.
    pub pad: CSlot,
    pub points: CSlot,
    pub bells: Bells,
    pub said: Sends<Said>,
    pub work: Receives<Work>,
    pub rooms: Rooms,
}

struct Start {
    slots: Slots,
    timing: Timing,
    given: Given,
}

static GIVEN: Handoff<Start> = Handoff::new();

/// Makes the thread, and lets it run. The slot of its thread is for the cancel.
pub fn start(p: &mut Process<'_, '_>, given: impl FnOnce(&mut Process<'_, '_>) -> Given) -> CSlot {
    let given = given(p);
    #[cfg(aspis_test_build)]
    let bell = given.bells.first;
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .resident()
        .priority(SECOND.priority, SECOND.priority)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("the addresses of the second thread: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|s| builder.make_in(area, pool, s, thread, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make the second thread: {e:?}"),
    };
    let (Some(context), Some(its)) = (
        p.start.slot(made.sc.address()),
        p.start.slot(made.thread.address()),
    ) else {
        panic!("its thread or its context is in no slot");
    };
    #[cfg(aspis_test_build)]
    crate::seam::second_thread(context.address, made.stack.slot().0, bell);
    share(p, context);
    let Some(slots) = space.with(|s| s.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots, of {}", space.available());
    };
    let start = Start {
        slots,
        timing: p.caller.timing,
        given,
    };
    assert!(GIVEN.put(start).is_ok(), "a third thread");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the second thread: {e:?}");
    }
    its
}

/// Gives its context its share, on the core where the first one is.
fn share(p: &Process<'_, '_>, context: CSlot) {
    let Budget {
        budget_us,
        period_us,
    } = budget(SECOND);
    let ask = |core| {
        let share = Configure {
            core,
            budget: budget_us,
            period: period_us,
            extra_refills: 0,
            badge: 0,
        };
        aspis_driver::worker::said(p.manager().configure(&context, share, limit()))
    };
    assert!(
        aspis_driver::worker::core_of(CORE, ask).is_some(),
        "no share for the second thread on core {CORE}"
    );
}

extern "C" fn thread(_: u64) -> ! {
    let (Some(start), Some(kernel)) = (GIVEN.take(), Its::new()) else {
        exit(NOT_STARTED);
    };
    let Start {
        mut slots,
        timing,
        given,
    } = start;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    run(&caller, given)
}

/// Memory for a session's long messages. Every page of the buffer is written
/// here, before anybody waits for it.
fn long<'a>(
    caller: &Caller<'a, Its>,
    ((memory, window), copier): ((CSlot, Rw), Copier),
    answer: &'a mut [u8],
) -> Long<'a, Its> {
    let out = match Buffer::new(&caller.kernel, caller.space, memory, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer for requests: {e:?}"),
    };
    Long {
        copier,
        answer,
        out: Some(out),
    }
}

fn run(caller: &Caller<'_, Its>, given: Given) -> ! {
    assert!(HEAP.inner().claim(SECOND_ARENA), "no heap for commands");
    let (Some(pad_room), Some(room)) = (PAD_ROOM.take(), ROOM.take()) else {
        panic!("another thread has the rooms");
    };
    let Given {
        pad,
        points,
        bells,
        said,
        work,
        rooms,
    } = given;
    // The sessions that borrow it live as long as it does, and it is never
    // dropped.
    let shelf = ManuallyDrop::new(Shelf::new(long(caller, rooms.commands, &mut room[..])));
    let hands = Hands::new(Parts {
        caller: caller.clone(),
        pad: Pad::new(caller, pad, long(caller, rooms.pad, &mut pad_room[..])),
        between: &BETWEEN,
        said,
        work,
        bells,
        points,
        shelf: &shelf,
        // Until a node has a name and a realm, a link that says one of them
        // leads nowhere.
        #[cfg(not(aspis_test_build))]
        variables: Variables::default(),
        #[cfg(aspis_test_build)]
        variables: crate::seam::VARIABLES,
    });
    let table = keys::TABLE.map(|row| Key {
        name: row.name,
        alone: row.alone,
        shifted: row.shifted,
    });
    let mut worker = Worker::new(hands, aspis_version::NAME, &table);
    let mut none = [0; MAX_INLINE];
    loop {
        #[cfg(not(aspis_test_build))]
        worker.turn(|_| false);
        #[cfg(aspis_test_build)]
        worker.turn(crate::seam::line);
        // What the line's words were in.
        wipe(&mut none);
    }
}
