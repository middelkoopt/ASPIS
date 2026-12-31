// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that asks managers, so that no window ever waits for one: it binds
//! for whoever is logged in, copies and closes sessions, and asks for the date.
//! It does one job after another, and what comes next is decided by
//! `aspis_dm::errands`, on the worker.
//!
//! **Who is logged in** is [`crate::person`]'s: what a manager is shown comes from
//! there and from nowhere else. Without anybody no manager is asked.
//!
//! **A session that goes to a program** is copied into a slot that the worker gave
//! with the job: each thread's slots are its own.

use alloc::vec::Vec;

use aspis_call::MAX_INLINE;
use aspis_call::limits::Timing;
use aspis_dm::errands::{Cause, Job, Outcome, Wanted, What};
use aspis_dm::shares::{BINDER, CORE};
use aspis_driver::worker::{Budget, core_of, said};
use aspis_driver::{Calls, Process, limit};
use aspis_interfaces::aspis::{
    base::v1 as base, directory::v1 as directory, node::v1 as node, people::v1 as people,
};
use aspis_rt::exit::exit;
use aspis_rt::handoff::{Handoff, Receiver, Ring, Sender};
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Tls};
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Copier};
use aspis_session::manager::Configure;
use aspis_session::shown::{BODY_LEN, NotShown};
use aspis_session::{Caller, Kernel as _, Long, Rt, Session, Space, TokenBinder, Until, Want};
use aspis_time::client::Time;
use idl_rt::channel::CapOps;
use idl_rt::rpc::v1::{errors::Error as RpcError, types::TokenProblem};
use idl_rt::view::Str;

use crate::budget;
use crate::person::Person;
use crate::shared::{BINDS, HEAP, PAGE, Room, buffer, now, ring, room};

/// The thread's stack. Every page of it is there from the start. A signature needs
/// most of what is used. The test build also makes the keys that it signs with,
/// for which some 600 KiB go by.
pub const STACK: u64 = if cfg!(aspis_test_build) {
    1 << 20
} else {
    512 << 10
};
/// Its slots: a session for each kept one, and a few.
const SLOTS: u64 = 96;
/// The process's exit code if the thread can't start.
const NOT_STARTED: u64 = 3;

const MILLISECOND: u64 = 1_000_000;
/// How long it waits before it asks a manager again that can't say yet: one that
/// has no date, or whose own servers aren't there yet.
const AGAIN: [u64; 2] = [10 * MILLISECOND, 500 * MILLISECOND];

/// A job, with the slot for a session that a program gets.
pub struct Task {
    pub job: Job<CSlot, ()>,
    pub to: CSlot,
}

/// What came of it.
pub struct Done {
    pub number: u64,
    pub outcome: Outcome<CSlot>,
    /// The slot, if nothing is in it.
    pub empty: Option<CSlot>,
    /// A slot of the worker's whose session is closed.
    pub closed: Option<CSlot>,
    /// The answer to dm's own question: the date, and when it was so by [`now`].
    pub date: Option<Option<(i64, u64)>>,
}

const PLACES: usize = 4;
static TASKS: Ring<Task, PLACES> = Ring::new();
static DONE: Ring<Done, PLACES> = Ring::new();

/// The worker's ends, and the bell that says that there is a task.
pub struct Ends {
    pub tasks: Sender<'static, Task, PLACES>,
    pub done: Receiver<'static, Done, PLACES>,
    pub bell: CSlot,
}

struct Given {
    slots: Slots,
    timing: Timing,
    tasks: Receiver<'static, Task, PLACES>,
    done: Sender<'static, Done, PLACES>,
    /// The worker's bell, and its own.
    bells: [CSlot; 2],
    time: CSlot,
    names: To,
    node: To,
    /// How often the entry has run on this node.
    run: u64,
}

/// A grant to bind with, and the room for a request with tokens.
struct To {
    grant: CSlot,
    room: Room,
    answers: Area,
}

static GIVEN: Handoff<Given> = Handoff::new();

/// Makes the thread, and lets it run.
#[inline(never)]
pub fn start(p: &mut Process<'_, '_>, first: CSlot) -> Ends {
    let (Some((tasks, takes)), Some((says, done))) = (TASKS.split(), DONE.split()) else {
        panic!("another thread has the rings");
    };
    let bell = p.make(Object::Eventcount);
    let mut to = |name| To {
        grant: p.named(name),
        room: room(p, BODY_LEN as u64),
        answers: p.addresses(1),
    };
    let (names, node) = (to("names"), to("node"));
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .resident()
        .priority(BINDER.priority, BINDER.priority)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("the addresses of the binder: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|s| builder.make_in(area, pool, s, thread, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make the binder: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("its context is in no slot");
    };
    #[cfg(aspis_test_build)]
    crate::measures::binder(context.address, made.stack.slot().0);
    share(p, context);
    let Some(slots) = space.with(|s| s.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots, of {}", space.available());
    };
    let given = Given {
        slots,
        timing: p.caller.timing,
        tasks: takes,
        done: says,
        bells: [first, bell],
        time: p.named("time"),
        names,
        node,
        run: u64::from(p.run),
    };
    assert!(GIVEN.put(given).is_ok(), "a second binder");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the binder: {e:?}");
    }
    Ends { tasks, done, bell }
}

/// Gives its context its share, on the worker's core.
fn share(p: &Process<'_, '_>, context: CSlot) {
    let Budget {
        budget_us,
        period_us,
    } = budget(BINDER);
    let ask = |core| {
        let share = Configure {
            core,
            budget: budget_us,
            period: period_us,
            extra_refills: 0,
            badge: 0,
        };
        said(p.manager().configure(&context, share, limit()))
    };
    assert!(
        core_of(CORE, ask).is_some(),
        "no share for the binder on core {CORE}"
    );
}

extern "C" fn thread(_: u64) -> ! {
    let (Some(given), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        exit(NOT_STARTED);
    };
    let Given {
        mut slots,
        timing,
        mut tasks,
        mut done,
        bells: [first, own],
        time,
        names,
        node,
        run,
    } = given;
    assert!(HEAP.inner().claim(BINDS), "no heap to bind with");
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    let binder = |to: To| {
        let long = Long {
            copier: Copier::new(to.answers),
            // No answer is long.
            answer: &mut [],
            out: Some(buffer(&caller, to.room)),
        };
        TokenBinder::new(&caller, to.grant, long)
    };
    let mut binds = Binds {
        caller: &caller,
        names: binder(names),
        node: binder(node),
        time: Time::new(&caller, time),
        person: Person::new(run),
        kept: Vec::new(),
    };
    loop {
        let count = kernel.count(own).unwrap_or(0);
        while let Some(task) = tasks.receive() {
            let Ok(()) = done.send(binds.does(task)) else {
                panic!("no room for what came of a job");
            };
            ring(&kernel, first);
        }
        let _ = kernel.wait_count(own, count.saturating_add(1), None);
    }
}

struct Binds<'c, 's> {
    caller: &'c Calls<'s>,
    names: TokenBinder<'s, Rt>,
    node: TokenBinder<'s, Rt>,
    time: Time<'s, Rt>,
    person: Person,
    /// The sessions of whoever is logged in, whose names on the worker are their
    /// slots here.
    kept: Vec<Session<'s, Rt, { MAX_INLINE }>>,
}

impl Binds<'_, '_> {
    fn does(&mut self, task: Task) -> Done {
        let Task { job, to } = task;
        let until = self.caller.timing.counts(job.deadline);
        let (mut closed, mut date) = (None, None);
        let outcome = match job.what {
            What::Bind(wanted) => self.bind(&wanted, to, until, job.deadline),
            What::Copy(session) => match self.copy(session, to, until) {
                Some(()) => Outcome::Copied(to),
                None => Outcome::Ended,
            },
            What::Close(session) => {
                if let Some(at) = self.place(session) {
                    // It closes itself.
                    self.kept.swap_remove(at);
                } else {
                    // A copy that nobody took.
                    Session::<Rt>::borrowed(self.caller, session, 0).close_now();
                    closed = Some(session);
                }
                Outcome::Done
            }
            What::Look(session) => match self.is_over(session, until) {
                true => Outcome::Ended,
                false => Outcome::Done,
            },
            What::Own(()) => {
                date = Some(self.date(until));
                Outcome::Done
            }
        };
        let is_full = match &outcome {
            Outcome::Copied(_) => true,
            Outcome::Bound { copy, .. } => copy.is_ok(),
            _ => false,
        };
        Done {
            number: job.number,
            outcome,
            empty: (!is_full).then_some(to),
            closed,
            date,
        }
    }

    /// Whether a program's copy is over. Its manager says so of any call, and of this
    /// one otherwise that there is no such stream. If it says nothing, the copy may be
    /// in use.
    fn is_over(&self, copy: CSlot, until: u64) -> bool {
        let mut session = Session::<Rt>::borrowed(self.caller, copy, 0);
        let says = session.stream_next(u32::MAX, 0, 1, Until::At(until).deadline());
        matches!(says, Err(e) if matches!(e.error, RpcError::SessionEnded(_)))
    }

    fn place(&self, session: CSlot) -> Option<usize> {
        let mut all = self.kept.iter();
        all.position(|s| s.cap().address == session.address)
    }

    /// The date, in seconds since 1970, and when it was so.
    fn date(&mut self, until: u64) -> Option<(i64, u64)> {
        let now = self.time.now(until).ok()?;
        let at = self.caller.timing.nanoseconds(now.at);
        Some((now.time.seconds(), at))
    }

    /// Another copy of a session, for a program.
    fn copy(&mut self, session: CSlot, to: CSlot, until: u64) -> Option<()> {
        let at = self.place(session)?;
        let session = self.kept.get_mut(at)?;
        let cap = *session.cap();
        let copy = session.dup(&cap, Until::At(until).deadline()).ok()?;
        let Caller { kernel, space, .. } = self.caller;
        let moved = kernel.move_to(copy, to);
        space.discard(kernel, copy);
        moved.ok()
    }

    fn bind(&mut self, wanted: &Wanted, to: CSlot, until: u64, deadline: u64) -> Outcome<CSlot> {
        let all = [&directory::META, &base::META, &node::META, &people::META];
        let Some(interface) = all.into_iter().find(|m| m.id == wanted.interface) else {
            return Outcome::Refused(Cause::NotServed);
        };
        // A shell names no object if it wants what is there once on a node.
        let its = self.person.object(&interface.id);
        let Some(object) = wanted.object.or(its) else {
            return Outcome::Refused(Cause::NotServed);
        };
        let is_nodes = Some(object) == self.person.object(&node::ID);
        let is_node = interface.id == node::ID || interface.id == base::ID && is_nodes;
        if interface.id == people::ID {
            // Nobody serves it before there is a login.
            return Outcome::Refused(Cause::NotServed);
        }
        let groups: Vec<Str<'_>> = wanted
            .groups
            .iter()
            .flat_map(|groups| groups.iter().map(Str::Borrowed))
            .collect();
        let want = Want {
            object: Some(object),
            interface,
            minimum_minor: wanted.minimum_minor,
            groups: wanted.groups.as_ref().map(|_| &groups[..]),
            label: "dm",
        };
        let kernel = self.caller.kernel;
        let bound = loop {
            let tried = match self.date(until) {
                Some((date, _)) => {
                    let binder = if is_node {
                        &mut self.node
                    } else {
                        &mut self.names
                    };
                    match self.person.shows(date) {
                        Some(shows) => binder.bind(&want, shows, Until::At(until)),
                        None => return Outcome::Refused(Cause::Denied),
                    }
                }
                None => Err(NOT_YET),
            };
            match tried {
                Ok(bound) => break bound,
                Err(why) => {
                    let after = again(&why).map(|after| now().saturating_add(after));
                    match after.filter(|at| *at < deadline) {
                        Some(at) => {
                            let _ = kernel.sleep_until(self.caller.timing.counts(at));
                        }
                        None => return Outcome::Refused(cause(&why)),
                    }
                }
            }
        };
        let session = bound.session;
        let name = *session.cap();
        self.kept.push(session);
        let copy = self.copy(name, to, until);
        Outcome::Bound {
            session: name,
            minor: wanted.minimum_minor,
            copy: copy.map(|()| to).ok_or(Cause::Failed),
        }
    }
}

/// There is no date, so nothing can be signed.
const NOT_YET: NotShown = NotShown::Call {
    error: "unreachable",
    outcome: idl_rt::error::Outcome::Refused,
    problem: None,
    retry_after: Some(AGAIN[1]),
};

/// After how long it is worth asking again, if it is.
fn again(why: &NotShown) -> Option<u64> {
    let [least, most] = AGAIN;
    match why {
        NotShown::Call {
            retry_after: Some(ns),
            ..
        } => Some((*ns).clamp(least, most)),
        // What a manager says that has no date yet, or no realm.
        NotShown::Call {
            problem: Some(problem),
            ..
        } if [TokenProblem::OTHER, TokenProblem::UNKNOWN_ISSUER].contains(problem) => Some(most),
        _ => None,
    }
}

/// As dm tells a program why there is no session.
fn cause(why: &NotShown) -> Cause {
    match why {
        NotShown::Nothing => Cause::Failed,
        NotShown::Short { .. } => Cause::NotServed,
        NotShown::Call { error, .. } => match *error {
            "bind_refused" | "token_rejected" => Cause::Denied,
            "no_such_object" => Cause::NoSuchObject,
            "no_such_interface" | "method_not_granted" => Cause::NotServed,
            "deadline_passed" | "unreachable" | "indeterminate" => Cause::NoAnswer,
            _ => Cause::Failed,
        },
    }
}
