// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that asks others, so that no window ever waits for one: it makes the
//! calls of the login pad, binds for whoever is logged in, copies, renews and
//! closes sessions, and asks for the date. It does one thing after another:
//!
//! 1. what the pad asks, so that nobody at a pad waits behind a window's bind;
//! 2. what the login itself needs: new tokens, and whether it still stands;
//! 3. a job, in the order that `aspis_dm::errands` decides on the worker;
//! 4. a renewal of one session.
//!
//! **Who is logged in** is [`crate::person`]'s: what a manager is shown comes from
//! there and from nowhere else. Without anybody no manager is asked.
//!
//! **A session lasts as long as the token that it was bound with,** at most ten
//! minutes, and so does each copy that a shell has. So the ones that dm keeps are
//! renewed in time, and a command that runs for hours doesn't end in the middle.
//!
//! **A session that goes to a program** is copied into a slot that the worker gave
//! with the job: each thread's slots are its own.

use alloc::vec::Vec;

use aspis_call::MAX_INLINE;
use aspis_call::limits::Timing;
use aspis_dm::errands::{Cause, Job, Outcome, Wanted, What};
use aspis_dm::shares::CORE;
use aspis_driver::worker::{Budget, core_of, said};
use aspis_driver::{Calls, Process, limit};
use aspis_interfaces::aspis::{
    base::v1 as base, directory::v1 as directory, node::v1 as node, people::v1 as people,
};
use aspis_login::pad::Call;
use aspis_login::said::{Over, Said};
use aspis_rt::exit::exit;
use aspis_rt::handoff::{Handoff, Receiver, Ring, Sender};
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Tls};
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Copier};
use aspis_session::manager::Configure;
use aspis_session::shown::{BODY_LEN, Bound, Lasts, NotShown};
use aspis_session::{
    Caller, Kernel as _, Long, Prover, Rt, Session, Space, TokenBinder, Until, Want,
};
use aspis_time::client::Time;
use idl_rt::channel::CapOps;
use idl_rt::meta::InterfaceMeta;
use idl_rt::rpc::v1::{errors::Error as RpcError, types::TokenProblem};
use idl_rt::view::Str;

#[cfg(aspis_test_build)]
use crate::measures::{Part, took};
use crate::person::{self, Person, STACK};
use crate::shared::{BINDS, HEAP, PAGE, Room, buffer, now, ring, room};
use crate::{BINDS as SHARE, budget};

/// Its slots: a session for each kept one, and a few.
const SLOTS: u64 = 96;
/// The process's exit code if the thread can't start.
const NOT_STARTED: u64 = 3;

const MILLISECOND: u64 = 1_000_000;
/// How long it waits before it asks a manager again that can't say yet: one that
/// has no date, or whose own servers aren't there yet.
const AGAIN: [u64; 2] = [10 * MILLISECOND, 500 * MILLISECOND];
/// A session is renewed so long before its end. The tokens are renewed when half
/// of their time is over, five minutes before theirs, so there is a new one then.
const RENEWS: u64 = 120_000 * MILLISECOND;
/// The least time between two renewals of a session, whatever a manager says.
const RENEWS_AGAIN: u64 = 10_000 * MILLISECOND;
/// How long a renewal may take.
const RENEWAL: u64 = 5_000 * MILLISECOND;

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

/// What the pad hears.
pub enum Heard {
    /// The answer to the call of this number.
    Said(u64, Said),
    /// This login is over.
    Over(u64, Over),
}

const PLACES: usize = 4;
static TASKS: Ring<Task, PLACES> = Ring::new();
static DONE: Ring<Done, PLACES> = Ring::new();
static CALLS: Ring<Call, PLACES> = Ring::new();
static HEARD: Ring<Heard, PLACES> = Ring::new();

/// The worker's ends, and the bell that says that there is a task or a call.
pub struct Ends {
    pub calls: Sender<'static, Call, PLACES>,
    pub heard: Receiver<'static, Heard, PLACES>,
    pub tasks: Sender<'static, Task, PLACES>,
    pub done: Receiver<'static, Done, PLACES>,
    pub bell: CSlot,
}

struct Given {
    slots: Slots,
    timing: Timing,
    tasks: Receiver<'static, Task, PLACES>,
    done: Sender<'static, Done, PLACES>,
    calls: Receiver<'static, Call, PLACES>,
    heard: Sender<'static, Heard, PLACES>,
    person: person::Given,
    /// The worker's bell, and its own.
    bells: [CSlot; 2],
    time: CSlot,
    names: To,
    node: To,
    /// Nobody can be asked about people in a trial.
    people: Option<To>,
    /// How often the entry has run on this node.
    run: u64,
    #[cfg(aspis_test_build)]
    log: aspis_driver::Log,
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
    let (Some((calls, takes_calls)), Some((hears, heard))) = (CALLS.split(), HEARD.split()) else {
        panic!("another thread has the pad's rings");
    };
    let bell = p.make(Object::Eventcount);
    let to = |p: &mut Process<'_, '_>, grant| To {
        grant,
        room: room(p, BODY_LEN as u64),
        answers: p.addresses(1),
    };
    let [names, node] = ["names", "node"].map(|name| {
        let grant = p.named(name);
        to(p, grant)
    });
    let people = p.start.cap("people").and_then(|cap| p.start.slot(cap));
    let people = people.map(|grant| to(p, grant));
    let person = person::Given::new(p);
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .resident()
        .priority(SHARE.priority, SHARE.priority)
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
        calls: takes_calls,
        heard: hears,
        person,
        bells: [first, bell],
        time: p.named("time"),
        names,
        node,
        people,
        run: u64::from(p.run),
        #[cfg(aspis_test_build)]
        log: p.log(),
    };
    assert!(GIVEN.put(given).is_ok(), "a second binder");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the binder: {e:?}");
    }
    Ends {
        calls,
        heard,
        tasks,
        done,
        bell,
    }
}

/// Gives its context its share, on the worker's core.
fn share(p: &Process<'_, '_>, context: CSlot) {
    let Budget {
        budget_us,
        period_us,
    } = budget(SHARE);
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
        calls,
        heard,
        person,
        bells,
        time,
        names,
        node,
        people,
        run,
        #[cfg(aspis_test_build)]
        log,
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
        people: people.map(binder),
        time: Time::new(&caller, time),
        person: Person::new(&caller, person, run),
        calls,
        heard,
        bells,
        kept: Vec::new(),
        #[cfg(aspis_test_build)]
        log,
    };
    let [first, own] = bells;
    loop {
        let count = kernel.count(own).unwrap_or(0);
        binds.pad();
        if let Some(task) = tasks.receive() {
            let Ok(()) = done.send(binds.does(task)) else {
                panic!("no room for what came of a job");
            };
            ring(&kernel, first);
            continue;
        }
        if binds.renews() {
            continue;
        }
        let until = binds.next().map(|at| timing.counts(at));
        let _ = kernel.wait_count(own, count.saturating_add(1), until);
    }
}

/// Which of the managers it is.
#[derive(Clone, Copy)]
enum Of {
    Names,
    Node,
    People,
}

/// A session of whoever is logged in.
struct Kept<'s> {
    session: Session<'s, Rt, { MAX_INLINE }>,
    of: Of,
    object: [u8; 32],
    interface: &'static InterfaceMeta,
    lasts: Option<Lasts>,
    /// When it is renewed, if it ends by itself.
    renew_at: Option<u64>,
}

struct Binds<'c, 's> {
    caller: &'c Calls<'s>,
    names: TokenBinder<'s, Rt>,
    node: TokenBinder<'s, Rt>,
    people: Option<TokenBinder<'s, Rt>>,
    time: Time<'s, Rt>,
    person: Person<'s>,
    calls: Receiver<'static, Call, PLACES>,
    heard: Sender<'static, Heard, PLACES>,
    /// The worker's bell, and its own.
    bells: [CSlot; 2],
    /// Their names on the worker are their slots here.
    kept: Vec<Kept<'s>>,
    #[cfg(aspis_test_build)]
    log: aspis_driver::Log,
}

impl<'s> Binds<'_, 's> {
    // ---- The pad ---------------------------------------------------------

    /// All that the pad asks, and what the login needs. It comes before every
    /// bind, and between two tries of one.
    fn pad(&mut self) {
        while let Some(call) = self.calls.receive() {
            #[cfg(aspis_test_build)]
            let began = now();
            if let Some((number, said)) = self.person.does(call) {
                self.tells(Heard::Said(number, said));
            }
            #[cfg(aspis_test_build)]
            took(self.log, Part::Pad, began);
        }
        let Binds {
            person,
            time,
            caller,
            ..
        } = self;
        #[cfg(aspis_test_build)]
        let began = now();
        let over = person.turn(|| {
            let until = caller.timing.counts(now().saturating_add(RENEWAL));
            Some(time.now(until).ok()?.time.seconds())
        });
        #[cfg(aspis_test_build)]
        took(self.log, Part::Tokens, began);
        if let Some((login, over)) = over {
            self.tells(Heard::Over(login, over));
        }
    }

    /// The worker takes these in each of its passes, so there is room soon.
    fn tells(&mut self, heard: Heard) {
        let [first, _] = self.bells;
        let kernel = self.caller.kernel;
        while !self.heard.has_room() {
            ring(&kernel, first);
            let at = now().saturating_add(AGAIN[0]);
            let _ = kernel.sleep_until(self.caller.timing.counts(at));
        }
        let _ = self.heard.send(heard);
        ring(&kernel, first);
    }

    /// When something is due though nobody rings.
    fn next(&self) -> Option<u64> {
        let renewals = self.kept.iter().filter_map(|k| k.renew_at);
        renewals.chain(self.person.next()).min()
    }

    // ---- Jobs ------------------------------------------------------------

    fn does(&mut self, task: Task) -> Done {
        let Task { job, to } = task;
        let until = self.caller.timing.counts(job.deadline);
        let (mut closed, mut date) = (None, None);
        let outcome = match job.what {
            What::Bind(wanted) => {
                #[cfg(aspis_test_build)]
                let began = now();
                let bound = self.bind(&wanted, to, until, job.deadline);
                #[cfg(aspis_test_build)]
                took(self.log, Part::Bind, began);
                bound
            }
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
        all.position(|k| k.session.cap().address == session.address)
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
        let session = &mut self.kept.get_mut(at)?.session;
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
        let of = match interface.id {
            people::ID if self.people.is_none() => return Outcome::Refused(Cause::NotServed),
            people::ID => Of::People,
            node::ID => Of::Node,
            base::ID if is_nodes => Of::Node,
            _ => Of::Names,
        };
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
        let [_, own] = self.bells;
        let Bound { session, lasts } = loop {
            let count = kernel.count(own).unwrap_or(0);
            let shown = self.with(of, until, |binder, shows| {
                binder.bind(&want, shows, Until::At(until))
            });
            let why = match shown {
                Ok(bound) => break bound,
                Err(why) => why,
            };
            let is_new = self.person.date_is_new() && cause(&why) == Cause::NoSuchObject;
            let after = again(&why).or(is_new.then_some(AGAIN[1]));
            let at = after.map(|after| now().saturating_add(after));
            let Some(at) = at.filter(|at| *at < deadline) else {
                return Outcome::Refused(cause(&why));
            };
            // Whoever is at a pad doesn't wait for this.
            let at = Some(self.caller.timing.counts(at));
            let _ = kernel.wait_count(own, count.saturating_add(1), at);
            self.pad();
        };
        let name = *session.cap();
        let mut kept = Kept {
            session,
            of,
            object,
            interface,
            lasts,
            renew_at: None,
        };
        kept.renew_at = self.renew_at(lasts);
        self.kept.push(kept);
        let copy = self.copy(name, to, until);
        Outcome::Bound {
            session: name,
            minor: wanted.minimum_minor,
            copy: copy.map(|()| to).ok_or(Cause::Failed),
        }
    }

    /// Asks a manager for something with what shows who is logged in.
    fn with<T>(
        &mut self,
        of: Of,
        until: u64,
        ask: impl FnOnce(&mut TokenBinder<'s, Rt>, &mut dyn Prover) -> Result<T, NotShown>,
    ) -> Result<T, NotShown> {
        let (date, _) = self.date(until).ok_or(NOT_YET)?;
        let binder = match of {
            Of::Names => &mut self.names,
            Of::Node => &mut self.node,
            Of::People => self.people.as_mut().ok_or(NotShown::Nothing)?,
        };
        // Just after a login its tokens may not be there yet.
        ask(binder, self.person.shows(date).ok_or(NOT_YET)?)
    }

    // ---- Renewals --------------------------------------------------------

    fn renew_at(&self, lasts: Option<Lasts>) -> Option<u64> {
        let ends = self.caller.timing.nanoseconds(lasts?.ends);
        let least = now().saturating_add(RENEWS_AGAIN);
        Some(ends.saturating_sub(RENEWS).max(least))
    }

    /// Renews one session, if one is due. One that isn't renewed before its end
    /// is over, and whoever asks for one like it gets another.
    fn renews(&mut self) -> bool {
        let began = now();
        let is_due = |k: &Kept<'_>| k.renew_at.is_some_and(|at| at <= began);
        let Some(at) = self.kept.iter().position(is_due) else {
            return false;
        };
        let Some((lasts, of, object, interface)) = self
            .kept
            .get(at)
            .and_then(|k| Some((k.lasts?, k.of, k.object, k.interface)))
        else {
            return false;
        };
        let want = Want {
            object: Some(object),
            ..Want::all(interface, "dm")
        };
        let until = self.caller.timing.counts(began.saturating_add(RENEWAL));
        let renewed = self.with(of, until, |binder, shows| {
            binder.renew(&want, lasts.number, shows, Until::At(until))
        });
        let is_over = self.caller.kernel.now() >= lasts.ends;
        let lasts = match renewed {
            Ok(lasts) => Some(lasts),
            Err(_) if is_over => None,
            Err(_) => Some(lasts),
        };
        let renew_at = self.renew_at(lasts);
        if let Some(kept) = self.kept.get_mut(at) {
            (kept.lasts, kept.renew_at) = (lasts, renew_at);
        }
        true
    }
}

/// There is no date or no token yet, so nothing can be shown.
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
        // The key service signs nothing now.
        NotShown::Nothing => Cause::NoAnswer,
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
