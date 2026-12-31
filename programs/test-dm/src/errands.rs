// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's second thread, which is the process's main one: it binds managers,
//! copies sessions and closes them, one job after the other, so that the pads
//! never wait for a manager.
//!
//! **A session that goes to a program** is copied into a slot that the first
//! thread gave with the job: each thread's slots are its own.

use alloc::vec::Vec;

use aspis_call::limits::Timing;
use aspis_dm::errands::{Cause, Job, Outcome, Wanted, What};
use aspis_driver::Calls;
use aspis_interfaces::aspis::{
    base::v1 as base, directory::v1 as directory, node::v1 as node, people::v1 as people,
};
use aspis_rt::handoff::{Handoff, Receiver, Ring, Sender};
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{Binder, Caller, Kernel as _, NotBound, Rt, Session, Space, Until, Want};
use idl_rt::channel::CapOps;
use idl_rt::error::{ErrorKind, RpcError};
use idl_rt::view::Str;

use crate::{BINDS, HEAP};

/// Who is logged in. Each has grants of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// They may do everything.
    Administrator,
    /// The same, but nothing with names.
    WithoutNames,
    /// They may see the realm's people, and nothing of the node.
    Guest,
}

/// A job, with the slot for a session that a program gets.
pub struct Task {
    pub job: Job<CSlot, ()>,
    pub who: Who,
    pub to: CSlot,
}

/// What came of it.
pub struct Done {
    pub number: u64,
    pub outcome: Outcome<CSlot>,
    /// The slot, if nothing is in it.
    pub empty: Option<CSlot>,
    /// A slot of the first thread's whose session is closed.
    pub closed: Option<CSlot>,
}

const PLACES: usize = 4;
static TASKS: Ring<Task, PLACES> = Ring::new();
static DONE: Ring<Done, PLACES> = Ring::new();

/// The first thread's ends.
pub type Ends = (
    Sender<'static, Task, PLACES>,
    Receiver<'static, Done, PLACES>,
);

/// The bind grants, by the names in the boot manifest.
pub struct Grants {
    pub names: CSlot,
    /// The name service itself, and no directory.
    pub service: CSlot,
    pub node: CSlot,
    pub guest: CSlot,
    /// The real node manager has one grant for everybody, and asks for tokens.
    #[cfg(feature = "tokens")]
    pub shows: Option<crate::tokens::Made>,
}

struct Given {
    slots: Slots,
    timing: Timing,
    grants: Grants,
    tasks: Receiver<'static, Task, PLACES>,
    done: Sender<'static, Done, PLACES>,
    bells: [CSlot; 2],
}

static GIVEN: Handoff<Given> = Handoff::new();
/// Whether there is something in it. The thread waits for this word.
static BEGINS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Has the thread begin. `bells` are the first thread's, and its own.
pub fn begin(slots: Slots, timing: Timing, grants: Grants, bells: [CSlot; 2]) -> Ends {
    use aspis_rt::interfaces::address_space::v1 as space;
    let (Some((tasks, takes)), Some((says, done))) = (TASKS.split(), DONE.split()) else {
        panic!("another thread has the rings");
    };
    let given = Given {
        slots,
        timing,
        grants,
        tasks: takes,
        done: says,
        bells,
    };
    assert!(GIVEN.put(given).is_ok(), "it has begun");
    BEGINS.store(1, core::sync::atomic::Ordering::Release);
    let _ = <aspis_rt::kernel::AddressSpace as space::Calls>::word_wake(BEGINS.as_ptr() as u64, 1);
    (tasks, done)
}

/// The main thread's work.
pub fn run() -> ! {
    use aspis_rt::interfaces::address_space::v1 as space;
    while BEGINS.load(core::sync::atomic::Ordering::Acquire) == 0 {
        // It returns at once if the word has changed.
        let _ = <aspis_rt::kernel::AddressSpace as space::Calls>::word_wait(
            BEGINS.as_ptr() as u64,
            8,
            0,
            None,
        );
    }
    let (Some(given), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the thread that binds was given nothing");
    };
    assert!(HEAP.inner().claim(BINDS), "no heap to bind with");
    let Given {
        mut slots,
        timing,
        grants,
        mut tasks,
        mut done,
        bells: [first, own],
    } = given;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    let mut binds = Binds {
        #[cfg(feature = "tokens")]
        shows: grants
            .shows
            .map(|made| crate::tokens::Shows::new(&caller, grants.node, made)),
        caller: &caller,
        names: grants.names,
        service: grants.service,
        node: grants.node,
        guest: grants.guest,
        kept: Vec::new(),
    };
    loop {
        let count = kernel.count(own).unwrap_or(0);
        while let Some(task) = tasks.receive() {
            let Ok(()) = done.send(binds.does(task)) else {
                panic!("no room for what came of a job");
            };
            assert!(kernel.advance(first), "the first thread's bell");
        }
        let _ = kernel.wait_count(own, count.saturating_add(1), None);
    }
}

struct Binds<'c, 's> {
    caller: &'c Calls<'s>,
    names: CSlot,
    service: CSlot,
    node: CSlot,
    guest: CSlot,
    #[cfg(feature = "tokens")]
    shows: Option<crate::tokens::Shows<'s>>,
    /// dm's own sessions, whose names there are their slots here.
    kept: Vec<Session<'s, Rt>>,
}

impl<'s> Binds<'_, 's> {
    fn does(&mut self, task: Task) -> Done {
        let Task { job, who, to } = task;
        let until = self.caller.timing.counts(job.deadline);
        let mut closed = None;
        let outcome = match job.what {
            What::Bind(wanted) => self.bind(&wanted, who, to, until),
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
            What::Own(()) => Outcome::Done,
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
        }
    }

    /// Whether a program's copy is over, as in `programs/dm`.
    fn is_over(&self, copy: CSlot, until: u64) -> bool {
        let mut session = Session::<Rt>::borrowed(self.caller, copy, 0);
        let says = session.stream_next(u32::MAX, 0, 1, Until::At(until).deadline());
        matches!(says, Err(e) if matches!(e.error, RpcError::SessionEnded(_)))
    }

    fn place(&self, session: CSlot) -> Option<usize> {
        let mut all = self.kept.iter();
        all.position(|s| s.cap().address == session.address)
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

    fn bind(&mut self, wanted: &Wanted, who: Who, to: CSlot, until: u64) -> Outcome<CSlot> {
        let all = [&directory::META, &base::META, &node::META, &people::META];
        let Some(interface) = all.into_iter().find(|m| m.id == wanted.interface) else {
            return Outcome::Refused(Cause::NotServed);
        };
        let is_names = interface.id == directory::ID;
        let grant = match who {
            Who::WithoutNames if is_names => self.service,
            _ if is_names => self.names,
            _ if interface.id == base::ID => self.service,
            Who::Guest => self.guest,
            _ => self.node,
        };
        let groups: Vec<Str<'_>> = wanted
            .groups
            .iter()
            .flat_map(|groups| groups.iter().map(Str::Borrowed))
            .collect();
        let want = Want {
            object: wanted.object,
            interface,
            minimum_minor: wanted.minimum_minor,
            groups: wanted.groups.as_ref().map(|_| &groups[..]),
            label: "dm",
        };
        #[cfg(feature = "tokens")]
        if let Some(shows) = &mut self.shows
            && !is_names
            && interface.id != base::ID
        {
            return match shows.binds(&want, who, until) {
                Ok(session) => self.bound(session, wanted.minimum_minor, to, until),
                Err(why) => Outcome::Refused(why),
            };
        }
        let mut binder = Binder::new(self.caller, grant);
        match binder.bind(&want, Until::At(until)) {
            Ok(session) => self.bound(session, wanted.minimum_minor, to, until),
            Err(why) => Outcome::Refused(cause(&why)),
        }
    }

    /// Keeps the session, and gives a copy.
    fn bound(
        &mut self,
        session: Session<'s, Rt>,
        minor: u16,
        to: CSlot,
        until: u64,
    ) -> Outcome<CSlot> {
        let name = *session.cap();
        self.kept.push(session);
        let copy = self.copy(name, to, until);
        Outcome::Bound {
            session: name,
            minor,
            copy: copy.map(|()| to).ok_or(Cause::Failed),
        }
    }
}

/// As dm tells a program why there is no session.
fn cause(why: &NotBound<'_>) -> Cause {
    let NotBound::Call(e) = why else {
        return Cause::NotServed;
    };
    match &e.kind {
        ErrorKind::Rpc(RpcError::BindRefused(_) | RpcError::TokenRejected(_)) => Cause::Denied,
        ErrorKind::Rpc(RpcError::NoSuchObject(_)) => Cause::NoSuchObject,
        ErrorKind::Rpc(RpcError::NoSuchInterface(_) | RpcError::MethodNotGranted(_)) => {
            Cause::NotServed
        }
        ErrorKind::Rpc(RpcError::DeadlinePassed(_) | RpcError::Unreachable(_)) => Cause::NoAnswer,
        _ => Cause::Failed,
    }
}
