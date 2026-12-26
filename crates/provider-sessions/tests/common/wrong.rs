// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What can go wrong with each message of a run: its answer is lost in each way
//! that the kernel has, or a server starts again before it.

use std::cell::Cell;

use aspis_session::testing::{Fault, Op, Thread};

/// No call takes more messages than this.
const MOST: usize = 150;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// Nothing.
    No,
    /// The message at this place goes wrong like this.
    Lost(usize, Fault),
    /// The server starts again before the call at this place, which may go
    /// wrong besides.
    Restart(usize, Option<Fault>),
}

pub fn is_message(op: &Op) -> bool {
    matches!(op, Op::Call(_) | Op::Send(_) | Op::NbSend(_))
}

fn is_call(op: &Op) -> bool {
    matches!(op, Op::Call(_))
}

impl Wrong {
    /// Has it happen to the next messages of this thread.
    pub fn arm(self, k: &Thread, restart: impl FnOnce() + 'static) {
        k.take_ops();
        match self {
            Wrong::No => {}
            Wrong::Lost(n, fault) => k.fault((0..n).map(|_| None).chain([Some(fault)])),
            Wrong::Restart(n, fault) => before(n, k.clone(), move || {
                restart();
                fault
            }),
        }
    }

    /// Whether the message got its answer lost before the server had it.
    pub fn never_came(self) -> bool {
        use Fault::{CancelBefore, Gone, Refuse, TimeOutBefore};
        match self {
            Wrong::No => false,
            Wrong::Lost(_, fault) => {
                matches!(fault, Refuse | Gone | TimeOutBefore | CancelBefore)
            }
            Wrong::Restart(..) => true,
        }
    }
}

type Hook = Box<dyn FnOnce() -> Option<Fault>>;

thread_local! {
    /// How often [`sent`] was asked. What was armed before does nothing more.
    static OVER: Cell<u64> = const { Cell::new(0) };
}

/// Runs `f` once, just before the call at this place, unless [`sent`] was
/// asked meanwhile.
pub fn before(n: usize, k: Thread, f: impl FnOnce() -> Option<Fault> + 'static) {
    let armed = OVER.get();
    fn hook(armed: u64, n: usize, k: Thread, f: Hook) {
        let again = k.clone();
        k.before(is_call, move || {
            if OVER.get() != armed {
                return None;
            }
            if n == 0 {
                return f();
            }
            hook(armed, n - 1, again, f);
            None
        });
    }
    hook(armed, n, k, Box::new(f));
}

/// Runs `run` once for each message that it sends and each thing that can go
/// wrong with it. `run` arms what it gets, makes the call, and gives the thread
/// that made it. Afterwards it may do as it likes, but on another thread, or
/// after it has asked [`sent`]. At least so many messages must be there.
pub fn each(least: usize, run: impl FnMut(Wrong) -> Sent) {
    each_part(least, 1, run);
}

/// The same for a long `run`: each thing goes wrong at one place in `share`,
/// and one after another at the next places.
pub fn each_part(least: usize, share: usize, mut run: impl FnMut(Wrong) -> Sent) {
    let lost = Fault::ALL.map(|fault| (false, Some(fault)));
    let again = [
        None,
        Some(Fault::Exit),
        Some(Fault::TimeOutBefore),
        Some(Fault::TimeOutAfter),
    ];
    let again = again.map(|fault| (true, fault));
    let all = lost.into_iter().chain(again);
    for (i, (is_restart, fault)) in all.enumerate() {
        let mut n = i % share;
        loop {
            let wrong = match (is_restart, fault) {
                (true, fault) => Wrong::Restart(n, fault),
                (false, fault) => Wrong::Lost(n, fault.unwrap()),
            };
            let Sent { messages, calls } = run(wrong);
            // Nothing went wrong any more: it was past the last one.
            if (if is_restart { calls } else { messages }) <= n {
                break;
            }
            n += share;
            assert!(n < MOST, "{wrong:?}: it never ends");
        }
        assert!(n >= least, "{is_restart} {fault:?}: only {n} messages");
    }
}

/// What a thread sent since something was armed.
#[derive(Clone, Copy, Debug)]
pub struct Sent {
    pub messages: usize,
    pub calls: usize,
}

/// Asks that, and lets nothing more go wrong.
pub fn sent(k: &Thread) -> Sent {
    let ops = k.take_ops();
    k.no_faults();
    OVER.set(OVER.get() + 1);
    Sent {
        messages: ops.iter().filter(|op| is_message(op)).count(),
        calls: ops.iter().filter(|op| is_call(op)).count(),
    }
}
