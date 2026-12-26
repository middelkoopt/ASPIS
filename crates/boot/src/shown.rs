// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What B shows of an entry, for `aspis.status` ([`crate::status`]) and for the
//! test build's boot monitor: what the plan knows of it ([`View`]), in one word
//! of the entry's cells ([`crate::cells::Row::show`]). It is stored whole, so
//! its reader never has one state's run with another's.
//!
//! The run is in bits 0 to 15, what the entry does in bits 16 to 23, and
//! the number that belongs to that in bits 32 to 63. 0 is nothing shown.

use core::fmt;

use crate::plan::{How, On, State, View, Why};

/// What an entry does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
    /// It hasn't had its turn.
    NotItsTurn,
    /// It starts on request, and nobody has asked.
    OnRequest,
    /// It waits to start, for this if for anything.
    Waiting(Option<On>),
    Starting,
    /// It runs, and isn't ready yet.
    Running,
    /// It runs, and wasn't ready in time.
    Late,
    /// It runs, and is ready.
    Ready,
    Ending,
    /// It exited with this status, or a higher one than fits.
    Exited(u32),
    /// It ended by a fault of this kind.
    Faulted(u32),
    /// It was stopped.
    Stopped,
    /// It didn't answer in time, and was ended.
    Unanswering,
    /// It wasn't started, for want of this.
    Without(On),
    /// It wasn't started: it needs so many cores, and there are fewer.
    TooFewCores(u8),
    /// It wasn't started: a step of the start didn't go well. The log says
    /// which.
    Failed,
    /// It wasn't started: it has had all the runs there are.
    RunsUsedUp,
    /// It wasn't started: nothing starts any more.
    NoMoreStarts,
    /// It reported that it failed, with this detail, and was ended.
    SaidFailed(u32),
    /// The memory server cut its job off, and it was ended.
    CutOff,
    /// This manager of its never gave its grants again, and it was ended.
    Ungranted(usize),
}

/// An entry, as B last showed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The number of its last run, or 0.
    pub run: u16,
    pub now: Now,
}

impl From<View> for Shown {
    fn from(v: View) -> Shown {
        let now = match v.state {
            State::Idle if v.on_request => Now::OnRequest,
            State::Idle => match v.waits_on {
                None => Now::NotItsTurn,
                on => Now::Waiting(on),
            },
            State::Waiting => Now::Waiting(v.waits_on),
            State::Starting => Now::Starting,
            State::Running if v.up => Now::Ready,
            State::Running if v.late => Now::Late,
            State::Running => Now::Running,
            State::Ending => Now::Ending,
            State::Stopped(how) => how.into(),
        };
        Shown { run: v.run, now }
    }
}

impl From<How> for Now {
    fn from(how: How) -> Now {
        match how {
            How::Exit(status) => Now::Exited(u32::try_from(status).unwrap_or(u32::MAX)),
            How::Fault(f) => Now::Faulted(f.kind.into()),
            How::Stopped => Now::Stopped,
            How::Unanswering => Now::Unanswering,
            How::Failed(detail) => Now::SaidFailed(detail),
            How::CutOff => Now::CutOff,
            How::Ungranted(m) => Now::Ungranted(m),
            How::NotStarted(why) => match why {
                Why::Manager(m) => Now::Without(On::Ready(m)),
                Why::Condition(c) => Now::Without(On::Condition(c)),
                Why::TooFewCores(needs) => Now::TooFewCores(needs),
                Why::Step(..) | Why::NoAnswer(_) => Now::Failed,
                Why::RunsUsedUp => Now::RunsUsedUp,
                Why::NoMoreStarts => Now::NoMoreStarts,
            },
        }
    }
}

impl Shown {
    /// The word (module docs).
    pub fn word(self) -> u64 {
        let place = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let (kind, n): (u8, u32) = match self.now {
            Now::NotItsTurn => (1, 0),
            Now::OnRequest => (2, 0),
            Now::Waiting(None) => (3, 0),
            Now::Waiting(Some(On::Ready(e))) => (4, place(e)),
            Now::Waiting(Some(On::Condition(c))) => (5, place(c)),
            Now::Starting => (6, 0),
            Now::Running => (7, 0),
            Now::Late => (8, 0),
            Now::Ready => (9, 0),
            Now::Ending => (10, 0),
            Now::Exited(status) => (11, status),
            Now::Faulted(kind) => (12, kind),
            Now::Stopped => (13, 0),
            Now::Unanswering => (14, 0),
            Now::Without(On::Ready(e)) => (15, place(e)),
            Now::Without(On::Condition(c)) => (16, place(c)),
            Now::Failed => (17, 0),
            Now::RunsUsedUp => (18, 0),
            Now::NoMoreStarts => (19, 0),
            Now::SaidFailed(detail) => (20, detail),
            Now::CutOff => (21, 0),
            Now::Ungranted(m) => (22, place(m)),
            Now::TooFewCores(needs) => (23, needs.into()),
        };
        u64::from(n) << 32 | u64::from(kind) << 16 | u64::from(self.run)
    }

    /// What a word shows. None for 0, and for one that no [`Shown::word`]
    /// is.
    pub fn of_word(word: u64) -> Option<Shown> {
        let n = (word >> 32) as u32;
        let now = match (word >> 16) as u16 {
            1 => Now::NotItsTurn,
            2 => Now::OnRequest,
            3 => Now::Waiting(None),
            4 => Now::Waiting(Some(On::Ready(n as usize))),
            5 => Now::Waiting(Some(On::Condition(n as usize))),
            6 => Now::Starting,
            7 => Now::Running,
            8 => Now::Late,
            9 => Now::Ready,
            10 => Now::Ending,
            11 => Now::Exited(n),
            12 => Now::Faulted(n),
            13 => Now::Stopped,
            14 => Now::Unanswering,
            15 => Now::Without(On::Ready(n as usize)),
            16 => Now::Without(On::Condition(n as usize)),
            17 => Now::Failed,
            18 => Now::RunsUsedUp,
            19 => Now::NoMoreStarts,
            20 => Now::SaidFailed(n),
            21 => Now::CutOff,
            22 => Now::Ungranted(n as usize),
            23 => Now::TooFewCores(u8::try_from(n).ok()?),
            _ => return None,
        };
        Some(Shown {
            run: word as u16,
            now,
        })
    }

    /// Its text, with the names of the entries and of the conditions, each
    /// at its place.
    pub fn text<'n>(self, entries: &'n [&'n str], conditions: &'n [&'n str]) -> Text<'n> {
        Text {
            shown: self,
            entries,
            conditions,
        }
    }
}

/// The text of a [`Shown`]: the run, and what the entry does.
#[derive(Clone, Copy, Debug)]
pub struct Text<'n> {
    shown: Shown,
    entries: &'n [&'n str],
    conditions: &'n [&'n str],
}

impl Text<'_> {
    fn on(&self, f: &mut fmt::Formatter<'_>, on: On) -> fmt::Result {
        match on {
            On::Ready(e) => {
                let name = self.entries.get(e).copied().unwrap_or("?");
                write!(f, "{name} to be ready")
            }
            On::Condition(c) => {
                let name = self.conditions.get(c).copied().unwrap_or("?");
                write!(f, "the condition {name}")
            }
        }
    }
}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run {}, ", self.shown.run)?;
        let now = self.shown.now;
        let before = match now {
            Now::NotItsTurn => return f.write_str("its turn hasn't come"),
            Now::OnRequest => return f.write_str("starts on request"),
            Now::Waiting(None) => return f.write_str("waiting to start"),
            Now::Waiting(Some(on)) => {
                f.write_str("waiting to start, for ")?;
                return self.on(f, on);
            }
            Now::Starting => return f.write_str("starting"),
            Now::Running => return f.write_str("running, not ready yet"),
            Now::Late => return f.write_str("running, not ready in time"),
            Now::Ready => return f.write_str("running and ready"),
            Now::Ending => return f.write_str("ending"),
            Now::Stopped => "",
            Now::Without(_) => "not started, ",
            Now::TooFewCores(_) | Now::Failed | Now::RunsUsedUp | Now::NoMoreStarts => {
                "not started: "
            }
            Now::Exited(_)
            | Now::Faulted(_)
            | Now::Unanswering
            | Now::SaidFailed(_)
            | Now::CutOff
            | Now::Ungranted(_) => "ended: ",
        };
        let cause = Cause::new(now, self.entries, self.conditions);
        write!(f, "{before}{cause}")
    }
}

/// Why an entry has no process, as text. Nothing for one that has, or that may
/// still get its first.
#[derive(Clone, Copy, Debug)]
pub struct Cause<'n> {
    now: Now,
    entries: &'n [&'n str],
    conditions: &'n [&'n str],
}

impl<'n> Cause<'n> {
    /// With the names of the entries and of the conditions, each at its place.
    pub fn new(now: Now, entries: &'n [&'n str], conditions: &'n [&'n str]) -> Cause<'n> {
        Cause {
            now,
            entries,
            conditions,
        }
    }
}

impl fmt::Display for Cause<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entry = |e: usize| self.entries.get(e).copied().unwrap_or("?");
        match self.now {
            Now::NotItsTurn
            | Now::OnRequest
            | Now::Waiting(_)
            | Now::Starting
            | Now::Running
            | Now::Late
            | Now::Ready
            | Now::Ending => Ok(()),
            Now::Exited(status) => write!(f, "exit status {status}"),
            Now::Faulted(kind) => write!(f, "fault {kind}"),
            Now::Stopped => f.write_str("stopped"),
            Now::Unanswering => f.write_str("it didn't answer in time"),
            // "of store", and not "of store to be ready".
            Now::Without(On::Ready(e)) => write!(f, "for want of {}", entry(e)),
            Now::Without(On::Condition(c)) => {
                let name = self.conditions.get(c).copied().unwrap_or("?");
                write!(f, "for want of the condition {name}")
            }
            Now::TooFewCores(needs) => {
                write!(f, "it needs {needs} cores, and this node has fewer")
            }
            Now::Failed => f.write_str("the start failed"),
            Now::RunsUsedUp => f.write_str("it has had every run there is"),
            Now::NoMoreStarts => f.write_str("nothing starts any more"),
            Now::SaidFailed(detail) => write!(f, "it failed, detail {detail}"),
            Now::CutOff => f.write_str("the memory server cut it off"),
            Now::Ungranted(m) => write!(f, "{} never gave it its grants again", entry(m)),
        }
    }
}
