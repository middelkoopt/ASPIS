// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.status` says of the entries (C39a): how each is doing, since
//! when, what it waits for or why it ended, and how its last run ended.
//!
//! B writes down what the plan has of an entry each time it goes round
//! ([`crate::cells::Row::show`]), and the thread that answers reads that. So
//! an answer waits for nobody, and no thread of the root server waits for a
//! person.
//!
//! An answer fits a message without memory of its own, since it has
//! `MAX_PAGE` entries at the most.

use core::fmt::{self, Write};

use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_interfaces::aspis::status::v1::consts::{MAX_NOTE, MAX_PAGE};
use aspis_interfaces::aspis::status::v1::types::{Entry, ServerKind, ServerState};
use idl_rt::view::{Seq, Str, Unknown};
use idl_rt::wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer};

use crate::ENTRIES;
use crate::cells::{Report, Row};
use crate::plan::On;
use crate::shown::{Cause, Now, Shown};

/// The most octets that one answer's entries take, with their count: a message
/// is that long.
pub const ROOM: usize = 960;

/// How an entry is doing, by what B showed of it and what its run said last.
pub fn state(now: Now, report: Option<Report>) -> ServerState {
    let waits = report.is_some_and(|r| r.status == Status::WAITING);
    match now {
        Now::NotItsTurn | Now::OnRequest => ServerState::NOT_STARTED,
        Now::Waiting(_) => ServerState::WAITING,
        Now::Running | Now::Late | Now::Ready if waits => ServerState::WAITING,
        Now::Starting | Now::Running | Now::Late => ServerState::STARTING,
        Now::Ready => ServerState::RUNNING,
        Now::Ending => ServerState::ENDING,
        Now::Exited(0) | Now::Stopped | Now::NoMoreStarts => ServerState::ENDED,
        Now::Exited(_)
        | Now::Faulted(_)
        | Now::Unanswering
        | Now::Without(_)
        | Now::TooFewCores(_)
        | Now::Failed
        | Now::RunsUsedUp
        | Now::SaidFailed(_)
        | Now::CutOff
        | Now::Ungranted(_) => ServerState::FAILED,
    }
}

/// The names that the texts have, each at its place in the manifest.
#[derive(Clone, Copy, Debug)]
pub struct Names<'n> {
    pub entries: &'n [&'n str],
    pub conditions: &'n [&'n str],
}

/// What an entry waits for, or why it ended.
struct Note<'n> {
    now: Now,
    report: Option<Report>,
    names: Names<'n>,
}

impl fmt::Display for Note<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Names {
            entries,
            conditions,
        } = self.names;
        let why = |now| Cause::new(now, entries, conditions);
        match self.now {
            Now::NotItsTurn => f.write_str("its turn hasn't come"),
            Now::OnRequest => f.write_str("starts on request"),
            Now::Waiting(Some(On::Ready(e))) => {
                let name = entries.get(e).copied().unwrap_or("?");
                write!(f, "for {name}")
            }
            Now::Waiting(Some(On::Condition(c))) => {
                let name = conditions.get(c).copied().unwrap_or("?");
                write!(f, "for the condition {name}")
            }
            Now::Waiting(None) | Now::Starting | Now::Ending => Ok(()),
            Now::Running | Now::Late | Now::Ready => self.running(f),
            now => write!(f, "{}", why(now)),
        }
    }
}

impl Note<'_> {
    /// Of an entry that runs: what its run said of itself.
    fn running(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut comma = "";
        if self.now == Now::Late {
            f.write_str("not ready in time")?;
            comma = ", ";
        }
        let Some(r) = self.report else {
            return Ok(());
        };
        match r.status {
            Status::DEGRADED => {
                write!(f, "{comma}degraded, detail {}", r.detail)?;
                comma = ", ";
            }
            Status::FAILED => {
                write!(f, "{comma}failed, detail {}", r.detail)?;
                comma = ", ";
            }
            _ => {}
        }
        match r.waiting_for {
            None => Ok(()),
            Some(w) => write!(f, "{comma}for {}", What(w)),
        }
    }
}

/// What a run says that it waits for.
pub(crate) struct What(pub(crate) WaitingFor);

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            WaitingFor::ENTROPY => "entropy",
            WaitingFor::STORAGE => "storage",
            WaitingFor::IDENTITY => "its identity",
            WaitingFor::TIME => "the time",
            WaitingFor::NETWORK => "the network",
            WaitingFor::SERVER => "a server",
            WaitingFor::OPERATOR => "an operator",
            WaitingFor(n) => return write!(f, "{n}"),
        })
    }
}

/// A text of at most `MAX_NOTE` octets. What is longer is cut off, between two
/// characters.
struct Short {
    octets: [u8; MAX_NOTE as usize],
    len: usize,
    full: bool,
}

impl Short {
    fn of(text: impl fmt::Display) -> Short {
        let mut s = Short {
            octets: [0; MAX_NOTE as usize],
            len: 0,
            full: false,
        };
        // It takes everything, so nothing fails.
        let _ = write!(s, "{text}");
        s
    }

    /// None if there is nothing to say.
    fn get(&self) -> Option<Str<'_>> {
        let said = self.octets.get(..self.len)?;
        let said = core::str::from_utf8(said).ok()?;
        (!said.is_empty()).then_some(Str::Borrowed(said))
    }
}

impl Write for Short {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let fits = s.floor_char_boundary(self.octets.len() - self.len);
        let (now, later) = s.split_at(fits);
        if !self.full
            && let Some(to) = self.octets.get_mut(self.len..self.len + now.len())
        {
            to.copy_from_slice(now.as_bytes());
            self.len += now.len();
        }
        self.full |= !later.is_empty();
        Ok(())
    }
}

/// The entries from the place `from` on, at most `MAX_PAGE` of them, and the
/// place to go on from. `row` gives an entry's cells.
///
/// Entries are counted by their names. One without a name isn't there.
pub fn page<'r, 't>(
    from: u16,
    names: Names<'_>,
    row: impl Fn(usize) -> Option<&'t Row>,
    room: &'r mut [u8; ROOM],
) -> (Seq<'r, Entry<'r>>, Option<u16>) {
    // The count, which is written last.
    const COUNT: usize = 4;
    let (mut count, mut next) = (0u32, None);
    let (head, rest) = room.split_at_mut(COUNT);
    let mut w = Writer::new(rest);
    let named = names.entries.iter().take(ENTRIES).enumerate();
    for (n, name) in named.skip(from.into()).filter(|(_, n)| !n.is_empty()) {
        if count == MAX_PAGE {
            next = u16::try_from(n).ok();
            break;
        }
        // Every entry has cells, and a page has room for the longest.
        if row(n).is_some_and(|row| write(&mut w, name, names, row).is_ok()) {
            count += 1;
        }
    }
    head.copy_from_slice(&count.to_be_bytes());
    let mut cx = DecodeCx::new(u16::MAX, Mode::Tolerant, 0);
    let mut r = Reader::new(room);
    // They were written here, so they read back.
    let entries = Seq::decode(&mut r, &mut cx, MAX_PAGE, Entry::decode);
    (entries.unwrap_or_default(), next)
}

/// Writes one entry behind the others.
fn write(w: &mut Writer<'_>, name: &str, names: Names<'_>, row: &Row) -> Result<(), EncodeError> {
    let shown = row.shown().unwrap_or(Shown {
        run: 0,
        now: Now::NotItsTurn,
    });
    let report = row.last(shown.run);
    let state = state(shown.now, report);
    let note = Short::of(Note {
        now: shown.now,
        report,
        names,
    });
    let ended = row.last_end().map(|end| {
        let cause = Cause::new(end.now, names.entries, names.conditions);
        Short::of(cause)
    });
    let entry = Entry {
        name: Str::Borrowed(name),
        kind: ServerKind::SERVER,
        state,
        since: row.since(state),
        note: note.get(),
        run: shown.run,
        restarts: shown.run.saturating_sub(1),
        ended: ended.as_ref().and_then(Short::get),
        unknown_: Unknown::default(),
    };
    entry.encode(w, &EncodeCx::ANY)
}
