// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.pad/1`, as the shell calls it. Each thread has one of these, over
//! copies of one session.
//!
//! **dm's own refusals end here.** What a command hears of them is the system
//! error that a bind would have given ([`Trouble::Refused`]), from one table.

use alloc::{string::String, vec::Vec};

use aspis_interfaces::aspis::{
    pad::v1::{self as pad, errors::Error, methods, types},
    rpc::v1::errors::detail,
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, Session, Until, Want};
use aspis_words::{
    NoMemory,
    ending::Failure,
    screen::{Kind, Line},
};
use idl_rt::{
    channel::{CallOptions, CapOps, Deadline},
    error::{CallError, ErrorKind, Outcome, RpcError},
    view::{Bytes, Seq, Str, Unknown},
};

use aspis_commands::world::Ask;

use crate::limits::{DM, REQUEST};

/// The groups of `aspis.pad/1` that the shell has.
const GROUPS: [Str<'static>; 2] = [Str::Borrowed("program"), Str::Borrowed("shell")];

/// Why dm did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The pad is closed, another run of the shell has it, or dm is gone. The
    /// shell ends then.
    Over,
    /// There is no pad yet.
    NoPad,
    /// The same call is to come again after so many nanoseconds.
    Wait(u64),
    /// Another change is open, with this number.
    Open(u64),
    /// Anything else, as a command says it.
    Refused(Failure),
}

/// What the first thread has to know of its pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub closed: bool,
    pub stops: u64,
    pub tabs: u64,
    pub waiting: u32,
    pub columns: u32,
}

/// Why the login may go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOut {
    pub failure: Failure,
    /// The pad is closed already.
    pub is_closed: bool,
}

/// The input line, for a completion.
pub struct Input {
    pub number: u64,
    pub text: String,
    pub cursor: usize,
}

/// A thread's session with dm.
pub struct Pad<'a, K: Kernel + 'a> {
    client: pad::Client<Session<'a, K, REQUEST>>,
    caller: Caller<'a, K>,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn refused(error: RpcError<'static>) -> Trouble {
    Trouble::Refused(Failure {
        outcome: Outcome::Refused,
        key: error.key(),
    })
}

impl From<NoMemory> for Trouble {
    fn from(_: NoMemory) -> Self {
        refused(RpcError::NoMemory(detail::NoMemory { unknown_: u() }))
    }
}

/// What an error of dm's means here. **The table of its refusals of a session**
/// is in this one place: each is what the object's manager would have said to
/// a bind.
fn trouble(error: &CallError<'_, Error<'_>>) -> Trouble {
    match &error.kind {
        ErrorKind::App(own) => match own {
            Error::NotCurrent(_) | Error::Closed(_) => Trouble::Over,
            Error::NoPad(_) => Trouble::NoPad,
            Error::HeldBack(e) => Trouble::Wait(e.after_nanoseconds),
            Error::Later(e) => Trouble::Wait(e.after_nanoseconds),
            Error::ChangeIsOpen(e) => Trouble::Open(e.number),
            Error::Denied(_) | Error::NobodyIsLoggedIn(_) => {
                refused(RpcError::BindRefused(detail::BindRefused {
                    acr_values: None,
                    max_age: None,
                    unknown_: u(),
                }))
            }
            Error::NoSuchObject(_) => refused(RpcError::NoSuchObject(detail::NoSuchObject {
                unknown_: u(),
            })),
            Error::NotServed(_) => refused(RpcError::NoSuchInterface(detail::NoSuchInterface {
                unknown_: u(),
            })),
            // Nothing was sent to it but a bind, so nothing happened.
            Error::NoAnswer(_) => refused(RpcError::DeadlinePassed(detail::DeadlinePassed {
                unknown_: u(),
            })),
            Error::TooManyWait(_) => {
                refused(RpcError::Overloaded(detail::Overloaded { unknown_: u() }))
            }
            // `manager_failed`, and what this crate gives no reason for.
            _ => refused(RpcError::Internal(detail::Internal { unknown_: u() })),
        },
        ErrorKind::Rpc(
            RpcError::DeadlinePassed(_)
            | RpcError::Canceled(_)
            | RpcError::Overloaded(_)
            | RpcError::NoMemory(_)
            | RpcError::ResourceLimit(_),
        ) => Trouble::Refused(Failure::of(error)),
        // Its session has ended, or its answers make no sense.
        ErrorKind::Rpc(_) | ErrorKind::Foreign(_) => Trouble::Over,
    }
}

/// Binds dm with the shell's grant, for all that a shell may do there. The
/// session is the caller's.
pub fn bind<'a, K: Kernel + 'a>(
    caller: &Caller<'a, K>,
    grant: CSlot,
    until: Until,
) -> Option<CSlot> {
    let want = Want {
        object: None,
        interface: &pad::META,
        // Both are of one image.
        minimum_minor: pad::MINOR,
        groups: Some(&GROUPS),
        label: "shell",
    };
    let mut binder = Binder::new(caller, grant);
    Some(binder.bind(&want, until).ok()?.into_cap())
}

impl<'a, K: Kernel + 'a> Pad<'a, K> {
    /// Over a session of dm's that somebody else closes, or nobody: dm ends it
    /// with the process. `long` is for the lines and answers that are longer
    /// than a message.
    pub fn new(caller: &Caller<'a, K>, cap: CSlot, long: Long<'a, K>) -> Self {
        let mut channel = Session::borrowed(caller, cap, pad::MINOR);
        channel.set_auto_retries(0);
        channel.set_long(Some(long));
        Pad {
            client: pad::Client { channel },
            caller: caller.clone(),
        }
    }

    fn opts(&self) -> CallOptions {
        CallOptions::new(Deadline::At(self.after(DM)))
    }

    /// The count in so many milliseconds.
    fn after(&self, ms: u64) -> u64 {
        let counts = self.caller.timing.counts(ms.saturating_mul(1_000_000));
        self.caller.kernel.now().saturating_add(counts)
    }

    /// Another copy of the session, for the other thread.
    pub fn another(&mut self) -> Option<CSlot> {
        let cap = *self.client.channel.cap();
        let until = Deadline::At(self.after(DM));
        self.client.channel.dup(&cap, until).ok()
    }

    /// Closes this session and `another`, the last ones, so that dm knows at
    /// once that the shell has ended. Whether dm said so.
    pub fn leave(&mut self, another: CSlot) -> bool {
        let mut other: Session<'_, _> = Session::borrowed(&self.caller, another, pad::MINOR);
        let is_closed = other.close_now();
        self.client.channel.close_now() && is_closed
    }

    /// Makes this the shell's current session.
    pub fn open(&mut self) -> Result<(), Trouble> {
        let (opts, req) = (self.opts(), methods::open::Request { unknown_: u() });
        match self.client.open(&opts, req) {
            Ok(_) => Ok(()),
            Err(e) => Err(trouble(&e)),
        }
    }

    /// The eventcount that says when there is something to ask for. It is the
    /// caller's.
    pub fn points(&mut self) -> Result<CSlot, Trouble> {
        let (opts, req) = (self.opts(), methods::wait_points::Request { unknown_: u() });
        match self.client.wait_points(&opts, req) {
            Ok(mut got) => got.caps.take(got.reply.changed).ok_or(Trouble::Over),
            Err(e) => Err(trouble(&e)),
        }
    }

    pub fn state(&mut self) -> Result<Option<Now>, Trouble> {
        let (opts, req) = (self.opts(), methods::state::Request { unknown_: u() });
        match self.client.state(&opts, req) {
            Ok(reply) => Ok(reply.pad.map(|pad| Now {
                closed: pad.closed,
                stops: pad.stops,
                tabs: pad.tabs,
                waiting: pad.waiting,
                columns: pad.columns,
            })),
            Err(e) => Err(trouble(&e)),
        }
    }

    pub fn prompt(&mut self, text: &str) -> Result<(), Trouble> {
        let opts = self.opts();
        let req = methods::prompt::Request {
            text: Bytes::Borrowed(text.as_bytes()),
            unknown_: u(),
        };
        self.client
            .prompt(&opts, req)
            .map(|_| ())
            .map_err(|e| trouble(&e))
    }

    /// The line after number `after`, with its own number, if there is one.
    pub fn read(&mut self, after: u64) -> Result<Option<(u64, String)>, Trouble> {
        let opts = self.opts();
        let req = methods::read::Request {
            after,
            unknown_: u(),
        };
        let reply = self.client.read(&opts, req).map_err(|e| trouble(&e))?;
        let line = reply.line.as_deref().map(copy).transpose()?;
        Ok(line.map(|line| (reply.number, line)))
    }

    pub fn input(&mut self) -> Result<Input, Trouble> {
        let (opts, req) = (self.opts(), methods::input::Request { unknown_: u() });
        let reply = self.client.input(&opts, req).map_err(|e| trouble(&e))?;
        Ok(Input {
            number: reply.number,
            text: copy(&reply.text)?,
            cursor: reply.cursor as usize,
        })
    }

    /// Puts a completion into the input line.
    pub fn complete(
        &mut self,
        number: u64,
        at: core::ops::Range<usize>,
        text: &str,
        cursor: usize,
    ) -> Result<(), Trouble> {
        let opts = self.opts();
        let octets = |place: usize| u32::try_from(place).unwrap_or(u32::MAX);
        let req = methods::complete::Request {
            number,
            from: octets(at.start),
            to: octets(at.end),
            text: Str::Borrowed(text),
            cursor: octets(cursor),
            unknown_: u(),
        };
        self.client
            .complete(&opts, req)
            .map(|_| ())
            .map_err(|e| trouble(&e))
    }

    /// Asks for what a command wants. [`Trouble::Wait`] says that the answer isn't
    /// there yet, and that the same question gets it.
    pub fn session(&mut self, ask: &Ask<'_>) -> Result<(CSlot, u16), Trouble> {
        let mut groups = [const { Str::Borrowed("") }; pad::consts::MAX_GROUPS as usize];
        let Some(named) = groups.get_mut(..ask.groups.len()) else {
            return Err(refused(RpcError::Internal(detail::Internal {
                unknown_: u(),
            })));
        };
        for (to, group) in named.iter_mut().zip(ask.groups) {
            *to = Str::Borrowed(group);
        }
        let opts = self.opts();
        let req = methods::session::Request {
            object: ask.object,
            interface: ask.interface.id,
            major: ask.interface.major,
            minimum_minor: ask.minimum_minor,
            groups: Some(Seq::Slice(named)),
            unknown_: u(),
        };
        let mut got = self.client.session(&opts, req).map_err(|e| trouble(&e))?;
        let (session, minor) = (got.reply.session, got.reply.minor);
        let taken = got
            .caps
            .take_bound(session, ask.interface, ask.minimum_minor, minor);
        match taken {
            Ok(taken) => Ok(taken),
            Err(short) => {
                // Nobody else knows of this one.
                drop(short.cap.map(|cap| Session::<K>::new(&self.caller, cap, 0)));
                Err(refused(RpcError::NoSuchInterface(
                    detail::NoSuchInterface { unknown_: u() },
                )))
            }
        }
    }

    /// Each STOP up to this count is dealt with.
    pub fn stopped(&mut self, stops: u64) -> Result<(), Trouble> {
        let opts = self.opts();
        let req = methods::stopped::Request {
            stops,
            unknown_: u(),
        };
        self.client
            .stopped(&opts, req)
            .map(|_| ())
            .map_err(|e| trouble(&e))
    }

    /// A change is about to be sent, and this is what it is.
    pub fn changing(&mut self, text: &str) -> Result<u64, Trouble> {
        let opts = self.opts();
        let req = methods::changing::Request {
            text: Bytes::Borrowed(text.as_bytes()),
            unknown_: u(),
        };
        self.client
            .changing(&opts, req)
            .map(|reply| reply.number)
            .map_err(|e| trouble(&e))
    }

    /// How that change ended is known, and in the pad.
    pub fn changed(&mut self, number: u64) -> Result<(), Trouble> {
        let opts = self.opts();
        let req = methods::changed::Request {
            number,
            unknown_: u(),
        };
        self.client
            .changed(&opts, req)
            .map(|_| ())
            .map_err(|e| trouble(&e))
    }

    /// Ends the login.
    pub fn log_out(&mut self, opts: &CallOptions) -> Result<(), NotOut> {
        let req = methods::log_out::Request { unknown_: u() };
        match self.client.log_out(opts, req) {
            Ok(_) => Ok(()),
            Err(e) => Err(NotOut {
                is_closed: matches!(e.app(), Some(Error::Closed(_))),
                failure: Failure::of(&e),
            }),
        }
    }

    /// Writes as many of these as one call takes, and says how many that were: at
    /// least one, if there is one.
    pub fn write(&mut self, lines: &[Flat]) -> Result<usize, Trouble> {
        let mut octets = 0;
        let fit = lines.iter().take(pad::consts::MAX_ENTRIES as usize);
        let fit = fit.take_while(|line| {
            octets += line.octets();
            octets <= ENTRIES
        });
        let count = fit.count().max(1).min(lines.len());
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| Trouble::from(NoMemory))?;
        entries.extend(lines.iter().take(count).map(Flat::entry));
        let opts = self.opts();
        let req = methods::write::Request {
            entries: Seq::Slice(&entries),
            unknown_: u(),
        };
        match self.client.write(&opts, req) {
            Ok(_) => Ok(count),
            Err(e) => Err(trouble(&e)),
        }
    }

    /// Overwrites what the last calls left in the session, in the thread's
    /// message buffer and in the memory for long messages.
    pub fn wipe(&mut self) {
        self.client.channel.clear_messages();
        if let Some(long) = self.client.channel.set_long(None) {
            long.answer.fill(0);
            // The last body goes for an empty one.
            if let Some(out) = &long.out
                && let Ok(cap) = out.put(&[])
            {
                self.caller.space.discard(&self.caller.kernel, cap);
            }
            self.client.channel.set_long(Some(long));
        }
    }
}

/// Octets of the entries of one call, as [`Flat::octets`] counts them.
const ENTRIES: usize = REQUEST - 512;

/// A line as `aspis.pad/1` has it: its text in one piece.
#[derive(Default)]
pub struct Flat {
    text: Vec<u8>,
    spans: Vec<types::Span>,
    names: Vec<u8>,
}

impl Flat {
    /// The line in as many of these as it takes: one, unless it is longer than a
    /// line of a pad.
    pub fn of(line: &Line) -> Result<Vec<Flat>, NoMemory> {
        let mut all = Vec::new();
        let mut flat = Flat::default();
        for span in line {
            let mut rest = &span.text[..];
            // What the span names belongs to its first part.
            let mut names = span.names.as_deref().unwrap_or("").as_bytes();
            if names.len() > pad::consts::MAX_NAME as usize {
                names = &[];
            }
            // Each turn takes a part of the text, or begins a new line.
            loop {
                let room = pad::consts::MAX_TEXT as usize - flat.text.len();
                let part = rest.floor_char_boundary(room.min(rest.len()));
                let (now, later) = rest.split_at(part);
                let fits = flat.spans.len() < pad::consts::MAX_SPANS as usize
                    && flat.names.len() + names.len() <= pad::consts::MAX_NAMES as usize;
                if fits && (!now.is_empty() || rest.is_empty()) {
                    flat.push(now, kind(span.kind), names)?;
                    names = &[];
                    rest = later;
                }
                if rest.is_empty() && fits {
                    break;
                }
                all.try_reserve(1)?;
                all.push(core::mem::take(&mut flat));
            }
        }
        all.try_reserve(1)?;
        all.push(flat);
        Ok(all)
    }

    /// One sentence of ours, without asking for more memory than it takes. Empty
    /// if there isn't even that.
    pub fn plain(text: &str) -> Flat {
        let mut flat = Flat::default();
        let _ = flat.push(text, types::Meaning::ERROR, &[]);
        flat
    }

    fn push(&mut self, text: &str, meaning: types::Meaning, names: &[u8]) -> Result<(), NoMemory> {
        self.text.try_reserve(text.len())?;
        self.spans.try_reserve(1)?;
        self.names.try_reserve(names.len())?;
        self.text.extend_from_slice(text.as_bytes());
        self.names.extend_from_slice(names);
        self.spans.push(types::Span {
            meaning,
            octets: u32::try_from(text.len()).unwrap_or(0),
            names: u32::try_from(names.len()).unwrap_or(0),
        });
        Ok(())
    }

    /// No less than its entry takes in a request.
    fn octets(&self) -> usize {
        self.text.len() + self.names.len() + 9 * self.spans.len() + 32
    }

    fn entry(&self) -> types::Entry<'_> {
        types::Entry::Line(types::Line {
            text: Bytes::Borrowed(&self.text),
            spans: Seq::Slice(&self.spans),
            names: Bytes::Borrowed(&self.names),
        })
    }
}

fn kind(kind: Kind) -> types::Meaning {
    match kind {
        Kind::Plain => types::Meaning::PLAIN,
        Kind::Dim => types::Meaning::DIM,
        Kind::Strong => types::Meaning::STRONG,
        Kind::Heading => types::Meaning::HEADING,
        Kind::Warning => types::Meaning::WARNING,
        Kind::Error => types::Meaning::ERROR,
        Kind::Command => types::Meaning::COMMAND,
        Kind::Path => types::Meaning::PATH,
        Kind::Object => types::Meaning::OBJECT,
    }
}

fn copy(text: &str) -> Result<String, NoMemory> {
    let mut to = String::new();
    to.try_reserve_exact(text.len())?;
    to.push_str(text);
    Ok(to)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aspis_words::screen::Span;

    /// However long a line is, no octet of it is lost, and each part is one that
    /// dm takes.
    #[test]
    fn a_long_line_is_cut_where_a_character_ends() {
        let max = pad::consts::MAX_TEXT as usize;
        for front in [0, 1, max - 2, max - 1, max, max + 1, 3 * max] {
            let span = |text: String, names: Option<String>| Span {
                text,
                kind: Kind::Path,
                names,
            };
            let line = [
                span("a".repeat(front), Some("n".repeat(9))),
                span("\u{20ac}".repeat(3_000), Some("m".repeat(2_000))),
                span(String::new(), None),
            ];
            let all = Flat::of(&line.to_vec()).unwrap();
            let text: Vec<u8> = all.iter().flat_map(|f| f.text.clone()).collect();
            let whole = line[0].text.clone() + &line[1].text;
            assert_eq!(text, whole.as_bytes(), "{front}");
            for flat in &all {
                assert!(flat.text.len() <= max && flat.octets() <= ENTRIES);
                assert!(str::from_utf8(&flat.text).is_ok());
                let sum = |of: fn(&types::Span) -> u32| flat.spans.iter().map(of).sum::<u32>();
                assert_eq!(sum(|s| s.octets) as usize, flat.text.len());
                assert_eq!(sum(|s| s.names) as usize, flat.names.len());
            }
            let names: Vec<u8> = all.iter().flat_map(|f| f.names.clone()).collect();
            assert_eq!(names, [b'n'; 9], "a name that is too long names nothing");
        }
    }

    #[test]
    fn many_parts_go_into_the_next_line() {
        let part = Span {
            text: "x".into(),
            kind: Kind::Plain,
            names: Some("y".repeat(100)),
        };
        let all = Flat::of(&alloc::vec![part; 130]).unwrap();
        let counts: Vec<_> = all.iter().map(|f| (f.spans.len(), f.names.len())).collect();
        assert_eq!(counts, [(40, 4_000), (40, 4_000), (40, 4_000), (10, 1_000)]);
    }
}
