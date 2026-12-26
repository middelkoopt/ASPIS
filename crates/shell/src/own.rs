// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands that are about the shell itself: `wd`, `help`, `stcode` and
//! `lo`. They stay here once the others are programs.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::fmt::{self, Write as _};

use aspis_commands::{
    path,
    run::{Halt, Run, Told, said},
    sentences::MISTAKE,
    world::World,
};
use aspis_session::Kernel;
use aspis_words::{
    NoMemory,
    check::{Asked, Value},
    ending::{Ending, Reason},
    help::{self, Key},
    screen::{Kind, Line, Span, shown},
    shell::SHELL,
    table::Kind as Takes,
    when::Moment,
    written::word,
};

use crate::{
    hands::Hands,
    limits::{TEXT, UNKNOWN},
};

/// What the shell remembers of a login, or of its own run if that was shorter.
#[derive(Default)]
pub struct Memory {
    /// The working directory, if somebody set one. Else it is `/`.
    pub directory: Vec<u8>,
    /// The last error.
    last: Option<Error>,
    /// What ended `??`, the newest last.
    unknown: VecDeque<Error>,
    /// How many more there were before those.
    older: u64,
}

/// An error, for `stcode`.
#[derive(Clone)]
enum Error {
    /// A line had a fault. **Nothing of it is kept:** it may have been a
    /// passphrase.
    Line { at: u64 },
    Command {
        /// The command with the names that it worked on.
        text: String,
        ending: Ending,
        request: Option<[u8; 16]>,
        at: u64,
    },
}

/// Where a person starts.
const START: &[u8] = b"/";

const NOTHING_YET: &str = "Nothing has failed since this shell began.";
const NO_UNKNOWN: &str = "Every change since this shell began has an answer.";
const A_LINE: &str = "A line couldn't be read, so nothing of it ran. The shell keeps no such line.";

impl Memory {
    pub fn directory(&self) -> &[u8] {
        if self.directory.is_empty() {
            START
        } else {
            &self.directory
        }
    }

    /// A line had a fault at this count.
    pub fn faulty(&mut self, at: u64) {
        self.last = Some(Error::Line { at });
    }

    /// How the commands of a line ended. The first that failed is the last
    /// error, since the others follow from it.
    pub fn ended(&mut self, line: &[Asked], each: &[Told], at: u64) {
        let mut is_first = true;
        for (asked, told) in line.iter().zip(each) {
            if !told.ending.severity.is_told() {
                continue;
            }
            let error = Error::Command {
                // Without memory it lacks its names.
                text: named(asked).unwrap_or_default(),
                ending: told.ending,
                request: told.request,
                at,
            };
            if told.ending.is_unknown() {
                if self.unknown.len() >= UNKNOWN {
                    self.unknown.pop_front();
                    self.older += 1;
                }
                self.unknown.push_back(error.clone());
            }
            if core::mem::take(&mut is_first) {
                self.last = Some(error);
            }
        }
    }
}

/// A command with the names that it works on, as they can be typed. Other words
/// of it aren't kept.
fn named(asked: &Asked) -> Result<String, NoMemory> {
    let mut text = String::new();
    add(&mut text, format_args!("{}", asked.command.name))?;
    let each = &asked.command.arguments.each;
    for (n, value) in asked.arguments.iter().enumerate() {
        let kind = each.get(n).or(each.last()).map(|argument| argument.kind);
        let is_name = matches!(kind, Some(Takes::Path | Takes::Target | Takes::Entry));
        if let (true, Value::Octets(name)) = (is_name, value) {
            add(&mut text, format_args!(" {}", word(name)?))?;
        }
    }
    text.truncate(text.floor_char_boundary(TEXT));
    Ok(text)
}

fn add(to: &mut String, text: fmt::Arguments<'_>) -> Result<(), NoMemory> {
    struct To<'t>(&'t mut String);
    impl fmt::Write for To<'_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.try_reserve(text.len()).map_err(|_| fmt::Error)?;
            self.0.push_str(text);
            Ok(())
        }
    }
    To(to).write_fmt(text).map_err(|_| NoMemory)
}

/// Runs a command of the shell's own. None if it has none of this name. `keys`
/// are the function keys, which dm's table has.
pub fn call<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &mut Memory,
    keys: &[Key<'_>],
) -> Option<Result<(), Halt>> {
    Some(match run.asked().command.name {
        "wd" => wd(run, memory),
        "help" => topic(run, keys),
        "stcode" => stcode(run, memory),
        "lo" => lo(run),
        _ => return None,
    })
}

fn wd<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &mut Memory,
) -> Result<(), Halt> {
    if let Some(typed) = run.argument(0) {
        let directory = path::directory(run, typed)?;
        // Of a line that was stopped at the close of its session, the pad says
        // so. Then it has done nothing.
        run.step()?;
        memory.directory = directory;
        run.did();
        return Ok(());
    }
    run.did_to(run.setting().directory)
}

fn topic<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    keys: &[Key<'_>],
) -> Result<(), Halt> {
    let lines = match run.argument(0) {
        None => help::list(&SHELL),
        Some(b"keys") => help::keys(keys.iter().copied()),
        Some(b"pipes") => help::pipes(),
        Some(name) => {
            let mut commands = SHELL.commands.iter();
            let command = commands.find(|command| command.name.as_bytes() == name);
            help::help(command.ok_or(said(MISTAKE))?)
        }
    };
    run.shows(lines)
}

fn lo<'a, K: Kernel + 'a>(run: &mut Run<'_, 'a, K, Hands<'a, K>>) -> Result<(), Halt> {
    let opts = run.sends(&[])?;
    match run.world().log_out(&opts) {
        Ok(()) => {
            run.did();
            Ok(())
        }
        Err(failure) => Err(run.failure(failure)),
    }
}

/// When it was: the date now, less the time since. The node's own count goes on
/// evenly, so nothing has to be asked when an error happens.
struct When {
    now: Option<Moment>,
    count: u64,
    hz: u64,
}

impl When {
    fn of(&self, at: u64) -> Result<String, NoMemory> {
        let seconds = self.count.saturating_sub(at) / self.hz.max(1);
        let since = i64::try_from(seconds).unwrap_or(i64::MAX);
        let then = self
            .now
            .and_then(|now| Moment::from_seconds(now.seconds().saturating_sub(since)));
        let mut text = String::new();
        match then {
            Some(then) => add(&mut text, format_args!("{} {} UTC", then.date, then.time))?,
            None => add(&mut text, format_args!("{seconds} s ago"))?,
        }
        Ok(text)
    }
}

fn stcode<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &Memory,
) -> Result<(), Halt> {
    let lists = run.asked().has("u");
    let is_empty = if lists {
        memory.unknown.is_empty()
    } else {
        memory.last.is_none()
    };
    // Without an error there is no need for a date.
    let when = When {
        now: if is_empty { None } else { run.date() },
        count: run.world().kernel().now(),
        hz: run.world().caller().timing.hz,
    };
    run.step()?;
    run.shows(if lists {
        unknown(memory, &when)
    } else {
        last(memory, &when)
    })
}

fn last(memory: &Memory, when: &When) -> Result<Vec<Line>, NoMemory> {
    let mut lines = Vec::new();
    let (text, ending, request, at) = match &memory.last {
        None => return sentence(NOTHING_YET),
        Some(Error::Line { at }) => {
            let mut lines = sentence(A_LINE)?;
            field(&mut lines, "time", &when.of(*at)?, Kind::Plain)?;
            return Ok(lines);
        }
        Some(Error::Command {
            text,
            ending,
            request,
            at,
        }) => (text, ending, request, at),
    };
    field(&mut lines, "command", text, Kind::Command)?;
    field(&mut lines, "ended", ending.severity.word(), Kind::Plain)?;
    match ending.reason {
        Some(Reason::Error(key)) => match help::error(&key) {
            Some(error) => {
                let mut name = String::new();
                add(
                    &mut name,
                    format_args!("{}.{}", error.interface, error.name),
                )?;
                field(&mut lines, "error", &name, Kind::Plain)?;
                field(
                    &mut lines,
                    "says",
                    &shown(error.says.as_bytes())?,
                    Kind::Plain,
                )?;
            }
            None => {
                let mut name = String::from("0x");
                for octet in key.interface {
                    add(&mut name, format_args!("{octet:02x}"))?;
                }
                add(&mut name, format_args!("/{}, code {}", key.major, key.code))?;
                field(&mut lines, "error", &name, Kind::Plain)?;
            }
        },
        Some(Reason::Said(says)) => field(&mut lines, "says", says, Kind::Plain)?,
        None => {}
    }
    if ending.is_unknown() {
        field(&mut lines, "changed", "nobody knows", Kind::Error)?;
    }
    if let Some(id) = request {
        let mut text = String::new();
        for octet in id {
            add(&mut text, format_args!("{octet:02x}"))?;
        }
        field(&mut lines, "request", &text, Kind::Plain)?;
    }
    field(&mut lines, "time", &when.of(*at)?, Kind::Plain)?;
    Ok(lines)
}

fn unknown(memory: &Memory, when: &When) -> Result<Vec<Line>, NoMemory> {
    if memory.unknown.is_empty() {
        return sentence(NO_UNKNOWN);
    }
    let mut lines = Vec::new();
    lines.try_reserve_exact(memory.unknown.len() + 1)?;
    if memory.older > 0 {
        let mut text = String::new();
        add(
            &mut text,
            format_args!("{} older ones are gone", memory.older),
        )?;
        lines.push(one(text, Kind::Dim)?);
    }
    for error in &memory.unknown {
        if let Error::Command { text, at, .. } = error {
            let mut time = when.of(*at)?;
            add(&mut time, format_args!("   "))?;
            let mut line = one(time, Kind::Plain)?;
            line.try_reserve(1)?;
            line.push(command(text)?);
            lines.push(line);
        }
    }
    Ok(lines)
}

/// A command that can be chosen and typed again.
fn command(text: &str) -> Result<Span, NoMemory> {
    Ok(Span {
        text: copy(text)?,
        kind: Kind::Command,
        names: Some(copy(text)?),
    })
}

/// The width of a field's name with what is behind it.
const NAME: usize = 10;

fn field(to: &mut Vec<Line>, name: &str, text: &str, kind: Kind) -> Result<(), NoMemory> {
    let mut padded = String::new();
    add(&mut padded, format_args!("{name:NAME$}"))?;
    let mut line = one(padded, Kind::Dim)?;
    line.try_reserve(1)?;
    line.push(match kind {
        Kind::Command => command(text)?,
        _ => Span::new(copy(text)?, kind),
    });
    to.try_reserve(1)?;
    to.push(line);
    Ok(())
}

fn sentence(text: &str) -> Result<Vec<Line>, NoMemory> {
    let mut lines = Vec::new();
    lines.try_reserve(1)?;
    lines.push(one(copy(text)?, Kind::Plain)?);
    Ok(lines)
}

fn one(text: String, kind: Kind) -> Result<Line, NoMemory> {
    let mut line = Vec::new();
    line.try_reserve(2)?;
    line.push(Span::new(text, kind));
    Ok(line)
}

fn copy(text: &str) -> Result<String, NoMemory> {
    let mut to = String::new();
    to.try_reserve_exact(text.len())?;
    to.push_str(text);
    Ok(to)
}
