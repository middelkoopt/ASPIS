// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads `crates/commands/tests/typed.txt` as somebody who types into a pad
//! does. It needs no `std`: the program `test-dm` includes this same file.
//!
//! In a pad the calls that count for a `! call` and a `! stop` are the
//! command's own, and not the shell's to dm.

use super::alloc::vec::Vec;
use core::{iter::Peekable, str::Lines};

pub const TYPED: &str = include_str!("../../../commands/tests/typed.txt");

#[derive(Debug)]
pub enum Step {
    /// A node that has just started, with this name.
    Node(&'static str),
    /// Something about it, from here on.
    Arrange(&'static str),
    /// Something that goes wrong with the next line's calls.
    Spoil(Spoil),
    Line(Typed),
}

/// One of a command's calls goes wrong.
#[derive(Clone, Copy, Debug)]
pub struct Spoil {
    /// After so many more.
    pub after: usize,
    pub how: How,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// The server does what it does, and no answer comes in time.
    Unanswered,
    /// The server ends once it has done it.
    Ends,
    /// The answer comes, and can't be read.
    Unreadable,
    /// The person stops the line. The server has done it by then.
    Stop,
    /// The person stops the line before the server hears of the call.
    StopBefore,
}

impl Spoil {
    /// `call 3 ends`, or `stop 3`, for a line that shows times or doesn't.
    fn parse(what: &str, shows_times: bool) -> Option<Self> {
        let mut words = what.split(' ');
        let is = words.next()?;
        let call: usize = words.next()?.parse().ok()?;
        let how = match (is, words.next()) {
            ("stop", None) if call == 1 => How::StopBefore,
            ("stop", None) => How::Stop,
            ("call", Some("unanswered")) => How::Unanswered,
            ("call", Some("ends")) => How::Ends,
            ("call", Some("unreadable")) => How::Unreadable,
            _ => return None,
        };
        // The file's first call is the command's bind. For a pad's commands dm
        // binds, and has done so by their first call.
        let mut after = call.saturating_sub(2);
        // Before the first time that it shows, the shell asks what day it is, and
        // closes that session.
        if after > 0 && shows_times {
            after += 2;
        }
        Some(Spoil { after, how })
    }
}

/// A line that is typed.
#[derive(Debug)]
pub struct Typed {
    /// Its number in the file.
    pub number: usize,
    pub text: &'static str,
    /// What the person types when the line asks, one after the other.
    pub answers: Vec<&'static str>,
    /// What the pad shows then, as the file has it ([`escaped`]).
    pub shows: Vec<&'static str>,
}

impl Typed {
    /// How many of the lines are there before a person stops it, if one does.
    #[allow(dead_code, reason = "not every program stops one")]
    pub fn before_stop(&self) -> usize {
        let ends = |line: &&&str| line.starts_with("? (");
        self.shows.len() - self.shows.iter().rev().take_while(ends).count()
    }
}

pub struct Script {
    lines: Peekable<core::iter::Enumerate<Lines<'static>>>,
}

impl Script {
    pub fn new() -> Self {
        Script {
            lines: TYPED.lines().enumerate().peekable(),
        }
    }

    /// The next line, if it begins so, without that.
    fn next_with(&mut self, begins: &str) -> Option<&'static str> {
        let (_, line) = self.lines.peek()?;
        let rest = line.strip_prefix(begins)?;
        self.lines.next();
        Some(rest)
    }
}

impl Iterator for Script {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        loop {
            let (n, line) = self.lines.next()?;
            if let Some(name) = line.strip_prefix("== ") {
                return Some(Step::Node(name));
            }
            if let Some(what) = line.strip_prefix("! ") {
                let of_next = self.lines.clone().skip(1).map(|(_, line)| line);
                let mut shown = of_next.take_while(|line| line.starts_with("  "));
                let shows_times = shown.any(|line| line.split(' ').any(is_time));
                return Some(match Spoil::parse(what, shows_times) {
                    Some(spoil) => Step::Spoil(spoil),
                    None => Step::Arrange(what),
                });
            }
            let Some(text) = line.strip_prefix("$ ") else {
                continue;
            };
            let mut typed = Typed {
                number: n + 1,
                text,
                answers: Vec::new(),
                shows: Vec::new(),
            };
            while let Some(answer) = self.next_with("< ") {
                typed.answers.push(answer);
            }
            while let Some(shown) = self.next_with("  ") {
                typed.shows.push(shown);
            }
            // A person who says nothing presses Enter all the same.
            let asks = typed.shows.first().is_some_and(|line| line.ends_with('?'));
            if asks && typed.answers.is_empty() {
                typed.answers.push("");
            }
            return Some(Step::Line(typed));
        }
    }
}

/// `14:01:41`.
fn is_time(word: &str) -> bool {
    word.len() == 8 && word.split(':').filter(|n| n.parse::<u8>().is_ok()).count() == 3
}

/// Whether the pad shows this line of the file. What can't be seen in a file is
/// written there as Rust does.
pub fn is_shown(line: &str, shown: &str) -> bool {
    let mut line = line.chars();
    for c in shown.chars() {
        let hidden =
            c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}');
        let same = if hidden {
            let mut escape = c.escape_unicode();
            escape.all(|e| line.next() == Some(e))
        } else {
            line.next() == Some(c)
        };
        if !same {
            return false;
        }
    }
    line.next().is_none()
}
