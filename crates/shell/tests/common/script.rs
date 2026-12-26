// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads `crates/commands/tests/typed.txt` as somebody who types into a pad
//! does. It needs no `std`: the program `test-dm` includes this same file.
//!
//! What only a test that sits inside the caller can arrange isn't for a pad:
//! that one call has no answer, or that somebody stops the line just before it.
//! So what follows a `! call` or a `! stop` is left out, up to the next node.

use super::alloc::vec::Vec;
use core::{iter::Peekable, str::Lines};

pub const TYPED: &str = include_str!("../../../commands/tests/typed.txt");

#[derive(Debug)]
pub enum Step {
    /// A node that has just started, with this name.
    Node(&'static str),
    /// Something about it, from here on.
    Arrange(&'static str),
    Line(Typed),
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
    skips: bool,
    /// Lines that were left out (module docs).
    pub left_out: usize,
}

impl Script {
    pub fn new() -> Self {
        Script {
            lines: TYPED.lines().enumerate().peekable(),
            skips: false,
            left_out: 0,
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
                self.skips = false;
                return Some(Step::Node(name));
            }
            if let Some(what) = line.strip_prefix("! ") {
                self.skips |= what.starts_with("call ") || what.starts_with("stop ");
                if !self.skips {
                    return Some(Step::Arrange(what));
                }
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
            if !self.skips {
                return Some(Step::Line(typed));
            }
            self.left_out += 1;
        }
    }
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
