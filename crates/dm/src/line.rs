// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's line at the bottom of the screen, where its commands are typed, and
//! what dm says beside it.
//!
//! It is an input line like a pad's, so all that a person can do there works
//! here too: earlier lines, marking, copying, undoing. There is no transcript to
//! go to. What was typed goes when the person leaves the line, and all of it
//! at the logout.

use alloc::{string::String, vec::Vec};

use aspis_pad::{
    NoMemory, Refused,
    copied::Copied,
    edit::Reach,
    limits as text,
    pad::{Done, Pad},
    rows::{Layout, rows},
    taste::{self, ALT, Action, CONTROL, META},
    view::{Size, Wraps},
    wiped::Wiped,
};
use aspis_words::{
    complete::{Put, put_known, under},
    limits::LINE,
};
use zeroize::Zeroizing;

use crate::{
    commands::TABLE,
    typed::{self, Key},
};

/// What stands before the text.
const PROMPT: &str = "Command: ";

/// Why something that a person did in a pad or on this line wasn't done.
pub fn refused(why: Refused) -> &'static str {
    match why {
        Refused::NoMemory => crate::commands::NO_MEMORY,
        Refused::TooLong => "That is too long.",
        Refused::TooManyWait => "Too many lines wait for the program.",
        Refused::OnlyRead => "This text can only be read.",
        Refused::NotWhole => "The beginning of this line is gone.",
        Refused::MarkLost => "The program has changed what was marked. Mark it again.",
        Refused::IsPattern => "That sign is kept for patterns.",
    }
}

/// What a key on the line leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leads {
    /// The line goes on.
    On,
    /// The person leaves it without a command.
    Away,
    /// [`Line::take`] has something to do.
    ToWork,
}

/// See the [module](self).
pub struct Line {
    pad: Pad,
    said: Wiped,
}

impl Line {
    pub fn new(columns: usize) -> Result<Self, NoMemory> {
        // Its transcript only takes in what was entered, and nobody sees it.
        let transcript = text::Transcript {
            octets: 0,
            lines: 1,
        };
        let input = text::Input {
            text: 4 * LINE,
            waiting: 16,
            waiting_octets: 4 * LINE,
            earlier: 32,
            earlier_octets: 4 * LINE,
            undo: 32,
            undo_octets: 8 * LINE,
        };
        let wraps = Wraps {
            transcript: false,
            input: false,
        };
        let size = Size { columns, rows: 1 };
        let mut pad = Pad::new(transcript, Some(input), size, wraps)?;
        // It is short enough, so all that can fail is the memory.
        pad.set_prompt(PROMPT.as_bytes()).map_err(|_| NoMemory)?;
        Ok(Self {
            pad,
            said: Wiped::new(),
        })
    }

    /// The text that is typed, for the picture.
    pub fn pad(&self) -> &Pad {
        &self.pad
    }

    pub fn resize(&mut self, columns: usize) {
        self.pad.resize(Size { columns, rows: 1 });
    }

    /// dm says this beside the line, in the place of what it said before.
    pub fn message(&mut self, what: &str) {
        // Without memory it says nothing new, and not something else.
        self.said = Wiped::of(what).unwrap_or_default();
    }

    pub fn said(&self) -> &str {
        &self.said
    }

    /// A key that is typed into the line.
    pub fn key(&mut self, key: &Key, copied: &mut Copied) -> Result<Leads, Refused> {
        if key.action == typed::Action::Up {
            return Ok(Leads::On);
        }
        let Some(action) = taste::action(key.usage, key.modifiers) else {
            // With these held a key is a command that there isn't.
            let is_text = key.modifiers & (CONTROL | META) == 0 || key.modifiers & ALT != 0;
            if is_text && !key.text().is_empty() {
                self.pad.type_text(key.text())?;
            }
            return Ok(Leads::On);
        };
        match action {
            Action::Enter
            | Action::Go(_)
            | Action::Up
            | Action::Down
            | Action::Remove(_)
            | Action::Mark
            | Action::Copy
            | Action::Cut
            | Action::Paste
            | Action::Undo
            | Action::Cancel
            | Action::Back
            | Action::Complete => self.act(action, copied),
            // There is nothing to scroll, to look through or to stop.
            _ => Ok(Leads::On),
        }
    }

    /// The same for what a command does with text.
    pub fn act(&mut self, action: Action, copied: &mut Copied) -> Result<Leads, Refused> {
        Ok(match self.pad.act(action, copied)? {
            Done::Entered => Leads::ToWork,
            Done::Complete => {
                self.complete()?;
                Leads::On
            }
            // Without a mark, Escape has nothing to do here.
            Done::Nothing if action == Action::Back => Leads::Away,
            _ => Leads::On,
        })
    }

    /// The next line that was entered.
    pub fn take(&mut self) -> Option<Wiped> {
        self.pad.read()
    }

    /// What is typed there goes. The person has left the line.
    pub fn leave(&mut self) {
        while self
            .pad
            .input()
            .is_some_and(|i| !i.edit().text().is_empty())
        {
            // What is removed isn't copied: it would take the place of
            // something that the person did copy.
            let gone = self
                .pad
                .act(Action::Remove(Reach::Line), &mut Copied::new());
            if gone != Ok(Done::Changed) {
                break;
            }
        }
    }

    /// Completes the word before the cursor, and shows the choices if there are
    /// several.
    fn complete(&mut self) -> Result<(), Refused> {
        let Some(edit) = self.pad.input().map(|i| i.edit()) else {
            return Ok(());
        };
        let line = edit.text();
        let put = match under(line, edit.cursor(), &TABLE) {
            Ok(Some(under)) => put_known(line, &under),
            Ok(None) => return Ok(()),
            Err(no) => Err(no),
        };
        let Put {
            change,
            shown,
            more,
        } = put.map_err(|_| Refused::NoMemory)?;
        if let Some(change) = change {
            self.pad.complete(change.at, &change.text, change.cursor)?;
        }
        if !shown.is_empty() {
            let mut all = String::new();
            for name in &shown {
                all += name;
                all += "  ";
            }
            if more > 0 {
                all += "…";
            }
            self.message(all.trim_end());
        }
        Ok(())
    }
}

/// What dm says, in rows of so many columns, at most `most`. If there are more,
/// the last one ends with a mark.
pub fn said_in_rows(said: &str, columns: usize, most: usize) -> Vec<Zeroizing<String>> {
    let layout = Layout::new(columns, 0, true);
    let mut all: Vec<Zeroizing<String>> = Vec::new();
    for row in rows(said, layout) {
        if all.len() == most {
            if let Some(last) = all.last_mut() {
                while last.chars().count() + 1 > columns {
                    last.pop();
                }
                last.push('…');
            }
            break;
        }
        // With room for the mark, so that it never moves.
        let mut text = String::with_capacity(row.text.len() + '…'.len_utf8());
        text.push_str(said.get(row.text).unwrap_or(""));
        all.push(text.into());
    }
    all
}
