// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The function keys: [`TABLE`] is the one place that says what each does.
//!
//! **Each key is a command of dm's,** as on Apollo, so whatever a key does can
//! be typed too. `kd` changes one until the logout.
//!
//! - Which keys are the system's says [`aspis_input::system::KEYS`]. [`chords`]
//!   makes from it what Display SVG is to keep for dm.
//! - **Only Shift is looked at.** Whatever else is held changes nothing, so a
//!   modifier that is stuck does no harm.
//! - F12 is the attention key. It isn't in the table, `kd` can't change it, and
//!   dm hears of it another way.
//! - **A key that is held does its command once.** What it repeats counts for
//!   nothing.

use alloc::vec::Vec;

use aspis_input::{
    system::{KEYS, Means},
    usage::{Usage, keys as usages},
};
use aspis_pad::{NoMemory, taste::SHIFT, wiped::Wiped};
use aspis_words::help::Key as Shown;

/// One key, and its commands alone and with Shift. An empty one is free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: Usage,
    /// As it stands on the keyboard. `kd` calls it so in small letters, with an
    /// `s` behind for Shift.
    pub name: &'static str,
    pub alone: &'static str,
    pub shifted: &'static str,
}

const fn row(key: Usage, name: &'static str, alone: &'static str, shifted: &'static str) -> Row {
    Row {
        key,
        name,
        alone,
        shifted,
    }
}

/// How many function keys are dm's.
pub const COUNT: usize = 23;

/// What each key does. The pairs of F1, F4, F6, F7, F9 and F10 are Apollo's
/// (dm's plan, 4.7).
pub const TABLE: [Row; COUNT] = [
    row(usages::F1, "F1", "tdm", "cp"),
    row(usages::F2, "F2", "tn", "tlw"),
    row(usages::F3, "F3", "wp", "wi"),
    row(usages::F4, "F4", "wge", "wme"),
    row(usages::F5, "F5", "dr", ""),
    row(usages::F6, "F6", "xc", "xd"),
    row(usages::F7, "F7", "xp", "undo"),
    row(usages::F8, "F8", "ag", "dq"),
    row(usages::F9, "F9", "wh", "help"),
    row(usages::F10, "F10", "wc", "wc -q"),
    row(usages::F11, "F11", "wfull", ""),
    row(usages::F13, "F13", "", ""),
    row(usages::F14, "F14", "", ""),
    row(usages::F15, "F15", "", ""),
    row(usages::F16, "F16", "", ""),
    row(usages::F17, "F17", "", ""),
    row(usages::F18, "F18", "", ""),
    row(usages::F19, "F19", "", ""),
    row(usages::F20, "F20", "", ""),
    row(usages::F21, "F21", "", ""),
    row(usages::F22, "F22", "", ""),
    row(usages::F23, "F23", "", ""),
    row(usages::F24, "F24", "", ""),
];

/// A key as `aspis.surface/1` and `aspis.screen/1` number it.
pub const fn number(key: Usage) -> u32 {
    (key.page() as u32) << 16 | key.id() as u32
}

/// The keys that Display SVG is to give to dm and to no surface, whatever is
/// held beside them.
pub fn chords() -> impl Iterator<Item = u32> {
    KEYS.iter()
        .filter(|row| row.means == Means::Dm)
        .flat_map(|row| (row.first.id()..=row.last.id()).map(|id| Usage::new(row.first.page(), id)))
        .map(number)
}

/// One of the two commands of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Which {
    /// The key's place in [`TABLE`].
    key: usize,
    shifted: bool,
}

impl Which {
    /// The one with this name, such as `f1` or `f1s`.
    pub fn named(name: &str) -> Option<Self> {
        let find = |name: &str| {
            let is = |row: &Row| row.name.eq_ignore_ascii_case(name);
            TABLE.iter().position(is)
        };
        match find(name) {
            Some(key) => Some(Which {
                key,
                shifted: false,
            }),
            None => Some(Which {
                key: find(name.strip_suffix(['s', 'S'])?)?,
                shifted: true,
            }),
        }
    }

    fn of(key: u32, modifiers: u8) -> Option<Self> {
        Some(Which {
            key: TABLE.iter().position(|row| number(row.key) == key)?,
            shifted: modifiers & SHIFT != 0,
        })
    }

    /// Whether it is the way to dm's line, without which nobody could change
    /// anything back.
    pub fn is_to_line(self) -> bool {
        self.key == 0 && !self.shifted
    }
}

/// Whether this names the attention key, alone or with Shift.
pub fn is_attention(name: &str) -> bool {
    ["f12", "f12s"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// The keys of a login: the table, with what `kd` changed, and which of them are
/// held.
#[derive(Debug, Default)]
pub struct Keys {
    /// At most one for each of a key's two commands.
    changed: Vec<(Which, Wiped)>,
    /// One bit for each key.
    held: u32,
}

impl Keys {
    pub fn new() -> Self {
        Self::default()
    }

    /// What a key's command is now.
    pub fn command(&self, which: Which) -> &str {
        let mut changed = self.changed.iter();
        if let Some((_, command)) = changed.find(|(other, _)| *other == which) {
            return command;
        }
        TABLE.get(which.key).map_or("", |row| {
            if which.shifted {
                row.shifted
            } else {
                row.alone
            }
        })
    }

    /// Changes it until the logout. Whoever calls has looked at the command and
    /// at [`Which::is_to_line`].
    pub fn change(&mut self, which: Which, command: &str) -> Result<(), NoMemory> {
        let command = Wiped::of(command)?;
        self.changed.try_reserve(1)?;
        self.changed.retain(|(other, _)| *other != which);
        self.changed.push((which, command));
        Ok(())
    }

    /// A key of dm's is down. Its command comes only when it went down, and not
    /// while it is held.
    pub fn down(&mut self, key: u32, modifiers: u8) -> Option<&str> {
        let which = Which::of(key, modifiers)?;
        let bit = 1 << which.key;
        let is_first = self.held & bit == 0;
        self.held |= bit;
        is_first.then(|| self.command(which))
    }

    pub fn up(&mut self, key: u32) {
        if let Some(which) = Which::of(key, 0) {
            self.held &= !(1 << which.key);
        }
    }

    /// Nobody knows any more which keys are held, so none is.
    pub fn forget(&mut self) {
        self.held = 0;
    }

    /// The login is over: the table is as it was.
    pub fn log_out(&mut self) {
        self.changed.clear();
        self.forget();
    }

    /// All keys that do something, for `help keys` and `kd`.
    pub fn rows(&self) -> impl Iterator<Item = Shown<'_>> {
        let which = |key, shifted| Which { key, shifted };
        TABLE
            .iter()
            .enumerate()
            .map(move |(key, row)| Shown {
                name: row.name,
                alone: self.command(which(key, false)),
                shifted: self.command(which(key, true)),
            })
            .filter(|row| !(row.alone.is_empty() && row.shifted.is_empty()))
    }
}

const _: () = assert!(COUNT <= u32::BITS as usize);
