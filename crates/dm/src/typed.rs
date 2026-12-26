// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Keys that go to a program, in the mode in which it takes them itself.
//!
//! A key may be a letter of a passphrase that somebody types into the wrong
//! window. So each is overwritten as soon as the program has it, all of them
//! are in one block that never moves, and no `Debug` shows one.

use alloc::collections::VecDeque;
use core::fmt;

use aspis_pad::NoMemory;
use zeroize::Zeroize;

use crate::limits::{KEY_TEXT, KEYS_AT_ONCE, KEYS_WAIT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Down,
    Up,
    /// It is still down.
    Repeat,
}

/// A key of the keyboard, as Display SVG tells of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The page of the USB HID Usage Tables in the upper 16 bits, the usage in
    /// the lower.
    pub usage: u32,
    pub action: Action,
    /// What is held beside it, as `aspis.surface/1` numbers it.
    pub modifiers: u8,
    text: [u8; KEY_TEXT],
    long: u8,
}

impl Key {
    const NONE: Key = Key {
        usage: 0,
        action: Action::Up,
        modifiers: 0,
        text: [0; KEY_TEXT],
        long: 0,
    };

    /// None if the text is longer than [`KEY_TEXT`].
    pub fn new(usage: u32, action: Action, modifiers: u8, text: &str) -> Option<Key> {
        let mut key = Key {
            usage,
            action,
            modifiers,
            ..Key::NONE
        };
        key.text
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        key.long = text.len() as u8;
        Some(key)
    }

    /// What it types.
    pub fn text(&self) -> &str {
        let octets = self.text.get(..self.long.into()).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }

    fn wipe(&mut self) {
        self.usage.zeroize();
        self.modifiers.zeroize();
        self.text.zeroize();
        self.long.zeroize();
        self.action = Action::Up;
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

/// What a program hears of the keyboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Typed {
    Key(Key),
    /// No key is held any more, or none that the program can count on, if keys
    /// were `lost`.
    AllUp {
        lost: bool,
    },
}

/// `after` names neither the last keys that were given nor those before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WrongNumber {
    pub last: u64,
}

/// The keys that wait for a program, and those that it was given last.
pub(crate) struct Keys {
    wait: VecDeque<Typed>,
    /// How many the program has said that it has.
    had: u64,
    /// How many of the first ones were given since.
    given: usize,
    /// Keys were lost, and the program doesn't know yet. No more come until it
    /// has taken what waits.
    lost: bool,
    /// Whether a key was told since all were up.
    held: bool,
}

impl Keys {
    pub(crate) fn new() -> Result<Self, NoMemory> {
        let mut wait = VecDeque::new();
        // One more, for the news that keys were lost.
        wait.try_reserve_exact(KEYS_WAIT + 1)?;
        Ok(Keys {
            wait,
            had: 0,
            given: 0,
            lost: false,
            held: false,
        })
    }

    pub(crate) fn memory(&self) -> usize {
        self.wait.capacity() * size_of::<Typed>()
    }

    pub(crate) fn key(&mut self, key: &Key) {
        if self.lost || self.wait.len() >= KEYS_WAIT {
            self.lost = true;
            return;
        }
        // Copied to its place, so that nothing of it stays on the way.
        self.wait.push_back(Typed::Key(Key::NONE));
        if let Some(Typed::Key(to)) = self.wait.back_mut() {
            to.usage = key.usage;
            to.action = key.action;
            to.modifiers = key.modifiers;
            to.text.copy_from_slice(&key.text);
            to.long = key.long;
        }
        self.held = true;
    }

    /// The program has no key any more. If it was told of none, there is
    /// nothing to say.
    pub(crate) fn all_up(&mut self) -> bool {
        if !self.held {
            return false;
        }
        self.held = false;
        if self.lost || self.wait.len() >= KEYS_WAIT {
            self.lost = true;
        } else {
            self.wait.push_back(Typed::AllUp { lost: false });
        }
        true
    }

    /// The next ones after the first `after`, and how many the program has with
    /// them. Asked again, it is the same again.
    pub(crate) fn next(
        &mut self,
        after: u64,
    ) -> Result<(u64, impl Iterator<Item = &Typed>), WrongNumber> {
        let last = self.had + self.given as u64;
        if after == last {
            self.take();
        } else if after != self.had {
            return Err(WrongNumber { last });
        }
        if self.given == 0 {
            self.given = self.wait.len().min(KEYS_AT_ONCE);
        }
        let number = self.had + self.given as u64;
        Ok((number, self.wait.iter().take(self.given)))
    }

    /// The program has what it was given.
    fn take(&mut self) {
        self.wipe(self.given);
        if self.wait.is_empty() && self.lost {
            self.lost = false;
            self.held = false;
            self.wait.push_back(Typed::AllUp { lost: true });
        }
    }

    fn wipe(&mut self, first: usize) {
        for typed in self.wait.iter_mut().take(first) {
            if let Typed::Key(key) = typed {
                key.wipe();
            }
        }
        self.wait.drain(..first.min(self.wait.len()));
        self.had += self.given as u64;
        self.given = 0;
    }

    /// For the next program, in the same room.
    pub(crate) fn begin(&mut self) {
        self.clear();
        self.had = 0;
    }

    /// The program wants no keys any more. The numbers go on.
    pub(crate) fn clear(&mut self) {
        self.wipe(self.wait.len());
        self.lost = false;
        self.held = false;
    }
}
