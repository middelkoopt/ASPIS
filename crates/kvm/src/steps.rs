// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The register steps that a display driver leaves for a panic
//! (`aspis.kernel.boot_framebuffer`'s `on_panic`): their check, when they are
//! given, and their run, at the very end of the panic path.
//!
//! The kernel knows nothing of the device. A step writes 1, 2 or 4 octets of its
//! registers, or reads one octet until it has a value. All of them lie in at most
//! [`MAX_PAGES`] pages of one device memory object, whose holder could write
//! there anyway, and what the device then reaches is what its IOMMU lets it.
//!
//! **A list is plain data,** at most [`WORDS`] words with nothing that points
//! anywhere, so that the kernel can keep it in atomics and the panic path can read
//! it without a lock.

use crate::{PAGE_SIZE, Status};

/// Most steps. The caller's IPC buffer has room for no more: a count, and three
/// words a step.
pub const MAX_STEPS: usize = 38;
/// Most pages that the steps of a list lie in.
pub const MAX_PAGES: usize = 4;
/// The words of a step in the caller's IPC buffer: `offset`, `value`, `action`.
pub const STEP_WORDS: u64 = 3;
/// How long the reads of one list may wait, all together.
pub const WAIT_MS: u64 = 100;
/// The words of a [`List`].
pub const WORDS: usize = 1 + MAX_PAGES + MAX_STEPS;

/// What a step does. The numbers are the interface's `action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    Write8 = 1,
    Write16 = 2,
    Write32 = 3,
    /// Reads an octet until it is the value.
    Await8 = 4,
}

impl Action {
    const fn of(n: u64) -> Option<Action> {
        match n {
            1 => Some(Action::Write8),
            2 => Some(Action::Write16),
            3 => Some(Action::Write32),
            4 => Some(Action::Await8),
            _ => None,
        }
    }

    /// How many octets it touches. Its offset is a multiple of that.
    const fn octets(self) -> u64 {
        match self {
            Action::Write8 | Action::Await8 => 1,
            Action::Write16 => 2,
            Action::Write32 => 4,
        }
    }
}

/// One step. `at` is where: the place of its page in [`List::pages`] times the
/// page size, and the offset there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub at: u64,
    pub value: u32,
    pub action: Action,
}

/// A checked list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List {
    words: [u64; WORDS],
}

/// Why a run ended before its last step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Late {
    /// The step that waited, from 0.
    pub step: usize,
}

/// The registers, as the panic path reaches them.
pub trait Registers {
    fn write8(&mut self, at: u64, value: u8);
    fn write16(&mut self, at: u64, value: u16);
    fn write32(&mut self, at: u64, value: u32);
    fn read8(&mut self, at: u64) -> u8;
    /// Whether [`WAIT_MS`] have passed since the run began.
    fn late(&mut self) -> bool;
}

const VALUE_SHIFT: u32 = 16;
const ACTION_SHIFT: u32 = 48;

impl List {
    /// Reads `count` steps, whose words `word` gives in their order, for the
    /// device memory of `octets` octets at the physical address `base`, which is a
    /// page's.
    ///
    /// "Invalid argument" for more than [`MAX_STEPS`] steps, an action that isn't
    /// one, a value that the step's octets can't hold, an offset outside of the
    /// memory or not a multiple of the step's octets, and steps in more than
    /// [`MAX_PAGES`] pages.
    pub fn read(
        count: u64,
        word: impl Fn(u64) -> u64,
        base: u64,
        octets: u64,
    ) -> Result<List, Status> {
        const REFUSED: Status = Status::InvalidArgument;
        let mut words = [0; WORDS];
        let [head, rest @ ..] = &mut words;
        let Some((pages, steps)) = rest.split_at_mut_checked(MAX_PAGES) else {
            return Err(REFUSED);
        };
        let steps = usize::try_from(count).ok().and_then(|n| steps.get_mut(..n));
        let mut used = 0;
        for (to, i) in steps.ok_or(REFUSED)?.iter_mut().zip(0..) {
            let [offset, value, action] = [0, 1, 2].map(|w: u64| word(i * STEP_WORDS + w));
            let kind = Action::of(action).ok_or(REFUSED)?;
            let len = kind.octets();
            let end = offset.checked_add(len).ok_or(REFUSED)?;
            if end > octets || offset % len != 0 || value >> (8 * len) != 0 {
                return Err(REFUSED);
            }
            let page = base.checked_add(offset - offset % PAGE_SIZE);
            let page = page.ok_or(REFUSED)?;
            let known = pages.iter().take(used).position(|&p| p == page);
            let place = match known {
                Some(place) => place,
                None => {
                    *pages.get_mut(used).ok_or(REFUSED)? = page;
                    used += 1;
                    used - 1
                }
            };
            let at = place as u64 * PAGE_SIZE + offset % PAGE_SIZE;
            *to = at | value << VALUE_SHIFT | action << ACTION_SHIFT;
        }
        *head = count;
        Ok(List { words })
    }

    /// As it is kept.
    pub const fn words(&self) -> &[u64; WORDS] {
        &self.words
    }

    /// One that was kept, from [`Self::words`].
    pub const fn from_words(words: [u64; WORDS]) -> List {
        List { words }
    }

    /// The pages of its steps, at physical addresses.
    pub fn pages(&self) -> impl Iterator<Item = u64> {
        let steps = self.steps();
        let used = steps.map(|s| s.at / PAGE_SIZE + 1).max().unwrap_or(0);
        self.words.iter().skip(1).take(used as usize).copied()
    }

    /// Its steps, in their order.
    pub fn steps(&self) -> impl Iterator<Item = Step> {
        let count = self.words.first().map_or(0, |&n| n as usize);
        let words = self.words.iter().skip(1 + MAX_PAGES).take(count);
        words.filter_map(|&w| {
            Some(Step {
                at: w & 0xffff,
                value: (w >> VALUE_SHIFT) as u32,
                action: Action::of(w >> ACTION_SHIFT)?,
            })
        })
    }

    /// Makes the steps, in their order. One that waits until the time is up ends
    /// the run, and nothing after it is made.
    pub fn run(&self, on: &mut impl Registers) -> Result<(), Late> {
        for (i, s) in self.steps().enumerate() {
            match s.action {
                Action::Write8 => on.write8(s.at, s.value as u8),
                Action::Write16 => on.write16(s.at, s.value as u16),
                Action::Write32 => on.write32(s.at, s.value),
                Action::Await8 => {
                    while u32::from(on.read8(s.at)) != s.value {
                        if on.late() {
                            return Err(Late { step: i });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
