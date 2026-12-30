// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another key for the realm's tokens, once the date has gone back (ADR 0099,
//! rule 6).
//!
//! **A token holds between two dates, and a revocation names one.** So the
//! tokens that were signed while the clock ran ahead would hold again when
//! those dates come, a revoked one too. A small correction ends by itself,
//! since managers allow for as much. After a larger one the key goes, whoever
//! put the date back:
//!
//! 1. a mark in the pad's row, and from then on nothing is signed;
//! 2. another key of the key service's in the old one's place;
//! 3. one set for the tree, by which the new key takes the old one's slot;
//! 4. the mark goes.
//!
//! After a crash the mark says that this isn't over. If the key service's key
//! isn't in the tree then, the second step is done, and the third isn't.
//! **Without a mark no key ever gets into the tree:** another key than the
//! tree's is somebody's fault, or somebody else's key, and a person has to
//! look.
//!
//! **How a step back is noticed.** The provider compares each date that it
//! reads with the highest one so far and with the monotonic clock. That one may
//! run a little too fast, and nobody corrects it, so the date falls behind it
//! by up to [`DRIFT_PPM`] without a step, and that is allowed. The pad has
//! the date of the last good login, for a start. What it can't notice is a
//! step back while it wasn't running, to a date after that login, nor one
//! before a crash that came before the mark was stored.

use alloc::vec::Vec;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_policy::records::{At, read};
use aspis_tree::{
    Hash, Path, hash,
    key::{Key, TokenSlot},
    record::{Entry, TokenKey, encode},
};
use aspis_tree_replica::{Time, tree::Held};
use idl_rt::view::{Bytes, Unknown};

use crate::{
    numbers::{DRIFT_PPM, SECOND, STEP_BACK_S},
    outside::{Change, NoAnswer, NotReplaced, Note, Outside, Set, Trouble},
    rows::{PAD_SLOT, Slot},
    service::{Again, CALL_LIMIT, LOOKS, NotReady, NotSent, NotStored, Provider, SET_LIMIT},
};

/// What the provider knows of the dates that it has read, and of a key that
/// has to go.
#[derive(Debug)]
pub(crate) struct Dates {
    /// When the provider began. The date of the last good login is from before
    /// that, however long the store then takes to say it.
    began: Option<Time>,
    /// The highest one, and when it was read.
    highest: Option<(i64, Time)>,
    /// The date went back, and the mark may not be stored yet.
    went_back: bool,
    /// The key that has come for the mark that is there.
    new: Option<Vec<u8>>,
    again: Again,
    /// Why there is no new key yet, as the log has it.
    told: Option<Trouble>,
}

impl Dates {
    pub(crate) const fn new() -> Self {
        Self {
            began: None,
            highest: None,
            went_back: false,
            new: None,
            again: Again::NOW,
            told: None,
        }
    }

    /// Takes a date, and says by how many seconds it went back if that is too
    /// far.
    fn take(&mut self, date: i64, now: Time) -> Option<u64> {
        if let Some((highest, at)) = self.highest {
            let passed = now.since(at);
            // What a count that runs too fast has too much.
            let real = passed - passed / 1_000_000 * DRIFT_PPM;
            let real = i64::try_from(real / SECOND).unwrap_or(i64::MAX);
            let expected = highest.saturating_add(real);
            // The highest one stays, so small steps add up to a large one,
            // unless they are as slow as the drift.
            let back = u64::try_from(expected.saturating_sub(date)).unwrap_or(0);
            if (1..=STEP_BACK_S).contains(&back) {
                return None;
            }
            if back > STEP_BACK_S {
                self.highest = Some((date, now));
                return Some(back);
            }
        }
        self.highest = Some((date, now));
        None
    }
}

impl<O: Outside> Provider<O> {
    /// The date, as [`Outside::date`] has it. **Nothing here reads it in
    /// another way.** One from before 1970, which no token can have, is none.
    pub(crate) fn date(&mut self) -> Option<i64> {
        let date = self.outside.date().filter(|date| *date >= 0)?;
        let now = self.outside.now();
        if let Some(back) = self.dates.take(date, now)
            && !self.needs_new_key()
        {
            self.dates.went_back = true;
            self.outside.note(Note::WentBack(back));
        }
        Some(date)
    }

    /// The provider begins to read what it stores.
    pub(crate) fn begins(&mut self) {
        let now = self.outside.now();
        self.dates.began.get_or_insert(now);
    }

    /// What the last good login's date says at a start.
    pub(crate) fn begin_dates(&mut self) {
        let last = self.rows.pad().and_then(|pad| pad.last_login);
        if self.dates.highest.is_none() {
            self.dates.highest = last.zip(self.dates.began);
        }
    }

    /// Whether nothing may be signed, since the key has to go first.
    pub(crate) fn needs_new_key(&self) -> bool {
        self.dates.went_back || self.has_mark()
    }

    fn has_mark(&self) -> bool {
        self.rows.pad().is_some_and(|pad| pad.needs_new_key)
    }

    /// Stores the mark, unless it is there.
    pub(crate) fn mark(&mut self) -> Result<(), NotStored> {
        if !self.has_mark() {
            let mut slot = self.rows.get(PAD_SLOT).clone();
            if let Slot::Pad(pad) = &mut slot {
                pad.needs_new_key = true;
            }
            self.store([(PAD_SLOT, slot)])?;
        }
        self.dates.went_back = false;
        Ok(())
    }

    /// Takes the mark away again, since the date wasn't put back after all.
    pub(crate) fn unmark(&mut self) -> Result<(), NotStored> {
        let mut slot = self.rows.get(PAD_SLOT).clone();
        if let Slot::Pad(pad) = &mut slot {
            pad.needs_new_key = false;
        }
        self.store([(PAD_SLOT, slot)])
    }

    /// The key is replaced, and has signed nothing yet. So the date from now on
    /// counts, whatever was before.
    fn is_replaced(&mut self) -> Result<(), NotStored> {
        let date = self.outside.date().filter(|date| *date >= 0);
        let now = self.outside.now();
        let mut slot = self.rows.get(PAD_SLOT).clone();
        if let Slot::Pad(pad) = &mut slot {
            pad.needs_new_key = false;
            pad.last_login = date;
        }
        self.store([(PAD_SLOT, slot)])?;
        self.dates = Dates::new();
        self.dates.highest = date.map(|date| (date, now));
        Ok(())
    }

    /// Goes on with what a mark asks for, and says when it wants to try again.
    /// **It holds nothing else up:** a search for a key can take minutes.
    pub(crate) fn replace_the_key(&mut self, now: Time) -> Option<Time> {
        if !self.needs_new_key() {
            return None;
        }
        if now >= self.dates.again.at {
            match self.try_to_replace() {
                Ok(()) => {
                    self.outside.note(Note::NewKey);
                    return None;
                }
                Err(why) => {
                    if self.dates.told.replace(why) != Some(why) {
                        self.outside.note(Note::Trouble(why));
                    }
                    let now = self.outside.now();
                    self.dates.again.failed(now);
                }
            }
        }
        Some(self.dates.again.at)
    }

    fn try_to_replace(&mut self) -> Result<(), Trouble> {
        let no_store = |_: NotStored| Trouble::Storage;
        let no_tree = |_: NotReady| Trouble::Tree;
        self.mark().map_err(no_store)?;
        let until = self.outside.now().after(CALL_LIMIT);
        if !self.catch_up(until) {
            return Err(Trouble::Tree);
        }
        // The realm wasn't founded for this provider's key.
        if self.slot_without(&[]).map_err(no_tree)?.is_none() {
            return Err(Trouble::OtherKey);
        }
        let key = self.outside.token_key(until);
        let mut key = key.map_err(|NoAnswer| Trouble::Keys)?;
        // One that came for this mark isn't replaced again.
        let is_old = self.is_token_key(&key).map_err(no_tree)?;
        if is_old && self.dates.new.as_ref() != Some(&key) {
            let new = self.outside.replace_key(&key, until);
            key = new.map_err(|why| match why {
                NotReplaced::NoSpare => Trouble::NoNewKey,
                NotReplaced::NoAnswer => Trouble::Keys,
            })?;
            if self.is_token_key(&key).map_err(no_tree)? {
                return Err(Trouble::Keys);
            }
        }
        CompositeVerifyingKey::from_bytes(&key).map_err(|_| Trouble::Keys)?;
        self.dates.new = Some(key.clone());
        self.put_in_tree(&key)?;
        self.is_replaced().map_err(no_store)
    }

    /// Has the tree know this key, and no other: it takes the place of
    /// whatever key is there. In a realm with one key that is one set.
    fn put_in_tree(&mut self, key: &[u8]) -> Result<(), Trouble> {
        let until = self.outside.now().after(SET_LIMIT);
        for _ in 0..LOOKS + usize::from(TokenSlot::COUNT) {
            if !self.catch_up(until) {
                return Err(Trouble::Tree);
            }
            let found = self.slot_without(key).map_err(|_| Trouble::Tree)?;
            let Some((slot, path, was)) = found else {
                return Ok(());
            };
            let record = encode(&Entry::TokenKey(TokenKey {
                slot: slot.get(),
                key: Bytes::from(key),
                unknown_: Unknown::default(),
            }));
            let set = Set {
                change: Change::Put {
                    path,
                    record: record.map_err(|_| Trouble::Fault)?,
                    was: Some(was),
                },
                next: self
                    .tree()
                    .map_err(|_| Trouble::Tree)?
                    .epoch
                    .saturating_add(1),
                actor: None,
            };
            // Whether it is there or another came first, the tree says it.
            self.send(&set, until).map_err(|why| match why {
                NotSent::Unknown => {
                    self.may_come_late();
                    Trouble::Authorization
                }
                NotSent::NotNow => Trouble::Authorization,
                NotSent::NoSpace => Trouble::NoSpace,
                NotSent::Fault => Trouble::Fault,
            })?;
        }
        Err(Trouble::Authorization)
    }

    /// The first slot of the tree with another key than this one, with the
    /// hash of its record.
    fn slot_without(&self, key: &[u8]) -> Result<Option<(TokenSlot, Path, Hash)>, NotReady> {
        let tree = self.tree()?;
        for slot in TokenSlot::all() {
            let at = Key::TokenKey(slot);
            match read(tree.records, &at).map_err(|_| NotReady::Tree)? {
                At::Entry(Entry::TokenKey(record)) if !record.key.iter().eq(key) => {
                    let path = at.path();
                    let held = tree.records.get(&path).map_err(|_| NotReady::Tree)?;
                    let Held::Record(octets) = held else {
                        return Err(NotReady::Tree);
                    };
                    return Ok(Some((slot, path, hash::record(octets))));
                }
                _ => {}
            }
        }
        Ok(None)
    }
}
