// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The paths of the authorization tree that sessions rest on. Many sessions
//! rest on the same ones, so each path is kept once.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use aspis_authzen::TreeKey;
use aspis_object_id::ObjectId;
use aspis_tree::Key;

/// A path's place in [`Paths`], while somebody holds it.
pub(crate) type Place = u32;

/// Where a principal's record is in the tree.
pub fn principal(id: &ObjectId) -> TreeKey {
    TreeKey(Key::Principal(*id).path().octets())
}

/// There is no room for so many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

#[derive(Debug)]
pub(crate) struct Paths {
    /// Each path, and how many sessions hold it. A place without a holder is
    /// in `free`.
    rows: Vec<(TreeKey, u32)>,
    places: BTreeMap<TreeKey, Place>,
    free: Vec<Place>,
    /// How often paths are held, over all of them.
    held: usize,
    most: usize,
    most_held: usize,
}

impl Paths {
    /// Room for `most` paths, held `most_held` times in all.
    pub const fn new(most: usize, most_held: usize) -> Self {
        Self {
            rows: Vec::new(),
            places: BTreeMap::new(),
            free: Vec::new(),
            held: 0,
            most,
            most_held,
        }
    }

    pub fn get(&self, place: Place) -> Option<&TreeKey> {
        self.rows.get(place as usize).map(|(key, _)| key)
    }

    /// Holds each of these once more, in the place of `old`, which somebody
    /// lets go of. Gives their places in the same order. If there is no room,
    /// `old` is held as before.
    pub fn replace(&mut self, old: &[Place], keys: &[TreeKey]) -> Result<Vec<Place>, Full> {
        if !self.fits(old, keys) {
            return Err(Full);
        }
        self.release(old);
        self.held += keys.len();
        Ok(keys.iter().map(|key| self.add(key)).collect())
    }

    /// Whether [`Self::replace`] finds room.
    pub fn fits(&self, old: &[Place], keys: &[TreeKey]) -> bool {
        let wanted: BTreeSet<&TreeKey> = keys.iter().collect();
        let mut left: BTreeMap<Place, u32> = BTreeMap::new();
        for place in old {
            *left.entry(*place).or_default() += 1;
        }
        // Those that nobody else holds, and that aren't wanted again.
        let is_free = |(place, times): (&Place, &u32)| {
            let row = self.rows.get(*place as usize);
            row.is_some_and(|(key, holders)| holders == times && !wanted.contains(key))
        };
        let free = left.iter().filter(|row| is_free(*row)).count();
        let new = |key: &&&TreeKey| !self.places.contains_key(**key);
        let new = wanted.iter().filter(new).count();
        self.places.len() + new <= self.most + free
            && self.held + keys.len() <= self.most_held + old.len()
    }

    fn add(&mut self, key: &TreeKey) -> Place {
        if let Some(&place) = self.places.get(key) {
            if let Some((_, holders)) = self.rows.get_mut(place as usize) {
                *holders += 1;
            }
            return place;
        }
        let place = match self.free.pop() {
            Some(place) => {
                if let Some(row) = self.rows.get_mut(place as usize) {
                    *row = (*key, 1);
                }
                place
            }
            None => {
                self.rows.push((*key, 1));
                self.rows.len() as Place - 1
            }
        };
        self.places.insert(*key, place);
        place
    }

    /// Lets go of each of these once.
    pub fn release(&mut self, places: &[Place]) {
        for &place in places {
            let Some((key, holders)) = self.rows.get_mut(place as usize) else {
                continue;
            };
            self.held = self.held.saturating_sub(1);
            *holders = holders.saturating_sub(1);
            if *holders == 0 && self.places.remove(key).is_some() {
                self.free.push(place);
            }
        }
    }

    /// How many paths there are, and how often they are held.
    pub fn len(&self) -> (usize, usize) {
        (self.places.len(), self.held)
    }
}
