// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The paths of the authorization tree that sessions rest on. Many sessions
//! rest on the same ones, so each path is kept once.

use alloc::{collections::BTreeMap, vec::Vec};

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

    /// Holds each of these once more, and gives their places in the same
    /// order. All or none.
    pub fn hold<'k>(
        &mut self,
        keys: impl ExactSizeIterator<Item = &'k TreeKey> + Clone,
    ) -> Result<Vec<Place>, Full> {
        if !self.fits(keys.clone()) {
            return Err(Full);
        }
        self.held += keys.len();
        Ok(keys.map(|key| self.add(key)).collect())
    }

    /// Whether [`Self::hold`] would hold these.
    pub fn fits<'k>(&self, keys: impl ExactSizeIterator<Item = &'k TreeKey>) -> bool {
        let held = self.held + keys.len();
        let new = keys.filter(|k| !self.places.contains_key(k)).count();
        self.places.len() + new <= self.most && held <= self.most_held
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
