// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The objects above an object.
//!
//! A manager sends an object's direct parents (ADR 0085, rule 6). The levels
//! above them come from a table in the policy decision point's own memory,
//! which the managers of directories fill, the name service first of all
//! ([`Told`]). The policy decision point asks nobody for them, since the name
//! service may be waiting for its answer. **An object above that isn't in the
//! table denies.**

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use aspis_object_id::ObjectId;

use crate::{Denial, No, limits, roles::Role};

/// What the table knows of a directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Directory<'t> {
    /// Its object type's name, such as `aspis.directory`.
    pub kind: &'t str,
    /// The directory that it is in, or `None` at the top.
    pub parent: Option<ObjectId>,
}

/// Says where directories are.
pub trait Parents {
    /// What is known of this one, or `None`.
    fn directory(&self, id: &ObjectId) -> Option<Directory<'_>>;
}

/// A directory's type, and the one that it is in.
type Row = (Box<str>, Option<ObjectId>);

/// The table in memory, which takes whatever it is given. [`Told`] has the
/// bounds.
#[derive(Clone, Default, Debug)]
pub struct Table(BTreeMap<ObjectId, Row>);

impl Table {
    /// Nothing yet, so every object with a parent is denied.
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Says where a directory is, in place of what was said before.
    pub fn put(&mut self, id: ObjectId, directory: &Directory<'_>) {
        self.0.insert(id, (directory.kind.into(), directory.parent));
    }

    /// Forgets a directory.
    pub fn remove(&mut self, id: &ObjectId) {
        self.0.remove(id);
    }

    /// How many it knows.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it knows none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Parents for Table {
    fn directory(&self, id: &ObjectId) -> Option<Directory<'_>> {
        let (kind, parent) = self.0.get(id)?;
        Some(Directory {
            kind,
            parent: *parent,
        })
    }
}

// ---- What managers say ------------------------------------------------------

/// Why the table doesn't take what a manager says. It is as it was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotPlaced {
    /// The manager's role may not say where directories are, or not of this
    /// type, or the directory is another role's.
    NotYours,
    /// There is no room for another one. **Whoever made the directory refuses
    /// to make it,** since everything in it would be denied.
    Full,
    /// It would be in itself.
    Circle,
    /// It, or one below it, would have more than [`limits::PARENT_LEVELS`]
    /// levels, itself among them.
    TooDeep,
}

/// A role that began again.
#[derive(Clone, Default, Debug)]
struct Filling {
    /// What it had said before.
    old: BTreeMap<ObjectId, Row>,
    /// Something moved, whatever `old` says.
    moved: bool,
}

/// The table as the managers of directories fill it, each by its role.
///
/// **It has nothing at first,** so whoever says where directories are begins
/// again with each run of the policy decision point ([`Told::begin`]), says
/// where each of its own is, and ends with [`Told::done`]. From the beginning
/// on, nothing that the role had said before counts any more, and each new word
/// counts at once.
///
/// **A directory that moves, or that is gone, may take somebody's right away,**
/// and no record of the tree says so. [`Told::moves`] counts these.
#[derive(Clone, Debug)]
pub struct Told {
    table: Table,
    /// Whose each directory in the table is.
    owners: BTreeMap<ObjectId, u32>,
    filling: BTreeMap<u32, Filling>,
    most: usize,
    moves: u64,
}

impl Default for Told {
    fn default() -> Self {
        Self::new(limits::DIRECTORIES)
    }
}

impl Told {
    /// Nothing yet, and never more than `most`.
    pub const fn new(most: usize) -> Self {
        Self {
            table: Table::new(),
            owners: BTreeMap::new(),
            filling: BTreeMap::new(),
            most,
            moves: 0,
        }
    }

    /// The table to decide with.
    pub const fn table(&self) -> &Table {
        &self.table
    }

    /// The same, to put directories in that are no role's. For tests.
    pub const fn table_mut(&mut self) -> &mut Table {
        &mut self.table
    }

    /// How often something was moved or taken away. A new directory isn't
    /// counted, since nothing was allowed by it.
    pub const fn moves(&self) -> u64 {
        self.moves
    }

    /// The manager says where its directory is, a new one or one that moved.
    pub fn place(
        &mut self,
        role: &Role<'_>,
        id: ObjectId,
        directory: &Directory<'_>,
    ) -> Result<(), NotPlaced> {
        if role.manages(directory.kind).is_none() {
            return Err(NotPlaced::NotYours);
        }
        self.may(role, &id)?;
        let was = self.table.directory(&id);
        if was == Some(*directory) {
            return Ok(());
        }
        if was.is_none() && self.table.len() >= self.most {
            return Err(NotPlaced::Full);
        }
        self.fits(&id, directory.parent)?;
        self.moves += u64::from(was.is_some());
        self.table.put(id, directory);
        self.owners.insert(id, role.number);
        Ok(())
    }

    /// The manager's directory is gone. One that isn't there is gone already.
    pub fn remove(&mut self, role: &Role<'_>, id: &ObjectId) -> Result<(), NotPlaced> {
        self.may(role, id)?;
        if self.owners.remove(id).is_some() {
            self.table.remove(id);
            self.moves += 1;
        }
        Ok(())
    }

    /// The manager says anew where all of its directories are. What it had said
    /// before doesn't count any more.
    pub fn begin(&mut self, role: &Role<'_>) -> Result<(), NotPlaced> {
        if !role.may_place {
            return Err(NotPlaced::NotYours);
        }
        let mut its = BTreeMap::new();
        let table = &mut self.table;
        self.owners.retain(|id, owner| {
            if *owner == role.number {
                its.extend(table.0.remove(id).map(|row| (*id, row)));
            }
            *owner != role.number
        });
        match self.filling.get_mut(&role.number) {
            None => {
                let filling = Filling {
                    old: its,
                    moved: false,
                };
                self.filling.insert(role.number, filling);
            }
            // The same again, whose answer was lost.
            Some(_) if its.is_empty() => {}
            // Two of them would take more and more memory.
            Some(filling) => {
                *filling = Filling {
                    old: BTreeMap::new(),
                    moved: true,
                };
            }
        }
        Ok(())
    }

    /// It has said them all. If one of them isn't where it was before it began
    /// again, that counts as a move.
    pub fn done(&mut self, role: &Role<'_>) -> Result<(), NotPlaced> {
        if !role.may_place {
            return Err(NotPlaced::NotYours);
        }
        if let Some(filling) = self.filling.remove(&role.number) {
            let mut old = filling.old.iter();
            let moved = filling.moved || old.any(|(id, was)| self.table.0.get(id) != Some(was));
            self.moves += u64::from(moved);
        }
        Ok(())
    }

    /// Whether the role may say something of this directory.
    fn may(&self, role: &Role<'_>, id: &ObjectId) -> Result<(), NotPlaced> {
        let others = |(number, filling): (&u32, &Filling)| {
            *number != role.number && filling.old.contains_key(id)
        };
        // One that is there without an owner is nobody's.
        let owner = self.owners.get(id).copied();
        let is_its = owner == Some(role.number) || !self.table.0.contains_key(id);
        if role.may_place && is_its && !self.filling.iter().any(others) {
            Ok(())
        } else {
            Err(NotPlaced::NotYours)
        }
    }

    /// Whether a directory may be in this one, with all that is below it.
    ///
    /// Every write is checked, so no circle and no way that is too long is ever
    /// in the table, and each walk here ends.
    fn fits(&self, id: &ObjectId, parent: Option<ObjectId>) -> Result<(), NotPlaced> {
        let mut above = 0;
        let mut next = parent;
        while let Some(at) = next {
            if at == *id {
                return Err(NotPlaced::Circle);
            }
            above += 1;
            if above >= limits::PARENT_LEVELS {
                return Err(NotPlaced::TooDeep);
            }
            next = self.table.directory(&at).and_then(|d| d.parent);
        }
        if above + self.height(id) > limits::PARENT_LEVELS {
            return Err(NotPlaced::TooDeep);
        }
        Ok(())
    }

    /// The levels from the deepest directory below this one up to it, both
    /// counted.
    fn height(&self, id: &ObjectId) -> usize {
        let all = &self.table.0;
        // Nothing is in most of them.
        if !all.values().any(|(_, parent)| parent.as_ref() == Some(id)) {
            return 1;
        }
        let mut most = 1;
        for (_, parent) in all.values() {
            let mut next = *parent;
            // No way is longer, but what a test put in may go in a circle.
            for levels in 2..=limits::PARENT_LEVELS + 1 {
                if next.as_ref() == Some(id) {
                    most = most.max(levels);
                    break;
                }
                let above = next.and_then(|at| all.get(&at));
                next = above.and_then(|(_, parent)| *parent);
            }
        }
        most
    }
}

/// An object above another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ancestor<'t> {
    /// Its ID.
    pub id: ObjectId,
    /// Its object type's name, and what it is in.
    pub directory: Directory<'t>,
}

/// Every object above `object`, whose direct parents a manager gave with
/// their types, each once. There are at most
/// [`limits::PARENT_LEVELS`] levels, and a circle is `Limit` too, since it
/// has no end.
pub fn ancestors<'t, 'k>(
    object: &ObjectId,
    direct: impl IntoIterator<Item = (&'k str, ObjectId)>,
    table: &'t dyn Parents,
) -> Result<Vec<Ancestor<'t>>, No> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (kind, id) in direct {
        let mut next = Some(id);
        let mut levels = 0;
        while let Some(id) = next {
            levels += 1;
            // An object can't be above itself.
            if levels > limits::PARENT_LEVELS || id == *object {
                return Err(No::Limit);
            }
            let directory = table.directory(&id).ok_or(Denial::Parent)?;
            if levels == 1 && directory.kind != kind {
                return Err(Denial::Parent.into());
            }
            next = directory.parent;
            if seen.insert(id) {
                out.push(Ancestor { id, directory });
            }
        }
    }
    Ok(out)
}
