// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use core::fmt;

/// Takes one item from the front of octets, and leaves those behind it.
pub type One<T> = fn(&mut &[u8]) -> Option<T>;

/// A list that somebody else has: as it lies in memory, or in octets of
/// whatever form.
#[derive(Clone, Copy)]
pub struct List<'a, T>(Form<'a, T>);

#[derive(Clone, Copy)]
enum Form<'a, T> {
    Items(&'a [T]),
    Octets(&'a [u8], One<T>),
}

impl<T> List<'_, T> {
    pub const EMPTY: Self = Self(Form::Items(&[]));

    pub const fn is_empty(&self) -> bool {
        match self.0 {
            Form::Items(items) => items.is_empty(),
            Form::Octets(octets, _) => octets.is_empty(),
        }
    }
}

impl<'a, T: Copy> List<'a, T> {
    pub const fn new(items: &'a [T]) -> Self {
        Self(Form::Items(items))
    }

    /// The items that lie in these octets, one after another. Whoever says so
    /// has read them once: the list ends where `one` finds none.
    pub const fn in_octets(octets: &'a [u8], one: One<T>) -> Self {
        Self(Form::Octets(octets, one))
    }

    pub const fn iter(&self) -> Items<'a, T> {
        Items(self.0)
    }
}

impl<'a, T: Copy> From<&'a [T]> for List<'a, T> {
    fn from(items: &'a [T]) -> Self {
        Self::new(items)
    }
}

impl<'a, T: Copy> IntoIterator for List<'a, T> {
    type Item = T;
    type IntoIter = Items<'a, T>;

    fn into_iter(self) -> Items<'a, T> {
        self.iter()
    }
}

/// Two are the same when their items are, whatever their form.
impl<'a, T: Copy + PartialEq> PartialEq for List<'a, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a, T: Copy + fmt::Debug> fmt::Debug for List<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// The items of a [`List`], in order.
#[derive(Clone)]
pub struct Items<'a, T>(Form<'a, T>);

impl<T: Copy> Iterator for Items<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match &mut self.0 {
            Form::Items(items) => {
                let (first, rest) = items.split_first()?;
                *items = rest;
                Some(*first)
            }
            Form::Octets(octets, one) => one(octets),
        }
    }
}
