// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The objects above an object: the levels, a circle, and a directory that
//! nobody told of.

mod common;

use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    Denial, No, limits,
    parents::{Directory, NotPlaced, Parents, Table, Told, ancestors},
    roles::{Managed, Role},
};
use common::{id, object};

const KIND: &str = "aspis.directory";

fn directory(n: u64) -> ObjectId {
    id(0x50_0000 + n, Class::DIRECTORY)
}

const fn in_(parent: Option<ObjectId>) -> Directory<'static> {
    Directory { kind: KIND, parent }
}

/// Directories 1 to `n`, each in the next.
fn chain(n: u64) -> Table {
    let mut table = Table::new();
    for i in 1..=n {
        table.put(directory(i), &in_((i < n).then(|| directory(i + 1))));
    }
    table
}

fn above(direct: &[ObjectId], table: &Table) -> Result<Vec<ObjectId>, No> {
    let direct = direct.iter().map(|id| (KIND, *id));
    let found = ancestors(&object(1), direct, table)?;
    Ok(found.iter().map(|a| a.id).collect())
}

#[test]
fn an_object_has_64_levels_above_it() {
    assert_eq!(limits::PARENT_LEVELS, 64);
    // Without a parent the table isn't asked.
    assert_eq!(above(&[], &Table::new()), Ok(vec![]));
    let all: Vec<_> = (1..=64).map(directory).collect();
    assert_eq!(above(&all[..1], &chain(64)), Ok(all.clone()));
    assert_eq!(above(&all[..1], &chain(65)), Err(No::Limit));
    // By any of its parents.
    assert_eq!(
        above(&[directory(60), directory(1)], &chain(65)),
        Err(No::Limit)
    );
    // The levels are counted from each parent, and each object comes once.
    let two = above(&[directory(60), directory(1)], &chain(64)).unwrap();
    assert_eq!(two.len(), 64);
    assert_eq!(two[..2], [directory(60), directory(61)]);
}

#[test]
fn a_directory_that_isnt_there_denies() {
    let no = Err(No::Denied(Denial::Parent));
    assert_eq!(above(&[directory(1)], &Table::new()), no);
    let mut table = chain(5);
    assert_eq!(above(&[directory(1), directory(9)], &table), no);
    // In the middle, and at the top.
    for gone in [3, 5] {
        let mut table = table.clone();
        table.remove(&directory(gone));
        assert_eq!(above(&[directory(1)], &table), no);
    }
    // One that is said to be of another type than it is.
    let wrong = ancestors(&object(1), [("aspis.file", directory(1))], &table);
    assert_eq!(wrong.map(|a| a.len()), Err(No::Denied(Denial::Parent)));
    // A directory that moved.
    assert_eq!(
        table.directory(&directory(2)),
        Some(in_(Some(directory(3))))
    );
    table.put(directory(2), &in_(None));
    assert_eq!(above(&[directory(1)], &table).unwrap().len(), 2);
    assert_eq!((table.len(), table.is_empty()), (5, false));
}

#[test]
fn a_circle_is_a_limit() {
    for n in [1, 2, 5, 64] {
        let mut table = chain(n);
        table.put(directory(n), &in_(Some(directory(1))));
        assert_eq!(above(&[directory(1)], &table), Err(No::Limit));
    }
    // An object isn't above itself, though its own place isn't in the
    // table's circle.
    let mut table = chain(3);
    table.put(directory(3), &in_(Some(object(1))));
    table.put(object(1), &in_(None));
    assert_eq!(above(&[directory(1)], &table), Err(No::Limit));
    assert_eq!(above(&[object(1)], &table), Err(No::Limit));
}

// ---- What managers say ------------------------------------------------------

const TYPES: &[Managed<'static>] = &[Managed {
    name: KIND,
    id: None,
}];

const fn role(number: u32) -> Role<'static> {
    Role {
        number,
        types: TYPES,
        may_search: false,
        may_place: true,
    }
}

const NAMES: Role<'static> = role(7);
const OTHER: Role<'static> = role(8);

/// Directories 1 to `n`, each in the next, said from the top on.
fn said(n: u64) -> Told {
    let mut told = Told::default();
    for i in (1..=n).rev() {
        let parent = (i < n).then(|| directory(i + 1));
        told.place(&NAMES, directory(i), &in_(parent)).unwrap();
    }
    assert_eq!((told.table().len(), told.moves()), (n as usize, 0));
    told
}

#[test]
fn only_a_role_with_the_right_places_its_own() {
    let mut told = said(3);
    let no = Err(NotPlaced::NotYours);
    // Without the right, though the type is its own.
    let no_right = Role {
        may_place: false,
        ..NAMES
    };
    assert_eq!(told.place(&no_right, directory(9), &in_(None)), no);
    assert_eq!(told.remove(&no_right, &directory(1)), no);
    assert_eq!((told.begin(&no_right), told.done(&no_right)), (no, no));
    // Another type.
    let file = Directory {
        kind: "aspis.file",
        parent: None,
    };
    assert_eq!(told.place(&NAMES, directory(9), &file), no);
    // Another role's directory, as it is, moved or gone. In it is allowed.
    for parent in [Some(directory(2)), None] {
        assert_eq!(told.place(&OTHER, directory(1), &in_(parent)), no);
    }
    assert_eq!(told.remove(&OTHER, &directory(1)), no);
    told.place(&OTHER, directory(4), &in_(Some(directory(1))))
        .unwrap();
    assert_eq!(told.place(&NAMES, directory(4), &in_(None)), no);
    assert_eq!(above(&[directory(4)], told.table()).unwrap().len(), 4);
    // One that a test put there is nobody's.
    told.table_mut().put(directory(5), &in_(None));
    assert_eq!(told.remove(&NAMES, &directory(5)), no);
    assert_eq!((told.table().len(), told.moves()), (5, 0));
}

#[test]
fn a_move_and_a_removal_are_counted_and_a_new_one_isnt() {
    let mut told = said(3);
    // The same again.
    told.place(&NAMES, directory(1), &in_(Some(directory(2))))
        .unwrap();
    assert_eq!(told.moves(), 0);
    told.place(&NAMES, directory(1), &in_(Some(directory(3))))
        .unwrap();
    assert_eq!(told.moves(), 1);
    assert_eq!(above(&[directory(1)], told.table()).unwrap().len(), 2);
    for moves in [2, 2] {
        told.remove(&NAMES, &directory(3)).unwrap();
        assert_eq!(told.moves(), moves);
    }
    let no = Err(No::Denied(Denial::Parent));
    assert_eq!(above(&[directory(1)], told.table()), no);
    // It is anybody's again.
    told.place(&OTHER, directory(3), &in_(None)).unwrap();
    assert_eq!(told.moves(), 2);
}

#[test]
fn a_full_table_takes_moves_and_nothing_new() {
    assert_eq!(limits::DIRECTORIES, 1_024);
    let mut told = Told::default();
    for n in 0..1_024 {
        told.place(&NAMES, directory(n), &in_(None)).unwrap();
    }
    let full = Err(NotPlaced::Full);
    for role in [NAMES, OTHER] {
        assert_eq!(told.place(&role, directory(2_000), &in_(None)), full);
    }
    let moved = in_(Some(directory(9)));
    told.place(&NAMES, directory(8), &moved).unwrap();
    told.remove(&NAMES, &directory(7)).unwrap();
    told.place(&OTHER, directory(2_000), &in_(None)).unwrap();
    assert_eq!(told.table().len(), 1_024);
}

#[test]
fn no_circle_and_no_65th_level_is_written() {
    let mut told = said(64);
    let (circle, deep) = (Err(NotPlaced::Circle), Err(NotPlaced::TooDeep));
    for n in [1, 2, 33, 64] {
        let below = in_(Some(directory(1)));
        assert_eq!(told.place(&NAMES, directory(64), &below), circle);
        let itself = in_(Some(directory(n)));
        assert_eq!(told.place(&NAMES, directory(n), &itself), circle);
    }
    assert_eq!(
        told.place(&NAMES, directory(65), &in_(Some(directory(1)))),
        deep
    );
    // Nor above, where the directory itself has room.
    told.place(&NAMES, directory(65), &in_(None)).unwrap();
    let up = in_(Some(directory(65)));
    assert_eq!(told.place(&NAMES, directory(64), &up), deep);
    // Nothing was changed.
    assert_eq!(told.moves(), 0);
    let all = above(&[directory(1)], told.table()).unwrap();
    assert_eq!((all.len(), all[63]), (64, directory(64)));
    told.remove(&NAMES, &directory(1)).unwrap();
    told.place(&NAMES, directory(64), &up).unwrap();
    assert_eq!(above(&[directory(2)], told.table()).unwrap().len(), 64);
}

/// The upper one can come later. Until then everything below is denied.
#[test]
fn a_directory_whose_own_isnt_there_yet() {
    let mut told = Told::default();
    let in_two = in_(Some(directory(2)));
    told.place(&NAMES, directory(1), &in_two).unwrap();
    let no = Err(No::Denied(Denial::Parent));
    assert_eq!(above(&[directory(1)], told.table()), no);
    // A circle is found when its last piece comes.
    let below = in_(Some(directory(1)));
    let circle = Err(NotPlaced::Circle);
    assert_eq!(told.place(&NAMES, directory(2), &below), circle);
    told.place(&NAMES, directory(2), &in_(None)).unwrap();
    assert_eq!(above(&[directory(1)], told.table()).unwrap().len(), 2);
    assert_eq!(told.moves(), 0);
}

#[test]
fn a_role_that_begins_again() {
    let again = |change: &dyn Fn(&mut Told)| {
        let mut told = said(3);
        told.place(&OTHER, directory(9), &in_(None)).unwrap();
        told.begin(&NAMES).unwrap();
        // Nothing old counts, but the other's does.
        let no = Err(No::Denied(Denial::Parent));
        assert_eq!(above(&[directory(1)], told.table()), no);
        assert_eq!(above(&[directory(9)], told.table()).unwrap().len(), 1);
        // Still nobody else's.
        let not_yours = Err(NotPlaced::NotYours);
        assert_eq!(told.place(&OTHER, directory(1), &in_(None)), not_yours);
        change(&mut told);
        told.done(&NAMES).unwrap();
        told.moves()
    };
    let place = |told: &mut Told, n: u64, parent: Option<u64>| {
        let parent = in_(parent.map(directory));
        told.place(&NAMES, directory(n), &parent).unwrap();
    };
    let all = |told: &mut Told| {
        place(told, 1, Some(2));
        place(told, 2, Some(3));
        place(told, 3, None);
        assert_eq!(above(&[directory(1)], told.table()).unwrap().len(), 3);
    };
    assert_eq!(again(&all), 0);
    // Its first message comes twice.
    assert_eq!(
        again(&|told| {
            told.begin(&NAMES).unwrap();
            all(told);
        }),
        0
    );
    // It ends in the middle and begins again. Nobody knows what was moved.
    assert_eq!(
        again(&|told| {
            all(told);
            told.begin(&NAMES).unwrap();
            all(told);
        }),
        1
    );
    // A new one, one that moved, and one that is gone.
    let one_more = |told: &mut Told| {
        all(told);
        place(told, 4, None);
    };
    assert_eq!(again(&one_more), 0);
    let moved = |told: &mut Told| {
        place(told, 1, Some(3));
        place(told, 2, Some(3));
        place(told, 3, None);
    };
    assert_eq!(again(&moved), 1);
    assert_eq!(again(&|_| {}), 1);
    // Done without a beginning is nothing.
    let mut told = said(3);
    told.done(&NAMES).unwrap();
    assert_eq!((told.table().len(), told.moves()), (3, 0));
}

/// Random words of two roles, against a plain map in which every way up is
/// walked after each.
#[test]
fn random_words() {
    type Plain = std::collections::BTreeMap<u64, (u32, Option<u64>)>;
    /// The longest way up, or None if one never ends.
    fn longest(all: &Plain) -> Option<usize> {
        let mut most = 0;
        for n in all.keys() {
            let (mut levels, mut next) = (0, Some(*n));
            // One that isn't there yet will be.
            while let Some(at) = next {
                levels += 1;
                next = all.get(&at).and_then(|(_, parent)| *parent);
                if levels > all.len() + 1 {
                    return None;
                }
            }
            most = most.max(levels);
        }
        Some(most)
    }
    let (mut refused, mut deep) = ([0; 4], 0);
    for seed in 1..=40_u64 {
        let mut state = seed;
        let mut below = |n: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005) ^ (state >> 29) ^ 0x9e37;
            (state >> 33) % n
        };
        let most = if seed % 2 == 0 { 90 } else { 100 };
        let mut told = Told::new(most);
        let mut plain = Plain::new();
        for _ in 0..1_500 {
            let role = [NAMES, OTHER][usize::from(below(8) == 0)];
            let n = below(100);
            let moves = told.moves();
            let was = plain.get(&n).copied();
            let is_others = was.is_some_and(|(owner, _)| owner != role.number);
            if below(40) == 0 {
                let got = told.remove(&role, &directory(n));
                assert_eq!(got.is_err(), is_others);
                if got.is_ok() {
                    plain.remove(&n);
                    assert_eq!(told.moves() - moves, u64::from(was.is_some()));
                }
                continue;
            }
            // Mostly in the next one, so that there are long ways.
            let parent = match below(40) {
                0 => None,
                1 => Some(below(100)),
                _ => Some((n + 1) % 100),
            };
            let got = told.place(&role, directory(n), &in_(parent.map(directory)));
            let mut then = plain.clone();
            then.insert(n, (role.number, parent));
            let want = match longest(&then) {
                _ if is_others => Err(NotPlaced::NotYours),
                _ if then.len() > most => Err(NotPlaced::Full),
                None => Err(NotPlaced::Circle),
                Some(65..) => Err(NotPlaced::TooDeep),
                Some(_) => Ok(()),
            };
            if let (Err(NotPlaced::TooDeep), Err(NotPlaced::Circle)) = (got, want) {
                // A circle of more than 64 is both.
            } else {
                assert_eq!(got, want, "{seed}: {n} in {parent:?}");
            }
            match got {
                Ok(()) => {
                    let moved = was.is_some_and(|(_, was)| was != parent);
                    assert_eq!(told.moves() - moves, u64::from(moved));
                    plain = then;
                    deep = deep.max(longest(&plain).unwrap());
                }
                Err(why) => refused[why as usize] += 1,
            }
            assert_eq!(told.table().len(), plain.len());
        }
        for (n, (_, parent)) in &plain {
            let there = told.table().directory(&directory(*n));
            assert_eq!(there, Some(in_(parent.map(directory))));
        }
    }
    assert_eq!(deep, 64);
    assert!(refused.iter().all(|n| *n > 5), "{refused:?}");
}
