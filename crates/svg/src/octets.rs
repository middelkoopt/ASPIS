// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a document keeps its paths and lists of points: packed, one item after
//! another. Nobody else sees this form. What a client sends has the form of its
//! interface, and whoever serves it hands the operations over
//! ([`Batch`](crate::Batch)).
//!
//! Every number is big-endian (ADR 0062). A place has 4 octets for each number,
//! and a piece of a path 1 for what it is before those of its places.

use alloc::{boxed::Box, vec::Vec};

use aspis_raster::{Num, Point};

use crate::{List, Segment};

/// Something that is kept in octets.
pub(crate) trait Packed: Copy {
    /// Takes one from the front. None when the octets are none, and then
    /// nobody reads on.
    fn read(from: &mut &[u8]) -> Option<Self>;
    fn write(&self, to: &mut Vec<u8>);
}

/// A list as it is kept.
pub(crate) fn kept<T: Packed>(octets: &[u8]) -> List<'_, T> {
    List::in_octets(octets, T::read)
}

/// A list's octets as they are kept. `room` is told how many there are before
/// memory is taken for them.
pub(crate) fn packed<T: Packed, E>(
    list: List<'_, T>,
    room: impl FnOnce(usize) -> Result<(), E>,
) -> Result<Box<[u8]>, E> {
    let mut one = Vec::new();
    let len = list.iter().map(|item| {
        one.clear();
        item.write(&mut one);
        one.len()
    });
    let len = len.sum();
    room(len)?;
    let mut octets = Vec::with_capacity(len);
    list.iter().for_each(|item| item.write(&mut octets));
    Ok(octets.into_boxed_slice())
}

fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = from.split_first_chunk()?;
    *from = rest;
    Some(*first)
}

impl Packed for bool {
    fn read(from: &mut &[u8]) -> Option<Self> {
        match take(from)? {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }

    fn write(&self, to: &mut Vec<u8>) {
        to.push((*self).into());
    }
}

impl Packed for Num {
    fn read(from: &mut &[u8]) -> Option<Self> {
        Some(Self::from_raw(i32::from_be_bytes(take(from)?)))
    }

    fn write(&self, to: &mut Vec<u8>) {
        to.extend_from_slice(&self.raw().to_be_bytes());
    }
}

impl Packed for Point {
    fn read(from: &mut &[u8]) -> Option<Self> {
        Some(Self::new(Num::read(from)?, Num::read(from)?))
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.x.write(to);
        self.y.write(to);
    }
}

/// A number, then the parts of the one it is.
macro_rules! pieces {
    ($($number:literal $one:ident $(($($part:ident),*))? $({$($named:ident),*})?;)*) => {
        impl Packed for Segment {
            fn read(from: &mut &[u8]) -> Option<Self> {
                let [number] = take(from)?;
                Some(match number {
                    $($number => {
                        $($(let $part = Packed::read(from)?;)*)?
                        $($(let $named = Packed::read(from)?;)*)?
                        Self::$one $(($($part),*))? $({$($named),*})?
                    })*
                    _ => return None,
                })
            }

            fn write(&self, to: &mut Vec<u8>) {
                match self {
                    $(Self::$one $(($($part),*))? $({$($named),*})? => {
                        to.push($number);
                        $($($part.write(to);)*)?
                        $($($named.write(to);)*)?
                    })*
                }
            }
        }
    };
}

pieces! {
    1 Move(a);
    2 Line(a);
    3 Quad(a, b);
    4 Cubic(a, b, c);
    5 Arc { rx, ry, turn, large, sweep, end };
    6 Close;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test may panic")]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn a_path_and_points_come_back_as_they_were() {
        let n = Num::from_raw;
        let p = |x, y| Point::new(n(x), n(y));
        let path = [
            Segment::Move(p(1, i32::MIN)),
            Segment::Line(p(3, i32::MAX)),
            Segment::Quad(p(5, 6), p(7, 8)),
            Segment::Cubic(p(9, 10), p(11, 12), p(13, 14)),
            Segment::Arc {
                rx: n(15),
                ry: n(-16),
                turn: n(17),
                large: true,
                sweep: false,
                end: p(18, 19),
            },
            Segment::Close,
        ];
        let octets = packed(List::new(&path), |_| Ok::<_, ()>(())).unwrap();
        assert_eq!(octets.len(), 9 + 9 + 17 + 25 + 23 + 1);
        assert!(kept::<Segment>(&octets).iter().eq(path));
        let points: Vec<_> = (0..5).map(|i| p(i, -i)).collect();
        let octets = packed(List::new(&points), |_| Ok::<_, ()>(())).unwrap();
        assert_eq!(octets.len(), 5 * 8);
        assert!(kept::<Point>(&octets).iter().eq(points));
        assert!(kept::<Segment>(&[7, 0]).iter().next().is_none());
    }
}
