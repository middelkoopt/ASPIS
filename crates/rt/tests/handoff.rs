// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Handoff`]: each value goes from one thread to one other, once; [`Ring`],
//! which keeps their order; and [`InPlace`], which one thread gets.

use std::sync::atomic::{AtomicBool, Ordering};

use aspis_rt::handoff::{Handoff, InPlace, Ring};

#[test]
fn a_value_goes_once() {
    static PLACE: Handoff<Vec<u8>> = Handoff::new();
    assert_eq!(PLACE.take(), None);
    assert_eq!(PLACE.put(vec![1]), Ok(()));
    assert_eq!(PLACE.put(vec![2]), Err(vec![2]), "one is there already");
    let taken = std::thread::spawn(|| PLACE.take()).join().unwrap();
    assert_eq!(taken, Some(vec![1]));
    assert_eq!(PLACE.take(), None);
    assert_eq!(PLACE.put(vec![3]), Ok(()), "the place is free again");
    assert_eq!(PLACE.take(), Some(vec![3]));
}

/// Two takers and two givers: every value arrives, once, and whole.
#[test]
fn no_value_is_lost_or_doubled() {
    const EACH: u64 = 2_000;
    let place: Handoff<Box<[u64; 4]>> = Handoff::new();
    let done = AtomicBool::new(false);
    let taken: Vec<u64> = std::thread::scope(|s| {
        let givers: Vec<_> = (0..2u64)
            .map(|g| {
                let place = &place;
                s.spawn(move || {
                    for i in 0..EACH {
                        let mut v = Box::new([g * EACH + i; 4]);
                        while let Err(back) = place.put(v) {
                            v = back;
                            std::thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        let takers: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        // Read first: a value put before it was set is
                        // still found.
                        let last = done.load(Ordering::Acquire);
                        match place.take() {
                            Some(v) => {
                                assert_eq!(*v, [v[0]; 4]);
                                mine.push(v[0]);
                            }
                            None if last => return mine,
                            None => std::thread::yield_now(),
                        }
                    }
                })
            })
            .collect();
        for g in givers {
            g.join().unwrap();
        }
        done.store(true, Ordering::Release);
        takers.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    let mut taken = taken;
    taken.sort_unstable();
    assert_eq!(taken, (0..2 * EACH).collect::<Vec<_>>());
}

#[test]
fn a_ring_has_two_ends_and_so_many_places() {
    let ring: Ring<u32, 3> = Ring::new();
    let (mut to, mut from) = ring.split().unwrap();
    assert!(ring.split().is_none(), "each end is one thread's");
    assert_eq!(from.receive(), None);
    // Around the end of it more than once.
    for n in 0..7 {
        for i in 0..3 {
            assert!(to.has_room());
            assert_eq!(to.send(10 * n + i), Ok(()));
        }
        assert!(!to.has_room());
        assert_eq!(to.send(99), Err(99), "it is full");
        assert_eq!(from.receive(), Some(10 * n));
        assert!(to.has_room());
        assert_eq!(to.send(10 * n + 3), Ok(()));
        for i in 1..4 {
            assert_eq!(from.receive(), Some(10 * n + i));
        }
        assert_eq!(from.receive(), None);
    }
}

#[test]
fn a_ring_keeps_the_order_between_threads() {
    const ALL: u64 = 20_000;
    let ring: Ring<Box<u64>, 5> = Ring::new();
    let (mut to, mut from) = ring.split().unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            for i in 0..ALL {
                while !to.has_room() {
                    std::thread::yield_now();
                }
                assert_eq!(to.send(Box::new(i)), Ok(()), "there was room");
            }
        });
        let mut next = 0;
        while next < ALL {
            match from.receive() {
                Some(v) => {
                    assert_eq!(*v, next);
                    next += 1;
                }
                None => std::thread::yield_now(),
            }
        }
        assert_eq!(from.receive(), None);
    });
}

#[test]
fn a_value_in_its_place_goes_to_one_thread() {
    static PLACE: InPlace<[u64; 512]> = InPlace::new([7; 512]);
    let takers: Vec<_> = (0..8)
        .map(|n| {
            std::thread::spawn(move || {
                let mine = PLACE.take()?;
                assert_eq!(*mine, [7; 512]);
                mine[n] = 0;
                Some(mine.iter().sum::<u64>())
            })
        })
        .collect();
    let got: Vec<u64> = takers
        .into_iter()
        .filter_map(|t| t.join().unwrap())
        .collect();
    assert_eq!(got, [7 * 511]);
    assert!(PLACE.take().is_none());
}
