// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where windows go, one rule after another, and in seeded runs in which every
//! window's place is held against the screen after each step.

mod common;

use aspis_dm::{
    limits::WINDOWS,
    look::{BAR, BLUE, BOTTOM, BROWN, GREEN, LARGE, LEAST_HIGH, LEAST_WIDE, RED},
    windows::{Area, Change, Holds, Windows},
};
use common::{Reached, Rng, runs};

fn screen() -> Windows {
    Windows::new(1024, 768)
}

/// So many pads.
fn with(n: u32) -> (Windows, Vec<u32>) {
    let mut windows = screen();
    let numbers = (0..n).map(|pad| windows.open(Holds::Pad(pad)).unwrap());
    let numbers = numbers.collect();
    (windows, numbers)
}

fn focus(windows: &Windows) -> Option<u32> {
    windows.focus().map(|w| w.number)
}

fn area(windows: &Windows, number: u32) -> Area {
    windows.get(number).unwrap().area
}

fn stack(windows: &Windows) -> Vec<u32> {
    windows.iter().map(|w| w.number).collect()
}

#[test]
fn the_first_two_lie_beside_each_other() {
    let (windows, numbers) = with(2);
    let places = [(0, LARGE), (LARGE, 1024 - LARGE)];
    for (number, (x, wide)) in numbers.into_iter().zip(places) {
        assert_eq!(area(&windows, number), Area::new(x, 30, wide, 708));
        assert!(windows.is_clear(number));
    }
    // A screen that is too narrow has one column.
    let mut narrow = Windows::new(800, 600);
    let one = narrow.open(Holds::Pad(1)).unwrap();
    assert_eq!(area(&narrow, one), Area::new(0, 30, 800, 540));
}

/// Of windows that lie on each other every title can be read.
#[test]
fn many_leave_each_others_titles_free() {
    let (windows, numbers) = with(WINDOWS as u32);
    assert_eq!(numbers.len(), 16);
    for number in &numbers {
        let own = area(&windows, *number);
        for other in windows.shown().filter(|w| w.number > *number) {
            let title = Area::new(own.x, own.y, own.wide, 26);
            assert!(!title.meets(&other.area), "{number} {}", other.number);
        }
    }
    let mut windows = windows;
    assert_eq!(windows.open(Holds::Console), None);
}

#[test]
fn pairs_go_around_by_order_of_making() {
    let (mut windows, numbers) = with(5);
    let pair = |windows: &Windows, n: u32| windows.get(n).unwrap().pair;
    let pairs: Vec<_> = numbers.iter().map(|n| pair(&windows, *n)).collect();
    assert_eq!(pairs, [BROWN, GREEN, RED, BLUE, BROWN]);
    // A closed one's pair doesn't come sooner, and the console takes the next.
    windows.close(numbers[1]);
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(pair(&windows, console), GREEN);
    // Another login begins anew.
    windows.close_all();
    let first = windows.open(Holds::Pad(9)).unwrap();
    assert_eq!(pair(&windows, first), BROWN);
    assert!(first > console, "no number is used again");
}

#[test]
fn what_comes_by_itself_lies_behind() {
    let mut windows = screen();
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(focus(&windows), Some(console));
    let pad = windows.open(Holds::Pad(1)).unwrap();
    windows.close(console);
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(stack(&windows), [console, pad]);
    assert_eq!(focus(&windows), Some(pad));
}

#[test]
fn the_focus_goes_around_and_never_to_a_hidden_one() {
    let (mut windows, n) = with(4);
    assert_eq!(focus(&windows), Some(n[3]));
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.go_on(true);
    assert_eq!(focus(&windows), Some(n[3]));
    windows.hide(n[3]);
    assert_eq!(focus(&windows), Some(n[2]));
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.go_to(n[3]);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.hide(n[1]);
    let hidden: Vec<_> = windows.hidden().iter().map(|w| w.number).collect();
    assert_eq!(hidden, [n[1], n[3]]);
    assert_eq!(windows.last_hidden().unwrap().number, n[1]);
    windows.show(n[3]);
    assert_eq!(focus(&windows), Some(n[3]));
    assert_eq!(stack(&windows).last(), Some(&n[3]));
    for n in n {
        windows.close(n);
    }
    assert_eq!(focus(&windows), None);
    windows.go_on(false);
    assert_eq!(focus(&windows), None);
}

/// Nobody types into a window that can't be seen at all.
#[test]
fn the_focus_brings_only_what_is_wholly_covered_to_the_front() {
    let (mut windows, n) = with(3);
    windows.fill(n[1]);
    windows.pop(n[1]);
    assert!(!windows.is_seen(n[0]));
    windows.go_to(n[0]);
    assert_eq!(stack(&windows), [n[2], n[1], n[0]]);
    // Now a part of the second one is free.
    windows.go_to(n[1]);
    assert_eq!(stack(&windows), [n[2], n[1], n[0]]);
    assert!(windows.is_seen(n[1]) && !windows.is_clear(n[1]));
}

/// A window that ends up wholly under others loses the focus to the topmost
/// one, however that came about.
#[test]
fn what_is_wholly_covered_has_no_focus() {
    // The third lies in the first one's column, lower down.
    let (mut windows, n) = with(3);
    windows.push(n[2]);
    assert!(!windows.is_seen(n[2]));
    assert_eq!(focus(&windows), Some(n[1]));
    // The second one is still seen behind the others, and keeps it.
    windows.push(n[1]);
    assert_eq!(focus(&windows), Some(n[1]));
    // Made small, and moved under another one.
    let (mut windows, n) = with(2);
    windows.go_to(n[0]);
    windows.begin(n[0], Change::Size);
    windows.go(-10_000, -10_000);
    windows.end(true);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.begin(n[0], Change::Move);
    windows.go(LARGE + 10, 50);
    windows.end(true);
    assert!(!windows.is_seen(n[0]));
    assert_eq!(focus(&windows), Some(n[1]));
    // It comes back with the focus.
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    assert!(windows.is_seen(n[0]));
}

#[test]
fn one_window_fills_the_room_and_goes_back() {
    let (mut windows, n) = with(2);
    let before = area(&windows, n[1]);
    windows.fill(n[1]);
    assert_eq!(area(&windows, n[1]), windows.room());
    windows.resize(1280, 800);
    assert_eq!(area(&windows, n[1]), Area::new(0, 30, 1280, 740));
    windows.resize(1024, 768);
    windows.fill(n[1]);
    assert_eq!(area(&windows, n[1]), before);
    // Whatever is moved no longer fills the room.
    windows.fill(n[1]);
    windows.begin(n[1], Change::Size);
    windows.go(-100, 0);
    windows.end(true);
    assert!(!windows.get(n[1]).unwrap().is_full());
}

#[test]
fn a_window_stays_until_its_new_place_is_kept() {
    let (mut windows, n) = with(1);
    let before = area(&windows, n[0]);
    windows.begin(n[0], Change::Move);
    windows.go(50, 10);
    let hollow = windows.hollow().unwrap();
    assert_eq!(area(&windows, n[0]), before);
    // It is as high as the room, so it can't go down.
    assert_eq!(hollow.area, Area { x: 50, ..before });
    windows.end(false);
    assert_eq!((area(&windows, n[0]), windows.hollow()), (before, None));

    windows.begin(n[0], Change::Size);
    windows.go(-10_000, -10_000);
    let least = Area::new(before.x, before.y, LEAST_WIDE, LEAST_HIGH);
    assert_eq!(windows.hollow().unwrap().area, least);
    windows.end(true);
    windows.begin(n[0], Change::Move);
    windows.go(10_000, 10_000);
    windows.end(true);
    let last = Area::new(1024 - LEAST_WIDE, 738 - LEAST_HIGH, LEAST_WIDE, LEAST_HIGH);
    assert_eq!(area(&windows, n[0]), last);
    // At the edge it grows no further, and its corner stays.
    windows.begin(n[0], Change::Size);
    windows.go(10, 10);
    assert_eq!(windows.hollow().unwrap().area, last);
}

/// Whether anything of a window is seen, found pixel by pixel.
fn seen(windows: &Windows, number: u32, step: usize) -> bool {
    let own = area(windows, number);
    (own.y..own.below()).step_by(step).any(|y| {
        (own.x..own.right())
            .step_by(step)
            .any(|x| windows.at(x, y).is_some_and(|w| w.number == number))
    })
}

fn check(windows: &Windows, (wide, high): (i32, i32), what: &str) {
    let room = Area::new(0, BAR, wide, high - BAR - BOTTOM);
    for w in windows.iter() {
        assert!(room.holds(&w.area) && !w.area.is_empty(), "{what}: {w:?}");
    }
    if let Some(hollow) = windows.hollow() {
        assert!(room.holds(&hollow.area), "{what}: {hollow:?}");
    }
    let any = windows.shown().next().is_some();
    assert_eq!(windows.focus().is_some(), any, "{what}");
    if let Some(w) = windows.focus() {
        // Or somebody would type into the dark.
        assert!(windows.is_seen(w.number), "{what}: {w:?} is covered");
    }
    assert!(windows.iter().count() <= WINDOWS);
}

#[test]
fn no_run_brings_a_window_outside() {
    let mut reached = Reached::default();
    for seed in 0..runs(200) {
        let mut r = Rng(seed);
        let screens = [
            (1024, 768),
            (1280, 800),
            (640, 480),
            (3840, 2160),
            (300, 200),
        ];
        let mut size = *r.pick(&screens);
        let mut windows = Windows::new(size.0, size.1);
        for step in 0..200 {
            let all: Vec<u32> = windows.iter().map(|w| w.number).collect();
            let one = if all.is_empty() { 7 } else { *r.pick(&all) };
            let by = |r: &mut Rng| r.below(4001) as i32 - 2000;
            let had = focus(&windows);
            let what = match r.below(16) {
                0..=2 => match windows.open(Holds::Pad(step)) {
                    Some(_) => "open",
                    None => "too many",
                },
                3 if r.one_in(4) => {
                    windows.open_behind(Holds::Console);
                    "behind"
                }
                3 => {
                    windows.close(one);
                    "close"
                }
                4 => {
                    windows.hide(one);
                    "hide"
                }
                5 => {
                    windows.show(one);
                    "show"
                }
                6 => {
                    windows.pop(one);
                    "pop"
                }
                7 => {
                    windows.push(one);
                    "push"
                }
                8 => {
                    windows.fill(one);
                    "fill"
                }
                9 => {
                    let change = *r.pick(&[Change::Move, Change::Size]);
                    windows.begin(one, change);
                    "begin"
                }
                10 | 11 => {
                    let (right, down) = (by(&mut r), by(&mut r));
                    windows.go(right, down);
                    "go"
                }
                12 => {
                    windows.end(r.one_in(2));
                    "end"
                }
                13 if r.one_in(4) => {
                    size = *r.pick(&screens);
                    windows.resize(size.0, size.1);
                    "resize"
                }
                13 => {
                    windows.go_to(one);
                    "go to"
                }
                14 if r.one_in(50) => {
                    windows.close_all();
                    "close all"
                }
                _ => {
                    windows.go_on(r.one_in(2));
                    "go on"
                }
            };
            reached.add(what);
            check(&windows, size, what);
            if let Some(had) = had
                && windows.focus().is_some_and(|w| w.number != had)
                && windows.get(had).is_some_and(|w| !w.is_hidden())
                && !windows.is_seen(had)
            {
                reached.add(format!("covered by {what}"));
            }
        }
        // The slow way agrees, on a screen that is small enough for it.
        if size.0 <= 300 {
            for w in windows.shown() {
                assert_eq!(windows.is_seen(w.number), seen(&windows, w.number, 1));
            }
            reached.add("looked at each pixel");
        }
    }
    reached.all(
        20,
        &[
            "open",
            "too many",
            "behind",
            "close",
            "hide",
            "show",
            "pop",
            "push",
            "fill",
            "begin",
            "go",
            "end",
            "resize",
            "close all",
            "covered by push",
            "covered by resize",
            "looked at each pixel",
        ],
    );
}
