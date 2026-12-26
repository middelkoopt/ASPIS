// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What stands on the screen when the window manager doesn't come back: one
//! fixed sentence, after its time and not before, until somebody opens the
//! screen again.

mod stage;

use aspis_display_svg::{
    Action, Key, Kind, MANAGER, Mode, NotDone, Owner, Pictures, Refusal, Size, Svg, cell_height,
    limits::{GONE_AFTER, MADE, SECOND},
    look::{GONE_COLOR, GONE_SAYS},
};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use aspis_raster::{Color, Format, PixelRect};
use aspis_svg::{Attribute, TextAnchor, Tools};
use stage::{DM, F12, Letters, Random, Stage, line, moved, n, real, rect, set};

type Real = Stage<Svg<Letters>>;

const SCREEN: Size = Size {
    width: 1024,
    height: 768,
};
const SMALL: Size = Size {
    width: 640,
    height: 480,
};
/// When its window manager ends, in these tests.
const ENDS: u64 = 1000 * SECOND;

fn stage(size: Size) -> Real {
    let tools = Tools::new(real()).unwrap();
    Stage::new(Pictures::new(tools, Format::Bgrx8888), size)
}

/// An open screen with a root document that is red.
fn red() -> (Real, u64) {
    let mut s = stage(SCREEN);
    s.open();
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    let all = PixelRect::new(0, 0, 1024, 768);
    s.change(root, &rect(1, all, Color::rgb(255, 0, 0)))
        .unwrap();
    s.rest();
    assert_eq!(&s.easel.front(5, 5, 6)[..3], [0, 0, 255]);
    (s, root)
}

fn again(session: u64) -> Owner<u8> {
    Owner {
        badge: DM + session,
        session,
        grant: 1,
    }
}

/// The window manager's session is over.
fn ends(s: &mut Real) {
    s.desk.settle(|_| false, |_| false);
    assert_eq!(s.desk.manager(), None);
    s.rest();
}

fn picture(s: &Real, size: Size) -> Vec<u8> {
    let row = |y| s.easel.front(y as i32, 0, size.width as i32);
    (0..size.height).flat_map(row).copied().collect()
}

/// Black but for the sentence, as a window manager would draw it.
fn wanted(size: Size) -> Vec<u8> {
    let mut s = stage(size);
    s.open();
    let root = s.make(MANAGER, Kind::Root, size).unwrap();
    let (x, y) = (size.width as i32 / 2, size.height as i32 / 2);
    let mut ops = line(1, x, y, GONE_SAYS, GONE_COLOR);
    ops.push(set(1, Attribute::TextAnchor(TextAnchor::Middle)));
    let height = cell_height(size.width) as i32;
    ops.push(set(1, Attribute::FontSize(n(height))));
    s.change(root, &ops).unwrap();
    s.rest();
    picture(&s, size)
}

fn is_black(s: &Real) -> bool {
    picture(s, SCREEN)
        .chunks(4)
        .all(|p| p.iter().take(3).all(|c| *c == 0))
}

#[test]
fn after_thirty_seconds_the_sentence_stands_alone() {
    let (mut s, _) = red();
    assert_eq!(s.desk.alone(ENDS), None, "there is one");
    ends(&mut s);
    assert!(is_black(&s));
    let due = ENDS + GONE_AFTER;
    assert_eq!(GONE_AFTER, 30 * SECOND);
    assert_eq!(s.desk.alone(ENDS), Some(due));
    assert_eq!(s.desk.alone(due - SECOND / 10), Some(due));
    s.rest();
    assert!(is_black(&s), "29.9 s are not 30");
    assert_eq!(s.desk.alone(due), None);
    s.rest();
    let said = picture(&s, SCREEN);
    assert!(said == wanted(SCREEN));
    // All 57 letters are on the screen, in the middle.
    let lit = |x: usize| (0..768).any(|y| said[(y * 1024 + x) * 4] != 0);
    let columns: Vec<_> = (0..1024).filter(|x| lit(*x)).collect();
    let (first, last) = (columns[0], columns[columns.len() - 1]);
    assert!(first > 200 && last < 824, "{first} to {last}");
    assert!((first + last).abs_diff(1023) < 8, "{first} to {last}");
}

/// Neither a key, nor the attention key, nor the pointer changes a pixel or is
/// anybody's.
#[test]
fn nothing_that_a_person_does_changes_it() {
    let (mut s, _) = red();
    s.desk.point(moved(500, 380));
    ends(&mut s);
    s.studio.time(1);
    assert_eq!(s.studio.arrow(), Some((500, 380)));
    s.desk.alone(ENDS);
    s.desk.alone(ENDS + GONE_AFTER);
    s.rest();
    let said = picture(&s, SCREEN);
    s.studio.time(1);
    assert_eq!(s.studio.arrow(), None, "the arrow goes");
    for usage in [0x7_0004, F12, 0x7_0004, 0x7_0043] {
        for action in [Action::Down, Action::Repeat, Action::Up] {
            s.desk
                .key(&Key::new(usage, action, Modifiers(0), "").unwrap());
            assert_eq!(s.desk.target(), None);
        }
    }
    for action in [
        PointerAction::MOVED,
        PointerAction::DOWN,
        PointerAction::UP,
        PointerAction::WHEEL,
    ] {
        let mut p = moved(512, 380);
        p.action = action;
        p.button = u16::from(matches!(action, PointerAction::DOWN | PointerAction::UP));
        s.desk.point(p);
        s.talk();
        s.studio.time(2);
        assert_eq!(s.studio.arrow(), None);
    }
    s.desk.settle(|_| false, |_| false);
    s.rest();
    assert_eq!(s.desk.alone(ENDS + 2 * GONE_AFTER), None);
    s.rest();
    assert!(picture(&s, SCREEN) == said);
    // Nobody may ask about its surface as the window manager.
    let its = s.desk.surfaces().last().unwrap();
    assert_eq!(s.desk.close(DM, its), Err(NotDone::NotTheWindowManager));
}

/// One that comes back in time never sees it, and a second loss has its own 30
/// seconds.
#[test]
fn a_new_run_takes_it_away() {
    let (mut s, _) = red();
    ends(&mut s);
    let due = ENDS + GONE_AFTER;
    s.desk.alone(ENDS);
    s.desk.open(again(2)).unwrap();
    assert_eq!(s.desk.alone(due), None);
    s.rest();
    assert!(is_black(&s));
    assert_eq!(s.desk.surfaces().count(), 0);

    ends(&mut s);
    let ends_again = due + 7;
    assert_eq!(s.desk.alone(ends_again), Some(ends_again + GONE_AFTER));
    assert_eq!(s.desk.alone(ends_again + GONE_AFTER), None);
    s.rest();
    assert!(picture(&s, SCREEN) == wanted(SCREEN));

    // It has the whole screen again, as the first had.
    let by = again(3);
    s.desk.open(by).unwrap();
    s.rest();
    assert!(is_black(&s));
    assert_eq!(s.desk.mode(), Mode::Locked);
    let root = s.desk.create(by.badge, MANAGER, Some(Kind::Root), SCREEN);
    let root = root.unwrap();
    for _ in 1..MADE {
        let made = s.desk.create(
            by.badge,
            1,
            Some(Kind::Window),
            Size {
                width: 8,
                height: 8,
            },
        );
        made.unwrap();
    }
    let all = PixelRect::new(0, 0, 1024, 768);
    s.change(root, &rect(1, all, Color::rgb(0, 0, 255)))
        .unwrap();
    s.rest();
    assert_eq!(&s.easel.front(5, 5, 6)[..3], [255, 0, 0]);
}

/// The screen's size may change before it is said, and while it stands there.
#[test]
fn it_is_in_the_middle_of_a_new_size() {
    let (mut s, _) = red();
    ends(&mut s);
    s.desk.alone(ENDS);
    s.desk.alone(ENDS + GONE_AFTER);
    s.rest();
    s.desk.set_screen(SMALL);
    s.desk.alone(ENDS + GONE_AFTER + 1);
    s.rest();
    assert!(picture(&s, SMALL) == wanted(SMALL));
    assert_eq!(s.desk.surfaces().count(), 1);
}

/// With no window manager yet the screen is the kernel's.
#[test]
fn a_screen_that_nobody_ever_opened_says_nothing() {
    let mut desk = aspis_display_svg::Desk::<u8>::new();
    desk.set_screen(SCREEN);
    for i in 0..100 {
        assert_eq!(desk.alone(i * SECOND), None);
    }
    assert_eq!(desk.surfaces().count(), 0);
    while let Some(m) = desk.next_message() {
        assert!(!matches!(m, aspis_display_svg::ToStudio::Create { .. }));
    }
}

/// The window manager ends with all the surfaces that there can be, whose
/// places are free only once their sessions are ended and the studio has let go
/// of them. It is said a little later then.
#[test]
fn it_waits_for_a_place() {
    let (mut s, _) = red();
    for _ in 1..MADE {
        s.make(
            1,
            Kind::Window,
            Size {
                width: 8,
                height: 8,
            },
        )
        .unwrap();
    }
    s.desk.make_console(SCREEN).unwrap();
    s.desk.settle(|_| false, |_| false);
    s.desk.alone(ENDS);
    let due = ENDS + GONE_AFTER;
    assert_eq!(s.desk.alone(due), Some(due + SECOND / 10));
    s.rest();
    assert_eq!(s.desk.alone(due + SECOND / 10), None);
    s.rest();
    assert!(picture(&s, SCREEN) == wanted(SCREEN));
}

/// Whoever held a surface of the last run has no way to this one.
#[test]
fn nobody_holds_it() {
    let (mut s, root) = red();
    ends(&mut s);
    s.desk.alone(ENDS);
    s.desk.alone(ENDS + GONE_AFTER);
    s.rest();
    let asked = s.desk.change(ENDS + 2 * GONE_AFTER, root, 2, &[]);
    assert_eq!(asked, Err(Refusal::NoSuchSurface));
}

/// Window managers come and go at any time, with a root document or without,
/// while somebody types and points and the screen changes its size. Whenever all
/// is done, a screen without a window manager is black before its 30 seconds,
/// and has the sentence alone after them.
#[test]
fn it_stands_there_whenever_it_should_and_never_else() {
    const SIZES: [Size; 2] = [
        Size {
            width: 640,
            height: 40,
        },
        Size {
            width: 560,
            height: 64,
        },
    ];
    let wanted = SIZES.map(wanted);
    let (mut said, mut black) = (0, 0);
    for seed in 0..100 {
        let mut r = Random(seed);
        let mut which = 0;
        let mut s = stage(SIZES[which]);
        let mut session = 1;
        let mut now = 5 * SECOND;
        let mut gone_since = None;
        for step in 0..60 {
            match r.below(10) {
                0 => {
                    session += 1;
                    let by = again(session);
                    s.desk.open(by).unwrap();
                    gone_since = None;
                    if r.one_in(2) {
                        let made = s
                            .desk
                            .create(by.badge, MANAGER, Some(Kind::Root), SIZES[which]);
                        let all = PixelRect::new(0, 0, 640, 64);
                        let red = rect(1, all, Color::rgb(255, 0, 0));
                        s.change(made.unwrap(), &red).unwrap();
                    }
                }
                1 | 2 => {
                    s.desk.settle(|_| false, |_| true);
                    gone_since = gone_since.or(Some(now));
                }
                3 => {
                    which = 1 - which;
                    s.desk.set_screen(SIZES[which]);
                }
                4 => s.press(),
                5 => s.desk.point(moved(r.within(0, 700), 20)),
                _ => now += r.below(20) * SECOND,
            }
            let next = s.desk.alone(now);
            let due = gone_since.map(|since| since + GONE_AFTER);
            assert_eq!(next, due.filter(|due| *due > now), "{seed}, {step}");
            if r.one_in(3) {
                continue;
            }
            s.rest();
            let Some(due) = due else { continue };
            let is = picture(&s, SIZES[which]);
            if due <= now {
                assert!(is == wanted[which], "{seed}, {step}");
                said += 1;
            } else {
                assert!(is.chunks(4).all(|p| p[..3] == [0; 3]), "{seed}, {step}");
                black += 1;
            }
        }
    }
    assert!(said > 200 && black > 200, "{said}, {black}");
}
