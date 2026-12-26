// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The difference between two states of a surface, tried on Display SVG's real
//! documents: whatever is drawn after whatever, the document is the one that
//! the scene alone would give.

mod common;
#[path = "../../svg/tests/common/letters.rs"]
#[allow(dead_code, reason = "display-svg's tests use the rest")]
mod letters;

use std::collections::BTreeSet;

use aspis_display_svg::batch;
use aspis_dm::{
    look::{BLUE, BROWN, INK},
    scene::{Drawn, Scene, Way},
    windows::Area,
};
use aspis_svg::{Document, Handle, Kind, Op, ROOT, Size};
use common::{Reached, Rng, runs};

const SCREEN: Size = Size {
    width: 640,
    height: 480,
};
const MOST: usize = 48 << 10;

fn document() -> Document {
    Document::new(SCREEN, true)
}

fn apply(document: &mut Document, ops: &[Op<'_>]) {
    let letters = letters::console();
    let prepared = document.prepare(ops, 4 << 20, &letters);
    prepared.unwrap_or_else(|no| panic!("{no:?}")).keep();
}

/// All that a document has, in the order of drawing.
fn whole(document: &Document) -> Vec<(Handle, String)> {
    let mut all = Vec::new();
    let mut next: Vec<Handle> = vec![ROOT];
    while let Some(number) = next.pop() {
        let look = document.look(number).unwrap();
        all.push((number, format!("{look:?}")));
        let below: Vec<_> = document.children(number).collect();
        next.extend(below.iter().rev());
    }
    // None that lies nowhere.
    assert_eq!(all.len(), document.elements() + 1);
    all
}

fn redraw(scene: &Scene) -> Document {
    let mut document = document();
    if let Some(way) = Drawn::new().towards(scene, usize::MAX) {
        assert!(way.whole);
        apply(&mut document, &way.ops);
    }
    document
}

/// Something with groups, in which elements come, go, change and pass others.
fn any(random: &mut Rng) -> Scene {
    let mut scene = Scene::new();
    let mut groups = vec![ROOT];
    let mut numbers: Vec<Handle> = (1..=40).collect();
    let mut left = BTreeSet::new();
    for _ in 0..random.below(30) {
        // Mostly in the order of the numbers, so that much stays.
        let nth = match random.one_in(4) {
            true => random.below(numbers.len()),
            false => 0,
        };
        let number = numbers.remove(nth);
        if random.one_in(3) {
            left.insert(number);
            continue;
        }
        let into = *random.pick(&groups);
        let at = Area::new(
            random.below(3) as i32 * 10,
            5,
            1 + random.below(2) as i32,
            random.below(3) as i32,
        );
        let color = [INK, BLUE.dark, BROWN.pale][random.below(3)];
        let place = (at.x, 20);
        match number % 5 {
            0 => {
                scene.group(number, into, at.x, at.wide);
                groups.push(number);
            }
            1 => scene.rect(number, into, at, color),
            2 => scene.surface(number, into, at, 7 + random.below(2) as u64),
            3 => scene.path(number, into, place, &aspis_dm::look::BELL_SHAPE, color),
            _ => {
                let text = ["one", "two", ""][random.below(3)];
                let text = aspis_pad::wiped::Wiped::of(text).unwrap();
                scene.text(number, into, place, (color, random.one_in(2)), text);
            }
        }
    }
    scene
}

#[test]
fn a_difference_leads_to_what_a_full_redraw_gives() {
    let mut reached = Reached::default();
    for seed in 0..runs(300) {
        let mut random = Rng(seed);
        let mut document = document();
        let mut drawn = Drawn::new();
        for _ in 0..20 {
            let scene = any(&mut random);
            // Sometimes in small pieces, between which the next state may come.
            let most = *random.pick(&[MOST, 700, 1500]);
            loop {
                let Some(Way { ops, then, whole }) = drawn.towards(&scene, most) else {
                    reached.add("nothing to do");
                    break;
                };
                let octets = batch::write(&ops).expect("the interface has a form for it");
                assert!(octets.len() <= most, "longer than it says");
                assert!(!ops.is_empty(), "no way on");
                for op in &ops {
                    reached.add(match op {
                        Op::Create { .. } => "create",
                        Op::Remove { .. } => "remove",
                        Op::Insert { before: None, .. } => "insert at the end",
                        Op::Insert { .. } => "insert before",
                        _ => "set",
                    });
                }
                apply(&mut document, &ops);
                drawn = then;
                if whole {
                    break;
                }
                reached.add("cut");
                if random.one_in(4) {
                    reached.add("another state came");
                    break;
                }
            }
            if drawn.towards(&scene, MOST).is_none() {
                self::same(&document, &scene, seed);
            }
        }
    }
    reached.all(
        20,
        &[
            "nothing to do",
            "create",
            "remove",
            "insert at the end",
            "insert before",
            "set",
            "cut",
            "another state came",
        ],
    );
}

fn same(document: &Document, scene: &Scene, seed: u64) {
    assert_eq!(whole(document), whole(&redraw(scene)), "seed {seed}");
}

/// One window comes to the front of sixteen, and one moves.
#[test]
fn little_changes_are_little() {
    let windows = |order: &[u32], x: i32| {
        let mut scene = Scene::new();
        for number in order {
            let place = if *number == 5 { x } else { 0 };
            scene.group(number * 10, ROOT, place, 0);
            scene.rect(number * 10 + 1, number * 10, Area::new(0, 0, 9, 9), INK);
        }
        scene
    };
    let order: Vec<u32> = (1..=16).collect();
    let first = windows(&order, 0);
    let drawn = Drawn::new().towards(&first, MOST).unwrap().then;
    let mut front = order.clone();
    front.remove(2);
    front.push(3);
    let popped = windows(&front, 0);
    let ops = drawn.towards(&popped, MOST).unwrap().ops;
    assert!(matches!(
        ops[..],
        [Op::Insert {
            element: 30,
            before: None,
            ..
        }]
    ));
    let moved = windows(&order, 50);
    let ops = drawn.towards(&moved, MOST).unwrap().ops;
    assert!(matches!(ops[..], [Op::Set { element: 50, .. }]));
    assert!(drawn.towards(&first, MOST).is_none());
}

/// What an element is belongs to its number. One that is another thing now is
/// made anew.
#[test]
fn a_number_can_be_used_for_another_thing() {
    let mut scene = Scene::new();
    scene.group(1, ROOT, 0, 0);
    scene.rect(2, 1, Area::new(0, 0, 9, 9), INK);
    let mut document = redraw(&scene);
    let drawn = Drawn::new().towards(&scene, MOST).unwrap().then;
    let mut other = Scene::new();
    other.rect(1, ROOT, Area::new(0, 0, 9, 9), INK);
    other.rect(2, ROOT, Area::new(0, 0, 9, 9), INK);
    let way = drawn.towards(&other, MOST).unwrap();
    apply(&mut document, &way.ops);
    assert_eq!(document.look(1).unwrap().kind, Kind::Rect);
    same(&document, &other, 0);
}

/// Neither says what stands there.
#[test]
fn no_text_is_shown_by_debug() {
    let mut scene = Scene::new();
    scene.letters(1, ROOT, (0, 0), INK, "correct horse");
    let said = format!("{scene:?}");
    assert!(
        !said.contains("horse") && said.contains("13 octets"),
        "{said}"
    );
}
