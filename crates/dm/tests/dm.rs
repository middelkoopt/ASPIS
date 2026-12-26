// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Windows, keys, commands, the pointer and the alarm, as a person has them:
//! what is pressed, and what is on the screen then. The half of Display SVG
//! that takes keys is the real one, and the one that draws is the model.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::Action;
use aspis_dm::{
    limits::{PADS, WINDOWS},
    look::{BLUE, BROWN, GREEN, RED},
    pads::Mode,
    person::Up,
    windows::{Area, Holds},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{last, lines};
use stage::Stage;
use world::{DOWN, ENTER, ESCAPE, LEFT, NAME, RIGHT, TAB, UP, World, f, middle};

const SHIFT: u8 = 1;
const CONTROL: u8 = 2;
const A: u32 = 0x7_0004;

/// Somebody is logged in, with one pad.
fn new() -> World {
    let world = World::logged_in(Stage::small(1024, 768));
    world.check();
    world
}

/// The same with so many pads, of which the last one has the focus. The first
/// one has a shell.
fn with(pads: u32) -> World {
    let mut world = new();
    for _ in 1..pads {
        world.tap(f(1), SHIFT);
    }
    world.check();
    assert_eq!(world.pad(), pads);
    world
}

#[test]
fn the_four_pairs_come_in_their_order() {
    let w = with(5);
    let pairs: Vec<_> = (1..=5)
        .map(|pad| w.dm.windows().of(Holds::Pad(pad)).unwrap().pair)
        .collect();
    assert_eq!(pairs, [BROWN, GREEN, RED, BLUE, BROWN]);
    // And so the grounds of their documents.
    for (pad, pair) in (1..=4).zip([BROWN, GREEN, RED, BLUE]) {
        let surface = w.dm.canvas(pad).unwrap().surface().unwrap();
        let ground = world::drawn(w.document(surface)).remove(0);
        assert!(ground.contains(&format!("{:?}", pair.pale)), "{ground}");
    }
}

/// The first click gives a window the focus and does nothing else.
#[test]
fn a_window_is_clicked_before_it_gets_keys() {
    let mut w = with(2);
    w.types("second");
    w.click(middle(&w.area(1)));
    w.check();
    assert_eq!(w.pad(), 1);
    w.types("first");
    assert_eq!(w.input(), "first");
    // On the letters of the other one's line: its cursor stays at the end.
    w.click(w.place(2, "second", 2));
    w.types("!");
    assert_eq!(w.input(), "second!");
    // And the next click moves it.
    w.click(w.place(2, "second", 2));
    w.types("-");
    assert_eq!(w.input(), "se-cond!");
    // Moving the pointer over a window changes nothing.
    w.stage.point(PointerAction::MOVED, middle(&w.area(1)), 0);
    w.rest();
    assert_eq!(w.pad(), 2);
    // A frame does as well as what is in it.
    let frame = w.area(1);
    w.click((frame.x + 40, frame.y + 10));
    assert_eq!(w.pad(), 1);
    w.check();
}

/// However much a program writes, the alarm is lit once.
#[test]
fn the_alarm_is_lit_once_for_much_writing() {
    let mut w = with(2);
    let by = w.run_in(1);
    assert!(w.dm.alarm().is_none(), "dm's own words call nobody");
    w.write(by, "seen by all");
    w.rest();
    let root = w.dm.root().surface().unwrap();
    // Under another window now.
    w.command("wfull");
    let sent = w.stage.sent[&root].0;
    for nth in 0..500 {
        w.write(by, &format!("line {nth}"));
        if nth % 10 == 0 {
            w.rest();
        }
    }
    w.rest();
    assert_eq!(w.stage.sent[&root].0, sent + 1, "the root is drawn once");
    let called = w.dm.windows().get(w.dm.alarm().unwrap()).unwrap();
    assert_eq!(called.holds, Holds::Pad(1));
    w.check();
    // Accepted, and still covered: the next word lights it again.
    w.command("aa");
    assert!(w.dm.alarm().is_none());
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_some());
    w.command("ap");
    assert!(w.dm.alarm().is_none());
    assert_eq!(w.pad(), 1);
    // Now everybody sees it, so it needs no alarm.
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_none());
    // Hidden.
    w.command("wi");
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_some());
    w.command("ap");
    assert_eq!(w.pad(), 1);
    w.check();
}

#[test]
fn a_held_f10_closes_one_window() {
    let mut w = with(4);
    for left in [3, 2] {
        w.down(f(10), 0, "");
        for _ in 0..50 {
            w.stage.key(f(10), Action::Repeat, 0, "");
            w.rest();
        }
        assert_eq!(w.dm.windows().iter().len(), left);
        w.up(f(10));
        w.rest();
        w.check();
    }
}

/// Display SVG says that a key went up. If dm never hears that, F12 and a stream
/// that lost something make up for it.
#[test]
fn no_key_is_held_for_ever() {
    let mut w = new();
    let down = |w: &mut World| {
        w.hear(stage::Heard::Reserved {
            key: f(1),
            modifiers: SHIFT,
            down: true,
        });
        w.rest();
        w.dm.windows().iter().len()
    };
    assert_eq!((down(&mut w), down(&mut w)), (2, 2));
    w.hear(stage::Heard::Lost);
    assert_eq!((down(&mut w), down(&mut w)), (3, 3));
    w.f12();
    w.tap(ESCAPE, 0);
    assert_eq!((down(&mut w), down(&mut w)), (4, 4));
}

/// A program that runs isn't closed without a question, and nothing that was
/// typed into its pad answers it.
#[test]
fn closing_asks_if_a_program_runs() {
    let mut w = new();
    let by = w.shell(1);
    w.types("rm");
    // Enter right behind F10, before dm has had a turn, goes to the pad.
    w.down(f(10), 0, "");
    w.stage.key(ENTER, Action::Down, 0, "");
    w.rest();
    assert!(w.dm.asks());
    assert_eq!(w.pads.read(by, 0).unwrap().1, Some("rm"));
    assert!(w.said().contains("A program runs in Pad 1."));
    w.up(f(10));
    // Neither do letters, and none of them arrives anywhere.
    w.types("yes");
    w.tap(TAB, 0);
    w.check();
    assert!(w.dm.asks());
    w.tap(ESCAPE, 0);
    assert!(!w.dm.asks());
    assert_eq!((w.pad(), &*w.input()), (1, ""));
    // Another key of dm's is a no as well.
    w.tap(f(10), 0);
    w.tap(f(2), 0);
    assert!(!w.dm.asks());
    w.tap(ENTER, 0);
    assert_eq!(w.dm.windows().iter().len(), 1);
    // And now yes.
    w.tap(f(10), 0);
    w.tap(ENTER, 0);
    assert_eq!(w.dm.windows().iter().len(), 0);
    let state = w.pads.state(by).unwrap().unwrap();
    assert!(state.closed && state.stops == 0);
    w.check();
    // With -q it hears "stop" before.
    let mut w = new();
    let by = w.shell(1);
    w.tap(f(10), SHIFT);
    w.tap(ENTER, 0);
    let state = w.pads.state(by).unwrap().unwrap();
    assert!(state.closed && state.stops == 1);
    // What was begun and never ended is said elsewhere.
    let mut w = with(2);
    let by = w.run_in(1);
    w.pads.changing(by, b"dlt a").unwrap();
    w.command("tn");
    w.command("wc");
    w.tap(ENTER, 0);
    assert!(w.said().contains("dlt a"), "{}", w.said());
    assert!(w.said().contains("may or may not have happened"));
}

/// Whatever is held beside them.
#[test]
fn no_program_ever_gets_f12_or_a_function_key() {
    let mut w = new();
    let by = w.shell(1);
    w.pads.set_mode(by, Mode::Keys).unwrap();
    let mut after = 0;
    for modifiers in 0..=u8::MAX {
        for key in (1..=11).chain([12, 13, 24]) {
            // From F13 on the numbers go on elsewhere.
            let usage = if key > 12 { 0x7_005b + key } else { f(key) };
            w.down(usage, modifiers, "");
            w.up(usage);
        }
        w.rest();
        let (last, keys) = w.pads.keys(by, after).unwrap();
        assert_eq!(keys.count(), 0, "with {modifiers:#x}");
        after = last;
        assert_eq!(w.dm.person().up(), Up::Choices);
        w.tap(ESCAPE, 0);
        // Whatever they did: the pad with the program gets the keys again.
        w.command("wc");
        w.tap(ESCAPE, 0);
        let others = w.dm.windows().iter().len() - 1;
        for _ in 0..others {
            if w.pad() == 1 {
                w.command("tn");
            }
            w.command("wc");
        }
        assert_eq!(w.dm.windows().iter().len(), 1);
        if w.dm.windows().focus().is_none() {
            w.command("wi -w 1");
        }
        assert_eq!(w.pad(), 1);
    }
    // The program does get other keys.
    w.tap(A, 0);
    assert_eq!(w.pads.keys(by, after).unwrap().1.count(), 2);
}

#[test]
fn kd_changes_keys_until_the_logout_but_never_f12() {
    let mut w = with(2);
    for key in ["f12", "F12", "f12s"] {
        w.command(&format!("kd {key} wc"));
        assert_eq!(
            w.said(),
            "F12 is the attention key, and nothing changes it."
        );
    }
    w.f12();
    assert_eq!(w.dm.person().up(), Up::Choices);
    w.tap(ESCAPE, 0);
    w.command("kd f1 wc");
    assert!(w.said().contains("f1 stays tdm"));
    w.command("kd f5s wfull");
    w.tap(f(5), SHIFT);
    assert!(w.dm.windows().focus().unwrap().is_full());
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is wfull");
    w.command("kd f5s nonsense");
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is wfull");
    w.log_out();
    w.log_in();
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is free.");
}

#[test]
fn dms_line_takes_commands() {
    let mut w = new();
    w.types("in the pad");
    w.command("cp");
    assert_eq!(w.dm.windows().iter().len(), 2);
    // Whoever is done there types into a pad again.
    w.types("next");
    assert_eq!(w.input(), "next");
    w.command("nonsense");
    assert!(!w.said().is_empty());
    assert!(!w.dm.is_in_line());
    // Escape leaves, and so does a click into a window.
    w.tap(f(1), 0);
    w.types("half");
    w.tap(ESCAPE, 0);
    assert!(!w.dm.is_in_line());
    w.click((20, 768 - 10));
    assert!(w.dm.is_in_line());
    w.types("ha");
    w.click(middle(&w.area(1)));
    assert!(!w.dm.is_in_line());
    assert_eq!(w.input(), "in the pad");
    // F6 and F7 are for wherever the person types.
    w.tap(f(5), 0);
    w.tap(A, CONTROL);
    w.tap(f(6), 0);
    assert_eq!(w.dm.copied().text(), "in the pad");
    w.tap(f(1), 0);
    w.tap(f(7), 0);
    let line = w.dm.line().unwrap().pad().input().unwrap();
    assert_eq!(line.edit().text(), "in the pad");
    w.tap(ESCAPE, 0);
    assert_eq!(w.input(), "in the pad");
    w.check();
}

/// Help comes in one window of dm's own, which is only read.
#[test]
fn help_has_one_window() {
    let mut w = new();
    w.tap(f(9), SHIFT);
    assert_eq!(w.dm.windows().iter().len(), 2);
    let page = w.pad();
    assert!(w.seen().contains("Help"));
    w.types("x");
    assert!(w.pads.get(page).unwrap().text().input().is_none());
    // No shell gets it for a pad.
    let by = w.shell(9);
    assert!(w.pads.state(by).unwrap().is_none());
    assert!(!w.pads.get(page).unwrap().has_program());
    w.command("help keys");
    assert_eq!((w.pad(), w.dm.windows().iter().len()), (page, 2));
    assert!(w.seen().contains("The function keys"));
    let shown = lines(w.pads.get(page).unwrap());
    assert!(shown.iter().any(|(_, line)| line.contains("wfull")));
    w.command("wi");
    w.command("help wi");
    assert_eq!((w.pad(), w.dm.windows().iter().len()), (page, 2));
    w.check();
    // Closed without a question, and the next one opens a new one.
    w.command("wc");
    assert_eq!(w.dm.windows().iter().len(), 1);
    w.command("help");
    assert_ne!(w.pad(), page);
}

#[test]
fn hidden_windows_come_back_by_name() {
    let mut w = with(4);
    let by = w.run_in(2);
    w.pads.set_title(by, b"Letters to a friend").unwrap();
    w.rest();
    let focus = |w: &World| w.dm.windows().focus().map(|w| w.holds);
    for _ in 0..4 {
        w.command("wi");
        w.check();
    }
    assert_eq!(focus(&w), None);
    // The keys go to nobody but dm's line.
    w.types("lost");
    // Its own name stands in the bar, and no program's word.
    assert!(!w.seen().contains("Letters"));
    w.command("wi -w letters");
    assert_eq!(w.pad(), 2);
    w.command("wi -w 'pad 4'");
    assert_eq!(w.pad(), 4);
    w.command("wi -w pad");
    assert_eq!(
        w.said(),
        "Several are called so: Pad 1, Pad 3.",
        "{}",
        w.said()
    );
    w.command("wi -w 3");
    assert_eq!(w.pad(), 3);
    w.command("wi -w nobody");
    assert_eq!(w.said(), "No hidden window is called so.");
    w.command("wi -w");
    assert_eq!(w.pad(), 1);
    assert_eq!(w.input(), "");
    w.command("wi -w");
    assert_eq!(w.said(), "No window is hidden.");
    w.check();
}

#[test]
fn a_window_moves_and_grows_with_the_arrows() {
    let mut w = with(2);
    w.types("text");
    let before = w.area(2);
    w.tap(f(4), SHIFT);
    for _ in 0..3 {
        w.tap(LEFT, 0);
        w.tap(UP, 0);
        w.check();
    }
    w.tap(DOWN, 0);
    // It is still where it was, and only the hollow one moves.
    assert_eq!(w.area(2), before);
    assert_ne!(w.dm.windows().hollow().unwrap().area, before);
    w.types("nobody gets this");
    w.tap(ENTER, 0);
    let moved = w.area(2);
    assert!(moved.x < before.x && moved.wide == before.wide);
    w.tap(f(4), 0);
    w.tap(LEFT, 0);
    w.tap(LEFT, SHIFT);
    w.tap(RIGHT, SHIFT);
    w.tap(ENTER, 0);
    assert!(w.area(2).wide < moved.wide);
    w.check();
    let kept = w.area(2);
    w.tap(f(4), SHIFT);
    w.tap(LEFT, 0);
    w.tap(ESCAPE, 0);
    assert_eq!(w.area(2), kept);
    assert_eq!(w.input(), "text");
}

#[test]
fn the_screen_gets_another_size() {
    let mut w = with(3);
    for (wide, high) in [(640, 400), (1920, 1080), (1024, 768)] {
        w.stage.desk.set_screen(aspis_display_svg::Size {
            width: wide as u32,
            height: high as u32,
        });
        w.rest();
        assert_eq!(w.dm.screen(), (wide, high));
        w.check();
        w.command("wfull");
        let room = w.dm.windows().room();
        assert_eq!(w.dm.windows().focus().unwrap().area, room);
        w.check();
        w.command("wfull");
        w.check();
    }
}

#[test]
fn the_consoles_window_is_never_closed() {
    let mut w = World::new(Stage::small(1024, 768));
    w.logs = true;
    w.log_in();
    let console = w.stage.desk.console().unwrap();
    w.command("tn");
    assert_eq!(w.dm.windows().focus().unwrap().holds, Holds::Console);
    w.check();
    for command in ["xc", "dr", "pp 1", "/text/"] {
        w.command(command);
        assert!(w.said().contains("console"), "{command}: {}", w.said());
    }
    w.command("wc");
    assert!(w.said().contains("The console is only hidden."));
    assert_eq!(w.dm.windows().iter().len(), 2);
    assert!(!w.stage.is_shown(console));
    w.command("wi -w console");
    assert!(w.stage.is_shown(console));
    w.check();
}

#[test]
fn a_search_goes_on_in_steps() {
    let mut w = new();
    let by = w.shell(1);
    for nth in 0..2_000 {
        w.write(by, &format!("line {nth}"));
        w.stage.now += 1_000_000;
    }
    w.rest();
    w.command("\\line 777\\");
    assert!(w.seen().contains("line 777\n"), "{}", w.seen());
    w.check();
    w.command("/line 1500/");
    assert!(w.seen().contains("line 1500\n"));
    w.command("/not there/");
    assert_eq!(w.said(), "It isn't there.");
    w.command("pt");
    assert!(w.seen().contains("line 0\n"));
    w.command("pb");
    assert!(w.seen().contains("line 1999\n"));
    w.check();
}

#[test]
fn the_pointer_marks_scrolls_and_chooses() {
    let mut w = new();
    let by = w.shell(1);
    for nth in 100..200 {
        w.write(by, &format!("word{nth} and more"));
        w.stage.now += 10_000_000;
    }
    w.rest();
    // Dragged over letters, and copied.
    let from = w.place(1, "word199", 0);
    let to = w.place(1, "word199", 7);
    w.stage.point(PointerAction::DOWN, from, 0);
    w.stage.point(PointerAction::MOVED, to, 0);
    w.rest();
    w.stage.point(PointerAction::UP, to, 0);
    w.rest();
    w.check();
    w.tap(f(6), 0);
    assert_eq!(w.dm.copied().text(), "word199");
    w.command("pb");
    // The wheel.
    let at = middle(&w.area(1));
    assert!(!w.seen().contains("word150"));
    for _ in 0..20 {
        w.stage.point(PointerAction::WHEEL, at, 1);
        w.rest();
    }
    assert!(!w.seen().contains("word199"));
    w.check();
    for _ in 0..40 {
        w.stage.point(PointerAction::WHEEL, at, -1);
        w.rest();
    }
    assert!(w.seen().contains("word199"));
    // With the cursor up there the view stays. A click into the input line goes
    // back to the end.
    let area = w.area(1);
    w.click((area.x + 50, area.y + area.high - 10));
    // A name that is clicked goes into the input line.
    let span = aspis_pad::transcript::Span {
        text: b"notes",
        kind: aspis_pad::transcript::Kind::Path,
        names: Some(b"/home/notes"),
    };
    w.pads.write(w.stage.now, by, &[&[span]]).unwrap();
    w.rest();
    w.click(w.place(1, "notes", 2));
    assert!(w.input().contains("/home/notes"), "{}", w.input());
    w.check();
}

/// Sixteen windows, and no more. Every one of them can be used.
#[test]
fn there_are_sixteen_windows_at_most() {
    let mut w = with(PADS as u32);
    assert_eq!(w.dm.windows().iter().len(), WINDOWS);
    w.command("cp");
    assert_eq!(w.said(), "There are 16 windows, and no room for more.");
    w.command("help");
    assert_eq!(w.said(), "There are 16 windows, and no room for more.");
    for _ in 0..WINDOWS {
        w.command("tn");
        w.types("x");
        assert_eq!(w.input(), "x");
        w.command("wfull");
        w.check();
        w.command("wfull");
    }
    w.check();
}

/// A surface that ends by itself comes again, with all that was in it.
#[test]
fn a_surface_that_ends_comes_again() {
    let mut w = with(2);
    w.types("still here");
    let surfaces = [w.dm.canvas(2).unwrap().surface(), w.dm.root().surface()];
    for surface in surfaces.map(Option::unwrap) {
        w.stage.desk.close(stage::DM, surface).unwrap();
        w.hear(stage::Heard::Ended(surface));
        w.rest();
        // Without the root the screen was locked, or its pad was gone.
        if w.dm.person().up() != Up::Windows {
            w.f12();
        }
    }
    w.types("!");
    assert_eq!(w.input(), "still here!");
    assert!(w.seen().contains("still here!"));
}

/// What dm says is cut only while somebody works on.
#[test]
fn a_long_answer_is_whole_until_the_next_key() {
    let mut w = new();
    w.shell(1);
    w.tap(f(10), 0);
    assert!(w.seen().contains("Escape keeps it."), "{}", w.seen());
    w.tap(ESCAPE, 0);
    let area: Area = w.area(1);
    assert!(w.dm.windows().room().holds(&area));
    assert!(!w.seen().contains("Escape keeps it."));
    assert!(w.seen().contains(NAME));
    assert_eq!(last(w.pads.get(1).unwrap(), 1).len(), 1);
}
