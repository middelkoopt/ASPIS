// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pad and its program, one rule after another.

mod common;

use aspis_dm::{
    limits::{DRAW_EVERY, KEYS_AT_ONCE, KEYS_WAIT, PADS, PROGRAMS, TITLE, WRITES},
    pads::{By, For, Mode, NotMade, OnePad, Pads, Refusal},
    typed::{Action as Pressed, Key, Typed},
};
use aspis_pad::{
    copied::Copied,
    limits as text,
    pad::Done,
    taste::Action,
    transcript::{NotReplaced, Span, Who},
    view::{At, Size},
};
use common::{MILLISECOND, SECOND, SIZE, last, lines};

fn by(program: u16, session: u64) -> By {
    By { program, session }
}

const SHELL: By = By {
    program: 1,
    session: 1,
};

/// A shell with a pad.
fn one() -> (Pads, u32) {
    let mut pads = Pads::new();
    let pad = pads.create(For::Shell, SIZE).unwrap();
    pads.open(0, SHELL, true).unwrap();
    (pads, pad)
}

fn write(pads: &mut Pads, by: By, text: &str) -> Result<u64, Refusal> {
    pads.write(0, by, &[&[Span::plain(text.as_bytes())]])
}

fn enter(pads: &mut Pads, pad: u32, line: &str) {
    pads.with(pad, |p| p.type_text(line)).unwrap().unwrap();
    let done = pads.act(pad, Action::Enter, &mut Copied::new());
    assert_eq!(done, Some(Ok(Done::Entered)));
}

fn read(pads: &mut Pads, by: By, after: u64) -> (u64, Option<String>) {
    let (number, line) = pads.read(by, after).unwrap();
    (number, line.map(str::to_owned))
}

fn key(usage: u32, text: &str) -> Key {
    Key::new(usage, Pressed::Down, 0, text).unwrap()
}

fn dm(text: &str) -> (Who, String) {
    (Who::Dm, text.into())
}

fn pad(pads: &Pads, number: u32) -> &OnePad {
    pads.get(number).unwrap()
}

#[test]
fn a_new_pad_begins_with_the_versions_name() {
    let mut pads = Pads::new();
    for number in 1..=2 {
        assert_eq!(pads.create(For::Shell, SIZE), Ok(number));
        assert_eq!(lines(pad(&pads, number)), [dm(aspis_version::NAME)]);
    }
    let mut clients: Vec<_> = pads.iter().map(OnePad::client).collect();
    clients.dedup();
    assert_eq!(clients.len(), 2);
    assert!(clients.iter().all(|c| *c != 0 && *c != u32::MAX));
}

#[test]
fn there_are_so_many_and_no_more() {
    let mut pads = Pads::new();
    for _ in 0..PADS {
        pads.create(For::Shell, SIZE).unwrap();
    }
    assert_eq!(pads.create(For::Shell, SIZE), Err(NotMade::TooMany));
    pads.close(3);
    assert_eq!(pads.create(For::Shell, SIZE), Ok(PADS as u32 + 1));
    for program in 0..PROGRAMS as u16 {
        pads.open(0, by(program, 1), true).unwrap();
    }
    let more = pads.open(0, by(99, 1), true);
    assert_eq!(more, Err(Refusal::TooManyPrograms));
}

/// A shell waits for a pad without an error, and is woken when it has one.
#[test]
fn a_shell_waits_for_its_first_pad() {
    let mut pads = Pads::new();
    assert_eq!(pads.state(SHELL), Err(Refusal::NotCurrent));
    let place = pads.open(0, SHELL, true).unwrap();
    assert_eq!(pads.state(SHELL), Ok(None));
    assert_eq!(write(&mut pads, SHELL, "x"), Err(Refusal::NoPad));
    assert_eq!(pads.next_wake(), None);
    let number = pads.create(For::Shell, SIZE).unwrap();
    assert_eq!(pads.next_wake(), place);
    assert_eq!(pads.next_wake(), None);
    let state = pads.state(SHELL).unwrap().unwrap();
    assert_eq!(
        (state.number, state.columns, state.rows, state.closed),
        // The input line has a row of its own.
        (number, SIZE.columns, SIZE.rows + 1, false)
    );
    // A pad for one program isn't any shell's.
    pads.open(0, by(2, 2), true).unwrap();
    pads.create(For::Program(7), SIZE).unwrap();
    assert_eq!(pads.state(by(2, 2)), Ok(None));
    pads.open(0, by(7, 3), false).unwrap();
    assert!(pads.state(by(7, 3)).unwrap().is_some());
}

/// A program that isn't a shell gets no pad that is for one.
#[test]
fn only_a_shell_gets_a_shells_pad() {
    let mut pads = Pads::new();
    pads.create(For::Shell, SIZE).unwrap();
    pads.open(0, by(5, 1), false).unwrap();
    assert_eq!(pads.state(by(5, 1)), Ok(None));
}

#[test]
fn a_newer_session_takes_over() {
    let (mut pads, number) = one();
    assert_eq!(pads.open(0, SHELL, true), Ok(None));
    write(&mut pads, SHELL, "before").unwrap();
    pads.changing(SHELL, b"crd lab/x").unwrap();
    let newer = by(1, 5);
    assert_eq!(pads.open(0, newer, true), Ok(Some(0)));
    for refused in [
        write(&mut pads, SHELL, "late").err(),
        pads.state(SHELL).err(),
        pads.read(SHELL, 0).err(),
        pads.open(0, SHELL, true).err(),
    ] {
        assert_eq!(refused, Some(Refusal::NotCurrent));
    }
    assert_eq!(pads.state(newer).unwrap().unwrap().number, number);
    assert_eq!(
        last(pad(&pads, number), 4),
        [
            (Who::Program, "before".into()),
            (Who::Program, "?? crd lab/x".into()),
            dm("It may or may not have happened. The shell ended before it said."),
            dm("The shell has ended."),
        ]
    );
}

/// The next shell gets the same pad with all that is written there, and nothing
/// that was the last one's to do.
#[test]
fn the_next_shell_goes_on_in_the_same_pad() {
    let (mut pads, number) = one();
    pads.set_title(SHELL, b"mine").unwrap();
    pads.set_prompt(SHELL, b"$ ").unwrap();
    pads.set_mode(SHELL, Mode::Keys).unwrap();
    let change = pads.changing(SHELL, b"dlf x").unwrap();
    pads.changed(SHELL, change).unwrap();
    enter(&mut pads, number, "ld");
    enter(&mut pads, number, "dlf y");
    enter(&mut pads, number, "dlf z");
    assert_eq!(read(&mut pads, SHELL, 0), (1, Some("ld".into())));
    pads.with(number, |p| p.type_text("begun"))
        .unwrap()
        .unwrap();
    pads.ended(0, 1);
    let ended = pad(&pads, number);
    assert_eq!(
        last(ended, 6),
        [
            (Who::Person, "$ ld".into()),
            (Who::Person, "$ dlf y".into()),
            (Who::Person, "$ dlf z".into()),
            dm("These lines were typed ahead, and they weren't run."),
            dm("The shell has ended."),
            dm("The next shell starts in at most 2 seconds."),
        ]
    );
    assert_eq!((ended.title(), ended.mode()), ("", Mode::Line));
    assert!(!ended.has_program());
    let next = by(2, 9);
    pads.open(0, next, true).unwrap();
    let state = pads.state(next).unwrap().unwrap();
    assert_eq!((state.number, state.waiting, state.stops), (number, 0, 0));
    assert_eq!(read(&mut pads, next, 0), (0, None));
    // What was being typed is a person's, and stays.
    assert_eq!(pads.input(next).unwrap().1, "begun");
    // Nothing of the run before can be replaced.
    let first = pad(&pads, number).text().transcript().end() - 1;
    let not = pads.replace(0, next, first, &[]);
    assert_eq!(not, Err(Refusal::NotReplaced(NotReplaced::NotIts)));
}

#[test]
fn a_line_is_given_until_the_next_is_asked_for() {
    let (mut pads, number) = one();
    enter(&mut pads, number, "one");
    while pads.next_wake().is_some() {}
    enter(&mut pads, number, "two");
    assert_eq!(pads.next_wake(), Some(0));
    for _ in 0..2 {
        assert_eq!(read(&mut pads, SHELL, 0), (1, Some("one".into())));
    }
    assert_eq!(read(&mut pads, SHELL, 1), (2, Some("two".into())));
    let wrong = Err(Refusal::WrongNumber { last: 2 });
    assert_eq!(pads.read(SHELL, 0), wrong);
    assert_eq!(pads.read(SHELL, 3), wrong);
    assert_eq!(read(&mut pads, SHELL, 2), (2, None));
    // It is wiped now.
    assert_eq!(pads.read(SHELL, 1), wrong);
    assert_eq!(pads.read(SHELL, u64::MAX), wrong);
    assert_eq!(read(&mut pads, SHELL, 2), (2, None));
}

#[test]
fn keys_go_to_a_program_that_wants_them() {
    let (mut pads, number) = one();
    let a = key(0x0007_0004, "a");
    assert!(!pads.key(number, &a), "it is in line mode");
    pads.set_mode(SHELL, Mode::Keys).unwrap();
    pads.all_up(number);
    for n in 0..KEYS_AT_ONCE + 1 {
        let text = (b'a' + n as u8) as char;
        assert!(pads.key(number, &key(4, &text.to_string())));
    }
    // The system's never do.
    for f in (0x3a..=0x45).chain(0x68..=0x73) {
        assert!(!pads.key(number, &key(0x0007_0000 + f, "")));
    }
    pads.all_up(number);
    pads.all_up(number);
    let mut told = |after| {
        let (number, typed) = pads.keys(SHELL, after)?;
        let typed: Vec<_> = typed
            .map(|t| match t {
                Typed::Key(key) => key.text().to_owned(),
                Typed::AllUp { lost } => format!("up {lost}"),
            })
            .collect();
        Ok((number, typed.concat()))
    };
    for _ in 0..2 {
        assert_eq!(told(0), Ok((12, "abcdefghijkl".into())));
    }
    assert_eq!(told(5), Err(Refusal::WrongNumber { last: 12 }));
    assert_eq!(told(12), Ok((14, "mup false".into())));
    assert_eq!(told(14), Ok((14, "".into())));
    assert_eq!(told(12), Err(Refusal::WrongNumber { last: 14 }));
}

/// Of keys that nobody takes there are so many, and then the program hears that
/// some are lost before it gets another.
#[test]
fn keys_that_nobody_takes_are_lost_and_that_is_said() {
    let (mut pads, number) = one();
    pads.set_mode(SHELL, Mode::Keys).unwrap();
    let before = pads.memory();
    for _ in 0..3 * KEYS_WAIT {
        pads.key(number, &key(4, "a"));
    }
    pads.all_up(number);
    assert_eq!(pads.memory(), before);
    let (mut after, mut keys, mut lost) = (0, 0, 0);
    loop {
        let (number, typed) = pads.keys(SHELL, after).unwrap();
        for t in typed {
            match t {
                Typed::Key(_) => {
                    assert_eq!(lost, 0);
                    keys += 1;
                }
                Typed::AllUp { lost: true } => lost += 1,
                Typed::AllUp { lost: false } => panic!(),
            }
        }
        if number == after {
            break;
        }
        after = number;
    }
    assert_eq!((keys, lost), (KEYS_WAIT, 1));
    pads.key(number, &key(4, "b"));
    assert_eq!(pads.keys(SHELL, after).unwrap().0, after + 1);
    // A program that takes lines again has no old keys when it comes back.
    pads.set_mode(SHELL, Mode::Line).unwrap();
    pads.set_mode(SHELL, Mode::Keys).unwrap();
    assert_eq!(pads.keys(SHELL, after + 1).unwrap().1.count(), 0);
}

#[test]
fn a_flood_is_held_back() {
    let (mut pads, _) = one();
    let line = [b'x'; 4_096];
    let lines: Vec<&[Span<'_>]> = vec![&[]; 0];
    assert!(pads.write(0, SHELL, &lines).is_ok());
    let spans = [Span::plain(&line)];
    let batch = [&spans[..]; 32];
    // 128 KiB each: twice, and then one each eighth of a second.
    assert!(pads.write(0, SHELL, &batch).is_ok());
    assert!(pads.write(0, SHELL, &batch).is_ok());
    let eighth = SECOND / 8;
    assert_eq!(
        pads.write(0, SHELL, &batch),
        Err(Refusal::HeldBack { after: eighth })
    );
    assert!(pads.write(eighth - 1, SHELL, &batch).is_err());
    assert!(pads.write(eighth, SHELL, &batch).is_ok());
    // Lines without a text cost something too, and so do replaced ones.
    let empty: [&[Span<'_>]; 32] = [&[]; 32];
    let count = (0..).take_while(|_| pads.write(SECOND, SHELL, &empty).is_ok());
    // Each call's time is rounded up.
    let most = WRITES.burst as usize / (32 * 16);
    assert!((most - 1..=most).contains(&count.count()));
    let first = pads.write(SECOND, SHELL, &[]).unwrap();
    let count = (0..99).take_while(|_| pads.replace(SECOND, SHELL, first, &[]).is_ok());
    assert!(count.count() <= 32);
    // The next run has no burst of its own.
    pads.open(0, by(1, 2), true).unwrap();
    let held = pads.write(SECOND, by(1, 2), &batch);
    assert!(matches!(held, Err(Refusal::HeldBack { .. })));
}

/// The longest call that the interface allows can be made after a rest.
#[test]
fn the_longest_call_is_taken() {
    let (mut pads, _) = one();
    let octets = [b'x'; 4_096];
    let spans = [Span {
        names: Some(&octets),
        ..Span::plain(&octets)
    }];
    let batch = [&spans[..]; 32];
    for n in 0..3 {
        assert!(pads.write(n * SECOND, SHELL, &batch).is_ok());
    }
}

#[test]
fn each_pad_is_drawn_so_often_and_in_turn() {
    let (mut pads, first) = one();
    let second = pads.create(For::Shell, SIZE).unwrap();
    let quiet = pads.create(For::Shell, SIZE).unwrap();
    pads.open(0, by(2, 2), true).unwrap();
    let mut drawn = vec![];
    for ms in 0..1_000 {
        let now = ms * MILLISECOND;
        write(&mut pads, SHELL, "x").ok();
        write(&mut pads, by(2, 2), "x").ok();
        while let Some(pad) = pads.draw(now) {
            drawn.push(pad);
        }
        assert!(pads.next_draw().is_none_or(|at| at > now));
    }
    let count = |of| drawn.iter().filter(|pad| **pad == of).count();
    // The writes end at a burst of lines, or there would be 30.
    assert!((25..=30).contains(&count(first)), "{}", count(first));
    assert_eq!(count(first), count(second));
    assert_eq!(count(quiet), 1);
    // Three that are due come one after another.
    let now = 2 * SECOND;
    for pad in [first, second, quiet] {
        pads.with(pad, |_| ()).unwrap();
    }
    let turn: Vec<_> = (0..3).filter_map(|_| pads.draw(now)).collect();
    let mut sorted = turn.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [first, second, quiet], "{turn:?}");
    pads.with(first, |_| ());
    assert_eq!(pads.draw(now), None);
    assert_eq!(pads.next_draw(), Some(now + DRAW_EVERY));
}

/// Even if dm has the time for one at a time, none is left out.
#[test]
fn no_pad_keeps_another_from_being_drawn() {
    let mut pads = Pads::new();
    let all = [(); 3].map(|()| pads.create(For::Shell, SIZE).unwrap());
    let turn = (1..=9).map(|n| {
        for pad in all {
            pads.with(pad, |_| ()).unwrap();
        }
        pads.draw(n * SECOND).unwrap()
    });
    assert_eq!(turn.collect::<Vec<_>>(), [all, all, all].concat());
}

#[test]
fn a_title_and_a_prompt_are_clean_and_cut() {
    let (mut pads, number) = one();
    pads.set_title(SHELL, b"a\x1b[2J\n\xff\tb").unwrap();
    let mark = '\u{fffd}';
    let clean = format!("a{mark}[2J{mark}{mark} b");
    assert_eq!(pad(&pads, number).title(), clean);
    pads.set_title(SHELL, &[0xff; TITLE]).unwrap();
    let title = pad(&pads, number).title();
    assert!(title.len() <= TITLE && title.chars().all(|c| c == mark));
    pads.set_prompt(SHELL, &[0xff; text::PROMPT]).unwrap();
    enter(&mut pads, number, "x");
    pads.read(SHELL, 0).unwrap();
    let (who, line) = last(pad(&pads, number), 1).remove(0);
    assert_eq!(who, Who::Person);
    assert!(line.len() <= text::PROMPT + 1 && line.ends_with('x'));
}

#[test]
fn stop_and_tab_are_counted() {
    let (mut pads, number) = one();
    while pads.next_wake().is_some() {}
    let copied = &mut Copied::new();
    for (action, stops, tabs) in [
        (Action::Stop, 1, 0),
        (Action::Complete, 1, 1),
        (Action::Stop, 2, 1),
    ] {
        pads.act(number, action, copied).unwrap().unwrap();
        assert_eq!(pads.next_wake(), Some(0));
        let state = pads.state(SHELL).unwrap().unwrap();
        assert_eq!((state.stops, state.tabs), (stops, tabs));
    }
    let count = lines(pad(&pads, number)).len();
    pads.stopped(SHELL, 1).unwrap();
    pads.stopped(SHELL, 1).unwrap();
    assert_eq!(lines(pad(&pads, number)).len(), count + 1);
    let wrong = pads.stopped(SHELL, 3);
    assert_eq!(wrong, Err(Refusal::WrongNumber { last: 2 }));
    // A letter wakes nobody, and another size does.
    pads.with(number, |p| p.type_text("x")).unwrap().unwrap();
    pads.resize(number, SIZE);
    assert_eq!(pads.next_wake(), None);
    let size = Size {
        columns: 70,
        rows: 9,
    };
    pads.resize(number, size);
    assert_eq!(pads.next_wake(), Some(0));
    let state = pads.state(SHELL).unwrap().unwrap();
    assert_eq!((state.columns, state.rows), (size.columns, size.rows + 1));
}

#[test]
fn one_change_at_a_time() {
    let (mut pads, _) = one();
    assert_eq!(pads.changed(SHELL, 0), Err(Refusal::NoSuchChange));
    assert_eq!(pads.changing(SHELL, b"one"), Ok(1));
    let open = Err(Refusal::ChangeIsOpen { number: 1 });
    assert_eq!(pads.changing(SHELL, b"two"), open);
    assert_eq!(pads.changed(SHELL, 2), Err(Refusal::NoSuchChange));
    assert_eq!(pads.changed(SHELL, 1), Ok(()));
    assert_eq!(pads.changed(SHELL, 1), Ok(()));
    assert_eq!(pads.changing(SHELL, b"two"), Ok(2));
    // A late end of the first ends nothing of the second.
    assert_eq!(pads.changed(SHELL, 1), Err(Refusal::NoSuchChange));
    assert_eq!(
        pads.changing(SHELL, b"3").err(),
        Some(Refusal::ChangeIsOpen { number: 2 })
    );
}

/// A shell changes nothing that a person types until they press Tab, and then
/// once.
#[test]
fn only_tab_lets_a_shell_change_the_input_line() {
    let (mut pads, number) = one();
    let types = |pads: &mut Pads, text| {
        let typed = pads.with(number, |p| p.type_text(text));
        typed.unwrap().unwrap();
    };
    let act = |pads: &mut Pads, action| {
        let done = pads.act(number, action, &mut Copied::new());
        done.unwrap().unwrap();
    };
    let put = |pads: &mut Pads| {
        let seen = pads.input(SHELL).unwrap().0;
        pads.complete(SHELL, seen, 0..2, "dlt all", 7)
    };
    let changed = Err(Refusal::InputChanged);
    types(&mut pads, "ld");
    assert_eq!(put(&mut pads), changed);
    act(&mut pads, Action::Complete);
    assert_eq!(put(&mut pads), Ok(()));
    assert_eq!(put(&mut pads), changed, "once");
    // A Tab is for the line as it was then, and not for a later one.
    act(&mut pads, Action::Complete);
    types(&mut pads, "!");
    assert_eq!(put(&mut pads), changed);
    act(&mut pads, Action::Complete);
    act(&mut pads, Action::Enter);
    types(&mut pads, "ld");
    assert_eq!(put(&mut pads), changed);
    assert_eq!(pads.input(SHELL).unwrap().1, "ld");
    // What can't be put in leaves the Tab open.
    act(&mut pads, Action::Complete);
    let seen = pads.input(SHELL).unwrap().0;
    assert_eq!(
        pads.complete(SHELL, seen, 0..99, "x", 0),
        Err(Refusal::BadCompletion)
    );
    assert_eq!(put(&mut pads), Ok(()));
}

#[test]
fn a_completion_is_for_the_line_that_was_seen() {
    let (mut pads, number) = one();
    pads.with(number, |p| p.type_text("ld /re"))
        .unwrap()
        .unwrap();
    // Tab is pressed before each, so that nothing is refused for want of it.
    let act = |pads: &mut Pads, action| pads.act(number, action, &mut Copied::new());
    act(&mut pads, Action::Complete);
    let (seen, line, cursor) = pads.input(SHELL).unwrap();
    assert_eq!((line, cursor), ("ld /re", 6));
    assert_eq!(pads.input(SHELL).unwrap().0, seen);
    pads.complete(SHELL, seen, 3..6, "/realm/", 7).unwrap();
    let (next, line, cursor) = pads.input(SHELL).unwrap();
    assert_eq!((line, cursor), ("ld /realm/", 10));
    let changed = Err(Refusal::InputChanged);
    act(&mut pads, Action::Complete);
    assert_eq!(pads.complete(SHELL, seen, 0..0, "x", 0), changed);
    assert_eq!(
        pads.complete(SHELL, next, 0..99, "x", 0),
        Err(Refusal::BadCompletion)
    );
    // The cursor has moved, and then the person reads.
    act(&mut pads, Action::Go(aspis_pad::edit::Motion::Left));
    act(&mut pads, Action::Complete);
    assert_eq!(pads.complete(SHELL, next, 0..0, "x", 0), changed);
    let seen = pads.input(SHELL).unwrap().0;
    act(&mut pads, Action::IntoTranscript);
    assert!(matches!(
        pad(&pads, number).text().view().at(),
        At::Transcript(_)
    ));
    assert_eq!(pads.complete(SHELL, seen, 0..0, "x", 0), changed);
}

#[test]
fn a_closed_pad_is_gone() {
    let (mut pads, number) = one();
    pads.changing(SHELL, b"shut").unwrap();
    while pads.next_wake().is_some() {}
    let open = pads.close(number).unwrap();
    assert_eq!(&*open, "shut");
    assert_eq!(pads.next_wake(), Some(0));
    assert!(pads.state(SHELL).unwrap().unwrap().closed);
    assert_eq!(write(&mut pads, SHELL, "x"), Err(Refusal::Closed));
    assert_eq!(pads.memory(), 0);
    // It has had its pad. Its next run gets another.
    let other = pads.create(For::Shell, SIZE).unwrap();
    assert!(pads.state(SHELL).unwrap().unwrap().closed);
    let next = by(1, 2);
    pads.open(0, next, true).unwrap();
    assert_eq!(pads.state(next).unwrap().unwrap().number, other);
    pads.close_all();
    assert_eq!(pads.iter().len(), 0);
}

/// Nothing that prints a pad prints what is in it.
#[test]
fn debug_shows_no_text() {
    let (mut pads, number) = one();
    pads.set_mode(SHELL, Mode::Keys).unwrap();
    pads.key(number, &key(4, "hunter2"));
    pads.changing(SHELL, b"hunter2").unwrap();
    pads.with(number, |p| p.type_text("hunter2"))
        .unwrap()
        .unwrap();
    enter(&mut pads, number, "");
    pads.with(number, |p| p.type_text("hunter2"))
        .unwrap()
        .unwrap();
    pads.read(SHELL, 0).unwrap();
    let mut shown = format!("{pads:?}");
    let keys: Vec<_> = pads.keys(SHELL, 0).unwrap().1.collect();
    assert_eq!(keys.len(), 1);
    shown += &format!("{keys:?}");
    assert!(!shown.contains("hunter"), "{shown}");
}
