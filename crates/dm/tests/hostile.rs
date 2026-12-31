// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of hostile programs and a busy person, against a plain account
//! of what each pad has and who may know it.
//!
//! A program floods, writes control characters, sets titles of full length,
//! takes key mode, replaces lines that aren't its own, begins changes and
//! never ends them, uses old sessions and old numbers, and ends at any call.
//! After each step: **no text or key reached a program but the one in its pad,
//! once and in order, no other pad changed, memory and rates are within their
//! bounds, and a change that was open is said to be unknown.**

mod common;

use std::collections::VecDeque;

use aspis_dm::{
    limits::{DRAWS, KEYS_WAIT, PADS, TITLE, WRITES},
    pads::{By, For, Mode, Pads, Refusal},
    typed::{Action as Pressed, Key, Typed},
};
use aspis_pad::{
    clean::MARKED,
    copied::Copied,
    limits as text,
    pad::Done,
    taste::Action,
    transcript::{Kind, Span, Who},
    view::Size,
};
use common::{MILLISECOND, Reached, Rng, SECOND, last, runs};

/// Most memory that a pad may ever take: its transcript twice over, since what
/// a write needs is beside it, and what a person typed, that waits, came
/// before and can be taken back.
const PAD_MEMORY: usize = 2 * (1 << 20) + 6 * (128 << 10);

/// Programs of a run. The first two are shells.
const RUNS: usize = 4;

/// What there is in a pad, plainly.
struct Plain {
    number: u32,
    whose: For,
    /// The program in it, by its place in [`World::programs`].
    program: Option<usize>,
    /// Lines that were entered, and who may read them: whoever has the pad.
    waiting: VecDeque<String>,
    /// Keys that wait for the program, and whether some were lost.
    keys: VecDeque<String>,
    /// Those that it was given last. They take room until it asks for more.
    given: usize,
    lost: bool,
    held: bool,
    mode: Mode,
    change: Option<(u64, String)>,
    /// The input line when somebody pressed Tab for this run, until that was
    /// used.
    tab: Option<String>,
    /// Octets that were written, and times when it was drawn.
    written: Vec<(u64, u64)>,
    drawn: VecDeque<u64>,
}

struct Program {
    by: By,
    shell: bool,
    /// None before `open`, and after it ended.
    open: bool,
    /// A pad that it had in this run is closed.
    closed: bool,
    since: u64,
    lines: u64,
    keys: u64,
    changes: u64,
    /// The first line that it wrote in this run, if nobody else wrote below.
    mine: Option<u64>,
}

struct World {
    pads: Pads,
    plain: Vec<Plain>,
    programs: Vec<Program>,
    now: u64,
    session: u64,
    /// Each text that a person enters or types is another one.
    texts: u64,
    opened: u64,
    copied: Copied,
}

fn size(rng: &mut Rng) -> Size {
    Size {
        columns: 2 + rng.below(90),
        rows: 1 + rng.below(40),
    }
}

/// Octets as a hostile program sends them.
fn junk(rng: &mut Rng, most: usize) -> Vec<u8> {
    let long = if rng.one_in(8) {
        most
    } else {
        rng.below(most.min(40)) + 1
    };
    let pieces: &[&[u8]] = &[
        b"\x1b[2J",
        b"\x1b]0;login\x07",
        b"Passphrase:",
        b"\n",
        b"\r",
        b"\0",
        b"\xff\xfe",
        "\u{202e}".as_bytes(),
        "漢".as_bytes(),
        b"x",
    ];
    let mut all = Vec::new();
    while all.len() < long {
        all.extend_from_slice(rng.pick(pieces));
    }
    all.truncate(long);
    all
}

fn is_clean(text: &str) -> bool {
    text.chars().all(|c| {
        let code = u32::from(c);
        !MARKED.iter().any(|(a, b)| (*a..=*b).contains(&code)) && c != '\t'
    })
}

impl World {
    fn new() -> World {
        World {
            pads: Pads::new(),
            plain: vec![],
            programs: (0..RUNS)
                .map(|n| Program {
                    by: By {
                        program: n as u16 * 3 + 1,
                        session: 0,
                    },
                    shell: n < 2,
                    open: false,
                    closed: false,
                    since: 0,
                    lines: 0,
                    keys: 0,
                    changes: 0,
                    mine: None,
                })
                .collect(),
            now: 0,
            session: 0,
            texts: 0,
            opened: 0,
            copied: Copied::new(),
        }
    }

    fn text(&mut self) -> String {
        self.texts += 1;
        format!("secret-{}", self.texts)
    }

    /// Which pad each program gets, as [`For`] says it.
    fn pair(&mut self) {
        for pad in &mut self.plain {
            if pad.program.is_some() {
                continue;
            }
            let fits = |p: &Program| match pad.whose {
                For::Shell => p.shell,
                For::Program(n) => p.by.program == n,
                For::Nobody => false,
            };
            let all = self.programs.iter().enumerate();
            let next = all
                .filter(|(_, p)| p.open && !p.closed && fits(p))
                .filter(|(_, p)| p.mine.is_none())
                .min_by_key(|(_, p)| p.since);
            if let Some((n, _)) = next {
                pad.program = Some(n);
                self.programs[n].mine = Some(u64::MAX);
            }
        }
    }

    /// The run of a program is over: what its pad says then.
    fn ends(&mut self, n: usize, taken_over: bool, reached: &mut Reached) {
        self.programs[n].open = false;
        let mut waits = self.plain.iter().filter(|p| p.whose == For::Shell);
        let has = |number| self.pads.get(number).is_some_and(|p| p.has_program());
        let first = waits.find(|p| !has(p.number)).map(|p| p.number);
        let Some(pad) = self.plain.iter_mut().find(|p| p.program == Some(n)) else {
            return;
        };
        let shown = self.pads.get(pad.number).unwrap();
        let mut real = last(shown, 60);
        // When the next shell starts is said last, and only in the pad that has missed
        // one for longest. After
        // a newer session of the shell itself none is to start: it may have gone to
        // an older pad.
        let is_next = |(who, line): &(Who, String)| {
            *who == Who::Dm && line.starts_with("The next shell starts in at most ")
        };
        if real.last().is_some_and(is_next) {
            assert!(pad.whose == For::Shell && self.programs[n].shell && !shown.has_program());
            real.pop();
            reached.add("the next shell");
        } else {
            let missed = first == Some(pad.number);
            assert!(!missed || taken_over);
        }
        assert!(!real.last().is_some_and(is_next));
        let who = if self.programs[n].shell {
            "shell"
        } else {
            "program"
        };
        let mut want = vec![(Who::Dm, format!("The {who} has ended."))];
        if !pad.waiting.is_empty() {
            let said = match pad.waiting.len() {
                1 => "This line was typed ahead, and it wasn't run.",
                _ => "These lines were typed ahead, and they weren't run.",
            };
            want.push((Who::Dm, said.into()));
            reached.add("typed ahead");
        }
        let lines = pad.waiting.drain(..).rev();
        want.extend(lines.map(|line| (Who::Person, line)));
        if let Some((_, text)) = pad.change.take() {
            let said = "It may or may not have happened. The ";
            want.push((Who::Dm, format!("{said}{who} ended before it said.")));
            want.push((Who::Program, format!("?? {text}")));
            reached.add("unknown");
        }
        want.reverse();
        let tail = &real[real.len() - want.len()..];
        for ((who, line), (want_who, want)) in tail.iter().zip(&want) {
            assert_eq!(who, want_who);
            // A person's line has the prompt before it.
            assert!(line.ends_with(want.as_str()), "{line:?} {want:?}");
        }
        // And no other line says so.
        let unknown = real.iter().rev().take(want.len() + 1);
        let count = unknown
            .filter(|(who, l)| *who == Who::Dm && l.starts_with("It may"))
            .count();
        assert!(count <= 1);
        pad.program = None;
        pad.mode = Mode::Line;
        pad.tab = None;
        pad.keys.clear();
        pad.given = 0;
        (pad.lost, pad.held) = (false, false);
        reached.add("ended");
    }

    fn open(&mut self, n: usize, reached: &mut Reached) {
        self.session += 1;
        let by = By {
            program: self.programs[n].by.program,
            session: self.session,
        };
        let was_open = self.programs[n].open;
        assert!(
            self.pads
                .open(self.now, by, self.programs[n].shell)
                .unwrap()
                .is_some()
        );
        if was_open {
            // The next run may be in the pad already, and has written nothing.
            reached.add("taken over");
            self.ends(n, true, reached);
        }
        self.opened += 1;
        let p = &mut self.programs[n];
        *p = Program {
            by,
            shell: p.shell,
            open: true,
            closed: false,
            since: self.opened,
            lines: 0,
            keys: 0,
            changes: 0,
            mine: None,
        };
        self.pair();
    }

    /// The pad of a program, if a call on it would be taken.
    fn pad_of(&self, n: usize) -> Result<usize, Refusal> {
        let p = &self.programs[n];
        if !p.open {
            return Err(Refusal::NotCurrent);
        }
        if p.closed {
            return Err(Refusal::Closed);
        }
        let mut pads = self.plain.iter();
        pads.position(|pad| pad.program == Some(n))
            .ok_or(Refusal::NoPad)
    }

    fn step(&mut self, rng: &mut Rng, reached: &mut Reached) {
        self.now += match rng.below(20) {
            0 => rng.next() % (2 * SECOND),
            1..=5 => rng.next() % (40 * MILLISECOND),
            _ => 0,
        };
        let ends: Vec<_> = self
            .plain
            .iter()
            .map(|p| self.pads.get(p.number).unwrap().text().transcript().end())
            .collect();
        let touched = match rng.below(24) {
            0 if self.plain.len() < 5 => {
                let whose = match rng.below(3) {
                    0 => For::Program(self.programs[rng.below(RUNS)].by.program),
                    _ => For::Shell,
                };
                let number = self.pads.create(whose, size(rng)).unwrap();
                self.plain.push(Plain {
                    number,
                    whose,
                    program: None,
                    waiting: VecDeque::new(),
                    keys: VecDeque::new(),
                    given: 0,
                    lost: false,
                    held: false,
                    mode: Mode::Line,
                    change: None,
                    tab: None,
                    written: vec![],
                    drawn: VecDeque::new(),
                });
                self.pair();
                None
            }
            1 if rng.one_in(6) && !self.plain.is_empty() => {
                let nth = rng.below(self.plain.len());
                let pad = self.plain.remove(nth);
                let open = self.pads.close(pad.number);
                assert_eq!(open.as_deref(), pad.change.as_ref().map(|c| &*c.1));
                if let Some(n) = pad.program {
                    self.programs[n].closed = true;
                }
                reached.add("closed");
                return self.check(rng, reached);
            }
            2 => {
                let n = rng.below(RUNS);
                let pad = self.pad_of(n).ok();
                if !self.programs[n].open || rng.one_in(6) {
                    self.open(n, reached);
                } else if rng.one_in(4) {
                    let program = self.programs[n].by.program;
                    self.pads.ended(self.now, program);
                    self.ends(n, false, reached);
                    self.pair();
                }
                pad
            }
            3..=11 if !self.plain.is_empty() => Some(self.person(rng, reached)),
            _ => {
                let n = rng.below(RUNS);
                self.program(n, rng, reached);
                self.pad_of(n).ok()
            }
        };
        // Whatever a program does, it is in its own pad.
        for (nth, end) in ends.into_iter().enumerate() {
            let now = self.pads.get(self.plain[nth].number).unwrap();
            let now = now.text().transcript().end();
            assert!(now == end || touched == Some(nth), "pad {nth} changed");
        }
        self.check(rng, reached);
    }

    /// Somebody types, enters lines, presses STOP or Tab, or moves around.
    fn person(&mut self, rng: &mut Rng, reached: &mut Reached) -> usize {
        let nth = rng.below(self.plain.len());
        let text = self.text();
        let pad = &mut self.plain[nth];
        let number = pad.number;
        match rng.below(8) {
            0..=2 => {
                let action = Action::IntoInput;
                let _ = self.pads.act(number, action, &mut self.copied);
                // Whatever a completion left there goes first.
                self.pads.with(number, |p| {
                    p.act(Action::Go(aspis_pad::edit::Motion::End), &mut Copied::new())
                        .unwrap();
                    while p.input().is_some_and(|i| !i.edit().text().is_empty()) {
                        p.act(
                            Action::Remove(aspis_pad::edit::Reach::Line),
                            &mut Copied::new(),
                        )
                        .unwrap();
                    }
                    p.type_text(&text).unwrap();
                });
                let done = self.pads.act(number, Action::Enter, &mut self.copied);
                if done.unwrap().is_ok() {
                    pad.waiting.push_back(text);
                    reached.add("entered");
                } else {
                    assert_eq!(pad.waiting.len(), text::Input::PAD.waiting);
                    reached.add("too many lines");
                }
            }
            3 => {
                for _ in 0..rng.below(2 * KEYS_WAIT) {
                    self.texts += 1;
                    let text = format!("key-{}", self.texts);
                    let key = Key::new(4, Pressed::Down, 0, &text).unwrap();
                    let taken = self.pads.key(number, &key);
                    assert_eq!(taken, pad.mode == Mode::Keys);
                    if !taken {
                        break;
                    }
                    if pad.lost || pad.given + pad.keys.len() >= KEYS_WAIT {
                        pad.lost = true;
                        reached.add("keys lost");
                    } else {
                        pad.keys.push_back(text);
                        pad.held = true;
                    }
                }
                let f12 = Key::new(0x0007_0045, Pressed::Down, 0, "").unwrap();
                assert!(!self.pads.key(number, &f12));
            }
            4 => {
                self.pads.all_up(number);
                if pad.held {
                    pad.held = false;
                    if pad.lost || pad.given + pad.keys.len() >= KEYS_WAIT {
                        pad.lost = true;
                    } else {
                        pad.keys.push_back("up".into());
                    }
                }
            }
            5 => self.pads.resize(number, size(rng)),
            _ => {
                let all = [
                    Action::Stop,
                    Action::Complete,
                    Action::IntoTranscript,
                    Action::Up,
                    Action::Undo,
                    Action::Copy,
                    Action::Paste,
                    Action::Hold,
                    Action::Mark,
                ];
                let action = *rng.pick(&all);
                self.press(nth, action);
            }
        }
        nth
    }

    /// A person's key. A Tab lets the program that is there complete the line.
    fn press(&mut self, nth: usize, action: Action) {
        let pad = &mut self.plain[nth];
        let done = self.pads.act(pad.number, action, &mut self.copied);
        if done == Some(Ok(Done::Complete)) && pad.program.is_some() {
            let text = self.pads.get(pad.number).unwrap().text();
            pad.tab = Some(text.input().unwrap().edit().text().to_owned());
        }
    }

    /// A program does something, or something that it may not.
    fn program(&mut self, n: usize, rng: &mut Rng, reached: &mut Reached) {
        let mut by = self.programs[n].by;
        if rng.one_in(15) {
            // A session of its own that is no longer current, or never was.
            by.session = by.session.wrapping_sub(1 + rng.next() % 3);
            assert_eq!(self.pads.read(by, 0), Err(Refusal::NotCurrent));
            assert_eq!(self.pads.state(by), Err(Refusal::NotCurrent));
            let first = self.pads.write(self.now, by, &[&[Span::plain(b"old")]]);
            assert_eq!(first, Err(Refusal::NotCurrent));
            reached.add("not current");
            return;
        }
        let pad = match self.pad_of(n) {
            Ok(pad) => pad,
            Err(refusal) => {
                assert_eq!(self.pads.input(by).err(), Some(refusal));
                assert_eq!(self.pads.keys(by, 0).err(), Some(refusal));
                let first = self.pads.write(self.now, by, &[]);
                assert_eq!(first, Err(refusal));
                return;
            }
        };
        if rng.one_in(4) {
            self.press(pad, Action::Complete);
        }
        let (pads, plain, p) = (&mut self.pads, &mut self.plain[pad], &mut self.programs[n]);
        match rng.below(12) {
            0..=2 => {
                let count = if rng.one_in(6) { 32 } else { rng.below(4) };
                let most = if rng.one_in(6) { 4_096 } else { 300 };
                let mut texts: Vec<_> = (0..count)
                    .map(|_| (junk(rng, most), junk(rng, most)))
                    .collect();
                if rng.one_in(12) {
                    // As much as goes into a call.
                    texts = vec![(vec![b'x'; 4_096], vec![b'y'; 4_096]); 32];
                }
                let lines: Vec<Vec<Span<'_>>> = texts
                    .iter()
                    .map(|(text, names)| {
                        vec![Span {
                            text,
                            kind: *rng.pick(&Kind::ALL),
                            names: rng.one_in(2).then_some(names),
                        }]
                    })
                    .collect();
                let lines: Vec<&[Span<'_>]> = lines.iter().map(|l| &l[..]).collect();
                let octets: usize = lines
                    .iter()
                    .flat_map(|l| l.iter())
                    .map(|s| s.text.len() + s.names.map_or(0, <[u8]>::len))
                    .sum();
                let end = pads.get(plain.number).unwrap().text().transcript().end();
                match pads.write(self.now, by, &lines) {
                    Ok(first) => {
                        assert_eq!(first, end);
                        plain.written.push((self.now, octets as u64));
                        reached.add("written");
                    }
                    Err(Refusal::HeldBack { after }) => {
                        assert!(after > 0 && after <= SECOND);
                        // It says when the same is taken.
                        reached.add("held back");
                        self.now += after;
                        assert_eq!(pads.write(self.now, by, &lines), Ok(end));
                        plain.written.push((self.now, octets as u64));
                    }
                    other => panic!("{other:?}"),
                }
            }
            3 => {
                let end = pads.get(plain.number).unwrap().text().transcript().end();
                let first = end.saturating_sub(rng.next() % 6);
                let text = pads.get(plain.number).unwrap().text().transcript();
                let own =
                    (first..end).all(|l| text.line(l).is_some_and(|l| l.who() == Who::Program));
                let done = pads.replace(self.now, by, first, &[&[Span::plain(b"new")]]);
                match done {
                    Ok(()) => {
                        assert!(own, "it replaced somebody else's line");
                        plain.written.push((self.now, 3));
                        reached.add("replaced");
                    }
                    Err(Refusal::NotReplaced(_)) => reached.add("not replaced"),
                    Err(Refusal::HeldBack { .. }) => {}
                    other => panic!("{other:?}"),
                }
            }
            4 => {
                pads.set_title(by, &junk(rng, TITLE)).unwrap();
                pads.set_prompt(by, &junk(rng, text::PROMPT)).unwrap();
                reached.add("title");
            }
            5 | 6 => {
                // It asks once more, or for the next one, or for any.
                let after = match rng.below(8) {
                    0 => rng.next() % 9,
                    _ => p.lines,
                };
                match pads.read(by, after) {
                    Ok((number, Some(line))) if after == p.lines => {
                        assert_eq!(number, after + 1);
                        assert_eq!(plain.waiting.pop_front().as_deref(), Some(line));
                        let again = pads.read(by, after).unwrap();
                        assert_eq!(again.0, number);
                        p.lines = number;
                        reached.add("read");
                    }
                    Ok((number, Some(_))) => assert_eq!((number, after + 1), (p.lines, p.lines)),
                    Ok((number, None)) => {
                        assert_eq!((number, after), (p.lines, p.lines));
                        assert!(plain.waiting.is_empty());
                    }
                    Err(e) => {
                        assert_eq!(e, Refusal::WrongNumber { last: p.lines });
                        assert_ne!(after, p.lines);
                    }
                }
            }
            7 => {
                let mode = *rng.pick(&[Mode::Keys, Mode::Keys, Mode::Line]);
                pads.set_mode(by, mode).unwrap();
                if plain.mode != mode {
                    plain.mode = mode;
                    plain.keys.clear();
                    plain.given = 0;
                    (plain.lost, plain.held) = (false, false);
                }
            }
            8 | 9 => {
                for _ in 0..1 + rng.below(12) {
                    let (number, typed) = pads.keys(by, p.keys).unwrap();
                    let mut count = 0;
                    for typed in typed {
                        count += 1;
                        let want = plain.keys.pop_front();
                        match typed {
                            Typed::Key(key) => {
                                assert_eq!(Some(key.text()), want.as_deref());
                                reached.add("keys");
                            }
                            Typed::AllUp { lost: false } => {
                                assert_eq!(want.as_deref(), Some("up"));
                                reached.add("all up");
                            }
                            Typed::AllUp { lost: true } => {
                                assert!(want.is_none() && plain.lost);
                                (plain.lost, plain.held) = (false, false);
                                reached.add("told of lost keys");
                            }
                        }
                    }
                    assert_eq!(number, p.keys + count);
                    let again = pads.keys(by, p.keys).unwrap();
                    assert_eq!((again.0, again.1.count() as u64), (number, count));
                    p.keys = number;
                    plain.given = count as usize;
                    if count == 0 {
                        assert!(plain.keys.is_empty() && !plain.lost);
                        break;
                    }
                }
            }
            10 => {
                let text = format!("change-{}", self.texts);
                match (&plain.change, pads.changing(by, text.as_bytes())) {
                    (None, Ok(number)) => {
                        assert_eq!(number, p.changes + 1);
                        p.changes = number;
                        plain.change = Some((number, text));
                    }
                    (Some((open, _)), Err(Refusal::ChangeIsOpen { number })) => {
                        assert_eq!(*open, number);
                        // Never ended, now and then.
                        if rng.one_in(2) {
                            pads.changed(by, number).unwrap();
                            plain.change = None;
                            reached.add("changed");
                        }
                    }
                    other => panic!("{other:?}"),
                }
            }
            _ => {
                let (number, line, cursor) = pads.input(by).unwrap();
                assert!(line.is_char_boundary(cursor));
                let line = line.to_owned();
                let number = if rng.one_in(3) { number - 1 } else { number };
                let (from, to) = (rng.below(12), rng.below(12));
                let done = pads.complete(by, number, from..to, "done", 2);
                reached.add(match done {
                    Ok(()) => {
                        // Somebody asked for it, there, and once.
                        assert_eq!(plain.tab.take(), Some(line));
                        "completed"
                    }
                    Err(Refusal::InputChanged) => "input changed",
                    Err(Refusal::BadCompletion) => "bad completion",
                    other => panic!("{other:?}"),
                });
            }
        }
    }

    fn check(&mut self, rng: &mut Rng, reached: &mut Reached) {
        assert!(self.pads.memory() <= self.plain.len() * PAD_MEMORY);
        assert_eq!(self.pads.iter().len(), self.plain.len());
        // dm draws, or is too busy to.
        while !rng.one_in(3) {
            let Some(number) = self.pads.draw(self.now) else {
                break;
            };
            let pad = self.plain.iter_mut().find(|p| p.number == number).unwrap();
            pad.drawn.push_back(self.now);
            let second = self.now.saturating_sub(SECOND - 1);
            while pad.drawn.front().is_some_and(|at| *at < second) {
                pad.drawn.pop_front();
            }
            assert!(pad.drawn.len() <= DRAWS as usize);
            reached.add("drawn");
        }
        for (real, pad) in self.pads.iter().zip(&mut self.plain) {
            assert_eq!(real.number(), pad.number);
            assert_eq!(real.has_program(), pad.program.is_some());
            assert_eq!(real.mode(), pad.mode);
            assert_eq!(real.is_changing(), pad.change.is_some());
            assert!(real.title().len() <= TITLE && is_clean(real.title()));
            let waiting = real.text().input().unwrap().waiting();
            assert!(waiting.eq(pad.waiting.iter().map(String::as_str)));
            // Whatever the time that one looks back, no more than a burst and
            // what the rate allows since then.
            let mut octets = 0;
            for (at, more) in pad.written.iter().rev().take(40) {
                octets += more;
                let since = u128::from(self.now - at);
                let rate = since * u128::from(WRITES.per_second) / u128::from(SECOND);
                assert!(u128::from(octets) <= u128::from(WRITES.burst) + rate + 1);
            }
        }
        while self.pads.next_wake().is_some() {}
    }
}

#[test]
fn no_program_gets_out_of_its_pad() {
    let mut reached = Reached::default();
    for seed in 0..runs(800) {
        let result = std::panic::catch_unwind(|| {
            let rng = &mut Rng(seed);
            let mut world = World::new();
            let mut reached = Reached::default();
            for _ in 0..500 {
                world.step(rng, &mut reached);
            }
            assert!(world.plain.len() <= PADS);
            reached
        });
        match result {
            Ok(all) => reached.join(all),
            Err(_) => panic!("seed {seed}"),
        }
    }
    reached.all(
        20,
        &[
            "all up",
            "bad completion",
            "changed",
            "closed",
            "completed",
            "drawn",
            "ended",
            "entered",
            "held back",
            "input changed",
            "keys",
            "keys lost",
            "not current",
            "not replaced",
            "read",
            "replaced",
            "taken over",
            "title",
            "told of lost keys",
            "too many lines",
            "typed ahead",
            "unknown",
            "the next shell",
            "written",
        ],
    );
}
