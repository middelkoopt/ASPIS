// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The picture for a person with a keyboard and a mouse (`cargo xtask run
//! --window --show-screen`), and for the runs that type and point.
//!
//! - F12 leads to the pad. It says when it is ready, and has a dot for each
//!   letter. Enter leads to the windows, and compares nothing.
//! - A click gives a window the focus. What is typed appears there, and
//!   Backspace and Enter work. What was clicked has a mark at its left.
//! - A function key is the window manager's: the bar names it, and no window
//!   gets it.
//!
//! **It logs fixed words and counts,** and never what was typed ([`crate::ears`]).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use aspis_driver::{Process, say, sleep_ms};
use aspis_svg::{Attribute, Op};
use zeroize::Zeroize;

use crate::ears::{Ears, FIRST, Heard, NAMES, PAD, ROOT, SECOND};
use crate::look::{self, Rect};
use crate::ops::{ink, place, px, rect, set, shows, text};
use crate::picture::{Picture, SHOWS_PAD, window};
use crate::surface::{Got, Surface};
use crate::{ROOM, expected};

/// How soon it looks again when nothing came.
const PAUSE_MS: u64 = 5;

/// Elements of a window, beside its ground and its title.
const LINE: u32 = 10;
const MARKED: u32 = 5;
/// Of the pad.
const SAYS: u32 = 2;
const DOT: u32 = 10;
/// Of the root document.
const BAR_SAYS: u32 = 5;

const BEGIN: &str = "Press F12 to begin.";
const WAIT: &str = "Wait until this says ready.";
const READY: &str = "Ready: type, then press Enter.";

/// HID's keys that do something, with their page.
const ENTER: u32 = 0x7_0028;
const BACKSPACE: u32 = 0x7_002a;
const KEYPAD_ENTER: u32 = 0x7_0058;
const F1: u32 = 0x7_003a;

/// A window's text. What is taken away is wiped, and the heap clears the rest.
struct Lines {
    all: Vec<String>,
    /// The first that isn't on the screen as it is.
    changed: Option<usize>,
}

impl Lines {
    fn new() -> Self {
        Lines {
            all: vec![Lines::empty()],
            changed: None,
        }
    }

    /// With room for all that it can have, so that none is copied to a larger
    /// one.
    fn empty() -> String {
        String::with_capacity(look::LINE_LETTERS * 4)
    }

    fn last(&self) -> usize {
        self.all.len() - 1
    }

    fn change(&mut self, line: usize) {
        self.changed = Some(self.changed.map_or(line, |c| c.min(line)));
    }

    fn end_line(&mut self) {
        if self.all.len() == look::LINES {
            self.all.remove(0).zeroize();
            self.change(0);
        }
        self.all.push(Lines::empty());
        let last = self.last();
        self.change(last);
    }

    fn key(&mut self, usage: u32, letter: Option<char>) {
        match usage {
            ENTER | KEYPAD_ENTER => return self.end_line(),
            BACKSPACE => {
                let last = self.last();
                if self.all[last].pop().is_none() && last > 0 {
                    self.all.pop();
                }
                return self.change(last);
            }
            _ => {}
        }
        let Some(letter) = letter.filter(|c| !c.is_control()) else {
            return;
        };
        if self.all[self.last()].chars().count() == look::LINE_LETTERS {
            self.end_line();
        }
        let last = self.last();
        self.all[last].push(letter);
        self.change(last);
    }

    /// Where the text cursor is.
    fn cursor(&self) -> Rect {
        let (width, height) = look::CURSOR;
        let last = self.last();
        let letters = self.all[last].chars().count() as u32;
        let (x, y) = baseline(last);
        [x + letters * width, y - look::ABOVE, width, height]
    }
}

fn baseline(line: usize) -> (u32, u32) {
    let (x, y) = look::LINES_AT;
    (x, y + line as u32 * look::LINE_STEP)
}

type Ours<'p> = Picture<'p, ROOM>;

struct Typing {
    lines: [Lines; 2],
    /// The window that had the focus last.
    window: usize,
    pad_is_up: bool,
    /// The letters in the pad.
    letters: u32,
    /// How long after F12 the pad comes.
    late_ms: u64,
}

/// The picture with what this adds, and the screen locked.
pub fn make<'p>(
    p: &mut Process<'p, '_>,
    titles: [&str; 2],
    bar: &'static str,
) -> Picture<'p, ROOM> {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| {
        let mut ops = window(FIRST);
        ops.push(Op::Text {
            element: 2,
            text: titles[FIRST],
        });
        w.draws(&ops).map(|_| ())
    };
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let title = Op::Text {
        element: 2,
        text: titles[SECOND],
    };
    expected(picture.b.draws(&[title]));
    let mut ops = vec![];
    text(&mut ops, SAYS, look::PAD_SAYS, WAIT);
    ops.push(set(SAYS, ink(look::PAD_TEXT_COLOR)));
    expected(picture.pad.draws(&ops));
    expected(picture.shows(|ops| text(ops, BAR_SAYS, look::BAR_SAYS, bar)));
    picture
}

#[inline(never)]
pub fn typing(p: &mut Process<'_, '_>) -> u64 {
    let mut picture = make(p, look::WINDOW_TEXTS, BEGIN);
    for w in [&mut picture.a, &mut picture.b] {
        let mut ops = vec![];
        for line in 0..look::LINES {
            text(&mut ops, LINE + line as u32, baseline(line), "");
        }
        rect(&mut ops, MARKED, [0; 4], look::MARK_COLOR);
        expected(w.draws(&ops));
    }
    // The pad comes with F12.
    let gone = [Op::Remove { element: SHOWS_PAD }];
    expected(picture.root.draws(&gone));
    let mut ears = expected(Ears::new(&mut picture));
    let mut it = Typing {
        lines: [Lines::new(), Lines::new()],
        window: FIRST,
        pad_is_up: false,
        letters: 0,
        late_ms: p.text("late-ms").parse().unwrap_or(0),
    };
    for window in [FIRST, SECOND] {
        expected(it.puts_cursor(&mut picture, window));
    }
    say!(p, "it waits for F12");
    p.ready();
    loop {
        let any = ears.pass(&mut picture, |picture, heard| {
            for (at, heard) in heard {
                it.does(p, picture, *at, *heard)?;
            }
            it.draws(picture)
        });
        ears.says(p);
        if !expected(any) {
            sleep_ms(PAUSE_MS);
        }
    }
}

/// The client whose window this is.
fn client<'s, 'p>(picture: &'s mut Ours<'p>, window: usize) -> &'s mut Surface<'p, ROOM> {
    match window {
        FIRST => &mut picture.a,
        _ => &mut picture.b,
    }
}

impl Typing {
    fn does(
        &mut self,
        p: &Process<'_, '_>,
        picture: &mut Ours<'_>,
        at: usize,
        heard: Heard,
    ) -> Got<()> {
        match heard {
            Heard::Attention => self.opens_pad(p, picture)?,
            Heard::Focus(true) if at == PAD => {
                let ready = Op::Text {
                    element: SAYS,
                    text: READY,
                };
                picture.pad.draws(&[ready])?;
                say!(p, "the pad is ready");
            }
            Heard::Focus(true) => {
                say!(p, "{} has the focus", NAMES[at]);
            }
            Heard::Clicked(surface) if !self.pad_is_up => {
                // If F12 was pressed since, that comes next.
                picture.screen.tries_focus(surface)?;
                self.window = match surface {
                    s if s == picture.b.number => SECOND,
                    _ => FIRST,
                };
            }
            Heard::Press(element) => self.marks(p, picture, at, element)?,
            Heard::Own { usage, modifiers } => {
                let key = usage.wrapping_sub(F1) + 1;
                say!(p, "F{key} is its own, with the modifiers {modifiers}");
                let words = format!("F{key} is the window manager's.");
                self.bar(picture, &words)?;
            }
            Heard::Key { usage, letter } if at == PAD => self.pad_key(p, picture, usage, letter)?,
            Heard::Key { usage, letter } => {
                if let Some(lines) = self.lines.get_mut(at) {
                    lines.key(usage, letter);
                }
            }
            // A passphrase with a gap is none.
            Heard::Lost if at == PAD => self.dots(picture, 0)?,
            Heard::Focus(false) | Heard::Lost | Heard::Clicked(_) => {}
        }
        Ok(())
    }

    fn bar(&mut self, picture: &mut Ours<'_>, words: &str) -> Got<()> {
        let element = BAR_SAYS;
        let words = Op::Text {
            element,
            text: words,
        };
        picture.root.draws(&[words]).map(|_| ())
    }

    /// The attention key was pressed. The server has hidden the windows and the
    /// console by itself.
    fn opens_pad(&mut self, p: &Process<'_, '_>, picture: &mut Ours<'_>) -> Got<()> {
        say!(p, "F12 was pressed");
        if self.late_ms > 0 {
            sleep_ms(self.late_ms);
        }
        self.dots(picture, 0)?;
        let wait = Op::Text {
            element: SAYS,
            text: WAIT,
        };
        picture.pad.draws(&[wait])?;
        if !core::mem::replace(&mut self.pad_is_up, true) {
            let mut ops = vec![];
            shows(&mut ops, SHOWS_PAD, picture.pad.number, look::PAD);
            picture.root.draws(&ops)?;
        }
        picture.screen.focus(picture.pad.number)
    }

    fn pad_key(
        &mut self,
        p: &Process<'_, '_>,
        picture: &mut Ours<'_>,
        usage: u32,
        letter: Option<char>,
    ) -> Got<()> {
        match usage {
            ENTER | KEYPAD_ENTER => {
                let window = client(picture, self.window).number;
                if !self.pad_is_up || !picture.screen.tries_focus(window)? {
                    return Ok(());
                }
                self.pad_is_up = false;
                let gone = [Op::Remove { element: SHOWS_PAD }];
                picture.root.draws(&gone)?;
                let letters = self.letters;
                self.dots(picture, 0)?;
                say!(p, "the pad had {letters} letters");
                self.bar(picture, &format!("The pad had {letters} letters."))
            }
            BACKSPACE => self.dots(picture, self.letters.saturating_sub(1)),
            _ if letter.is_some_and(|c| !c.is_control()) => self.dots(picture, self.letters + 1),
            _ => Ok(()),
        }
    }

    /// The pad has so many letters now, and a dot for each that there is room
    /// for.
    fn dots(&mut self, picture: &mut Ours<'_>, letters: u32) -> Got<()> {
        let shown = |n: u32| n.min(look::DOTS_MOST);
        let (was, is) = (shown(self.letters), shown(letters));
        self.letters = letters;
        let mut ops = vec![];
        for at in was..is {
            let element = DOT + at;
            rect(&mut ops, element, look::dot(at), look::PAD_TEXT_COLOR);
            let round = px(look::DOT / 2);
            ops.extend([
                set(element, Attribute::Rx(round)),
                set(element, Attribute::Ry(round)),
            ]);
        }
        ops.extend((is..was).map(|at| Op::Remove { element: DOT + at }));
        match ops.is_empty() {
            true => Ok(()),
            false => picture.pad.draws(&ops).map(|_| ()),
        }
    }

    /// Marks what was clicked, and says which element it is.
    fn marks(
        &mut self,
        p: &Process<'_, '_>,
        picture: &mut Ours<'_>,
        at: usize,
        element: Option<u32>,
    ) -> Got<()> {
        let name = NAMES[at];
        let Some(element) = element else {
            say!(p, "a click in {name}, on nothing");
            return self.bar(picture, &format!("Nothing, in {name}."));
        };
        say!(p, "a click in {name}, on element {element}");
        if at == FIRST || at == SECOND {
            let [_, _, _, height] = look::WINDOWS[at];
            let mark = match element {
                1 => [0, 0, look::MARK, height],
                2 => {
                    let [x, y, _, height] = look::TITLE;
                    [x - look::MARK - 2, y, look::MARK, height]
                }
                // A line, or the mark itself.
                _ => return Ok(()),
            };
            client(picture, at).draws(&place(MARKED, mark))?;
        }
        if at == ROOT || at < PAD {
            self.bar(picture, &format!("Element {element} of {name}."))?;
        }
        Ok(())
    }

    /// Brings what was typed onto the screen.
    fn draws(&mut self, picture: &mut Ours<'_>) -> Got<()> {
        for window in [FIRST, SECOND] {
            let Some(from) = self.lines[window].changed.take() else {
                continue;
            };
            let lines = &self.lines[window].all;
            let ops: Vec<Op<'_>> = (from..look::LINES)
                .map(|at| Op::Text {
                    element: LINE + at as u32,
                    text: lines.get(at).map_or("", String::as_str),
                })
                .collect();
            client(picture, window).draws(&ops)?;
            self.puts_cursor(picture, window)?;
        }
        Ok(())
    }

    /// Each window has a text cursor, and the server shows only the one of the
    /// window that has the focus.
    fn puts_cursor(&mut self, picture: &mut Ours<'_>, window: usize) -> Got<()> {
        let at = self.lines[window].cursor();
        client(picture, window).puts_cursor(Some(at))
    }
}
