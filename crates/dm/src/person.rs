// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who is there, and the pads that the attention key leads to.
//!
//! | What is up | How it comes | What F12 does then |
//! |---|---|---|
//! | [`Up::LogIn`] | At the start, and after a logout | The pad takes a name and a passphrase |
//! | [`Up::Windows`] | A login, or an entry that opened the screen | [`Up::Choices`] |
//! | [`Up::Choices`] | F12 in a login | It begins again |
//! | [`Up::Locked`] | The second choice, or `lock` | The pad takes the passphrase |
//!
//! **No pad takes a letter before F12 was pressed,** and one press is good for
//! one passphrase. F12 while one is typed clears it, and the pad begins again.
//! An answer to a passphrase from before that is nobody's.
//!
//! **After F12 in a login nothing is locked and nothing is asked.** Letters do
//! nothing there, so a passphrase that is typed from habit goes nowhere.
//!
//! **Everything that is marked `L9` here is a stand-in,** small enough to try
//! the attention key with. L9 puts the real login and lock pads in its place:
//! what they show, what they ask, and of whom.

use alloc::{format, string::String};

use aspis_input::usage::keys as usages;
use aspis_pad::{
    clean::one_line,
    secret::SecretLine,
    taste::{ALT, CONTROL, META},
    wiped::Wiped,
};
use aspis_svg::ROOT;
use zeroize::Zeroizing;

use crate::{
    keys::number,
    limits::PERSON,
    look::{
        CURSOR_HIGH, ENTRY_COLUMNS, ENTRY_ROOM, INK, LETTERS, MARK_ABOVE, MARK_HIGH, OF_BAR,
        TITLE_INK,
    },
    paint::cut,
    scene::Scene,
    typed::{Action, Key},
    windows::Area,
};

const ENTER: u32 = number(usages::ENTER);
const KEYPAD_ENTER: u32 = number(usages::KEYPAD_ENTER);
const ESCAPE: u32 = number(usages::ESCAPE);
const BACKSPACE: u32 = number(usages::BACKSPACE);
const TAB: u32 = number(usages::TAB);
const UP: u32 = number(usages::UP);
const DOWN: u32 = number(usages::DOWN);

/// What has the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Up {
    LogIn,
    Locked,
    Choices,
    Windows,
}

/// What a person chooses after F12 in a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Back,
    Lock,
    LogOut,
}

/// In this order. The first one is chosen at the beginning.
const CHOICES: [(Choice, &str); 3] = [
    (Choice::Back, "Back to the windows"),
    (Choice::Lock, "Lock the screen"),
    (Choice::LogOut, "Log out"),
];

/// L9: a passphrase to be looked at by whoever knows it. It is wiped when it is
/// dropped.
pub struct Ask {
    /// The answer comes with this.
    pub number: u64,
    /// Whether it is to begin a login, or to open one that is locked.
    pub begins: bool,
    pub name: Wiped,
    pub phrase: SecretLine,
}

/// What a pad has: L9's, what is typed on the login or the lock pad.
struct Form {
    /// F12 was pressed for it.
    is_open: bool,
    /// On the lock pad nobody types the name.
    name: Zeroizing<String>,
    in_name: bool,
    phrase: SecretLine,
    /// The number of what was asked.
    asked: Option<u64>,
    says: &'static str,
}

impl Form {
    fn new() -> Self {
        Self {
            is_open: false,
            // It never moves, so a passphrase that is typed here by mistake
            // leaves nothing behind.
            name: Zeroizing::new(String::with_capacity(PERSON)),
            in_name: false,
            phrase: SecretLine::new(),
            asked: None,
            says: "",
        }
    }
}

/// See the [module](self).
pub struct Person {
    up: Up,
    form: Form,
    chosen: usize,
    /// Who is logged in.
    name: String,
    asks: u64,
    ask: Option<Ask>,
}

const NOT_SO: &str = "That isn't right. Press F12 and try again.";
const NOT_TYPED: &str = "A passphrase has no such character.";
const LOOKING: &str = "One moment.";

impl Default for Person {
    fn default() -> Self {
        Self::new()
    }
}

impl Person {
    pub fn new() -> Self {
        Self {
            up: Up::LogIn,
            form: Form::new(),
            chosen: 0,
            name: String::new(),
            asks: 0,
            ask: None,
        }
    }

    pub fn up(&self) -> Up {
        self.up
    }

    /// Whether somebody is logged in, also while the screen is locked.
    pub fn is_logged_in(&self) -> bool {
        self.up != Up::LogIn
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The attention key was pressed.
    pub fn press(&mut self) {
        self.shut();
        self.form.is_open = true;
        self.form.in_name = self.up == Up::LogIn;
    }

    /// Display SVG wants the attention key before it gives anybody the keys. So
    /// either somebody has just pressed it and dm hears of it next, or the
    /// screen was locked without dm.
    pub fn shut(&mut self) {
        // Whatever was typed is wiped with the form.
        self.form = Form::new();
        self.ask = None;
        self.chosen = 0;
        if self.up == Up::Windows {
            self.up = Up::Choices;
        }
    }

    /// The screen is locked, whatever was there. Only in a login.
    pub fn lock(&mut self) {
        if self.is_logged_in() {
            self.up = Up::Locked;
            self.form = Form::new();
            self.ask = None;
        }
    }

    /// Back to the windows, which were never locked.
    pub fn go_back(&mut self) {
        if self.up == Up::Choices {
            self.up = Up::Windows;
            self.form = Form::new();
        }
    }

    pub fn log_out(&mut self) {
        let asks = self.asks;
        *self = Self::new();
        self.asks = asks;
    }

    /// L9: the passphrase was right. False if nobody waits for that any more:
    /// whoever asked has to give back what the answer brought.
    pub fn is_right(&mut self, number: u64, name: &str) -> bool {
        if self.form.asked != Some(number) {
            return false;
        }
        if self.up == Up::LogIn {
            // Without memory the bar has no name.
            self.name = one_line(name.as_bytes(), PERSON).map_or(String::new(), |l| l.text);
        }
        self.up = Up::Windows;
        self.form = Form::new();
        true
    }

    /// L9: it wasn't, or nobody could say. False if nobody waits for that.
    pub fn is_wrong(&mut self, number: u64) -> bool {
        let waits = self.form.asked == Some(number);
        if waits {
            self.form = Form::new();
            self.form.says = NOT_SO;
        }
        waits
    }

    /// L9: what is to be looked at.
    pub fn next_ask(&mut self) -> Option<Ask> {
        self.ask.take()
    }

    /// Whether a pad waits for keys: F12 was pressed for it.
    pub fn is_open(&self) -> bool {
        self.up != Up::Windows && self.form.is_open
    }

    /// A key on the pad.
    pub fn key(&mut self, key: &Key) -> Option<Choice> {
        if !self.is_open() {
            return None;
        }
        match self.up {
            Up::Choices => return self.choose(key),
            Up::LogIn | Up::Locked => self.fill(key),
            Up::Windows => {}
        }
        None
    }

    fn choose(&mut self, key: &Key) -> Option<Choice> {
        if key.action == Action::Up {
            return None;
        }
        match key.usage {
            UP => self.chosen = self.chosen.saturating_sub(1),
            DOWN => self.chosen = (self.chosen + 1).min(CHOICES.len() - 1),
            // One that is still held is from before.
            ENTER | KEYPAD_ENTER if key.action == Action::Down => {
                return CHOICES.get(self.chosen).map(|(choice, _)| *choice);
            }
            ESCAPE => return Some(Choice::Back),
            _ => {}
        }
        None
    }

    /// L9: a key on the login or the lock pad.
    fn fill(&mut self, key: &Key) {
        let form = &mut self.form;
        if key.action == Action::Up || !form.is_open || form.asked.is_some() {
            return;
        }
        form.says = "";
        match key.usage {
            ENTER | KEYPAD_ENTER | TAB if key.action != Action::Down => {}
            ENTER | KEYPAD_ENTER | TAB if form.in_name => form.in_name = form.name.is_empty(),
            ENTER | KEYPAD_ENTER => {
                let name = match self.up {
                    Up::LogIn => Wiped::of(&form.name),
                    _ => Wiped::of(&self.name),
                };
                let Ok(name) = name else {
                    form.says = crate::commands::NO_MEMORY;
                    return;
                };
                self.asks += 1;
                form.asked = Some(self.asks);
                form.says = LOOKING;
                self.ask = Some(Ask {
                    number: self.asks,
                    begins: self.up == Up::LogIn,
                    name,
                    phrase: core::mem::replace(&mut form.phrase, SecretLine::new()),
                });
            }
            BACKSPACE if form.in_name => {
                form.name.pop();
            }
            BACKSPACE => {
                form.phrase.back();
            }
            ESCAPE => {
                form.phrase.clear();
                form.in_name = self.up == Up::LogIn;
            }
            _ if key.modifiers & (CONTROL | META) != 0 && key.modifiers & ALT == 0 => {}
            _ if form.in_name => {
                let fits = form.name.len() + key.text().len() <= PERSON;
                if fits && !key.text().chars().any(char::is_control) {
                    form.name.push_str(key.text());
                }
            }
            _ => {
                if !form.phrase.type_text(key.text()) {
                    form.says = NOT_TYPED;
                }
            }
        }
    }

    /// What the pad shows, and where its cursor is. Nothing here is a program's
    /// word.
    pub fn scene(&self, size: (i32, i32)) -> (Scene, Option<Area>) {
        let mut pad = Lines::new(size);
        let mut cursor = None;
        match self.up {
            Up::Windows => {}
            Up::Choices => {
                pad.title("You are logged in");
                pad.line(2, &format!("{} is logged in.", self.name));
                pad.line(3, "Nothing here needs a passphrase, and nothing is locked.");
                for (nth, (_, what)) in CHOICES.iter().enumerate() {
                    let row = 5 + nth as i32;
                    if nth == self.chosen {
                        pad.mark(row);
                        pad.write(row, what, TITLE_INK);
                    } else {
                        pad.line(row, what);
                    }
                }
                pad.line(
                    9,
                    match self.form.is_open {
                        true => "The arrows choose, and Enter takes. Escape goes back.",
                        false => "Press F12 to choose.",
                    },
                );
            }
            // L9.
            Up::LogIn | Up::Locked => {
                let begins = self.up == Up::LogIn;
                pad.title(if begins { "Log in" } else { "Locked" });
                if !self.form.is_open {
                    let to = if begins { "log in" } else { "open the screen" };
                    pad.line(2, &format!("Press F12 to {to}."));
                    pad.line(
                        5,
                        "Press it each time before you type a passphrase. Nothing true",
                    );
                    pad.line(6, "asks for one before that.");
                } else {
                    let name: &str = if begins { &self.form.name } else { &self.name };
                    let dots = "*".repeat(self.form.phrase.dots().min(PERSON));
                    pad.pair(2, "Name:", name);
                    pad.pair(4, "Passphrase:", &dots);
                    let (row, long) = match self.form.in_name {
                        true => (2, name.chars().count()),
                        false => (4, dots.len()),
                    };
                    let before = BEHIND + long;
                    cursor = self.form.asked.is_none().then(|| pad.cell(row, before));
                }
                pad.line(9, self.form.says);
            }
        }
        (pad.scene, cursor)
    }
}

/// The column where what is typed begins.
const BEHIND: usize = 13;

/// Lines of text in a frame.
struct Lines {
    scene: Scene,
}

impl Lines {
    fn new((wide, high): (i32, i32)) -> Self {
        let mut scene = Scene::new();
        let all = Area::new(0, 0, wide, high);
        scene.rect(1, ROOT, all, OF_BAR.pale);
        scene.frame(2, ROOT, all, OF_BAR.dark);
        Self { scene }
    }

    fn cell(&self, row: i32, column: usize) -> Area {
        let column = i32::try_from(column).unwrap_or(0).min(ENTRY_COLUMNS - 1);
        Area::new(
            ENTRY_ROOM + column * LETTERS.width,
            ENTRY_ROOM + row * LETTERS.line,
            LETTERS.width,
            CURSOR_HIGH,
        )
    }

    fn mark(&mut self, row: i32) {
        let at = self.cell(row, 0);
        let wide = ENTRY_COLUMNS * LETTERS.width;
        let ground = Area::new(at.x, at.y - MARK_ABOVE, wide, MARK_HIGH);
        self.scene.rect(6, ROOT, ground, OF_BAR.dark);
    }

    fn write(&mut self, row: i32, text: &str, color: aspis_raster::Color) {
        let at = self.cell(row, 0);
        let text = cut(text, ENTRY_COLUMNS as usize);
        let place = (at.x, at.y + LETTERS.stand);
        self.scene
            .letters(10 + row as u32, ROOT, place, color, &text);
    }

    fn line(&mut self, row: i32, text: &str) {
        self.write(row, text, INK);
    }

    /// A word and what is typed behind it.
    fn pair(&mut self, row: i32, word: &str, typed: &str) {
        self.line(row, word);
        let at = self.cell(row, BEHIND);
        let place = (at.x, at.y + LETTERS.stand);
        self.scene.letters(40 + row as u32, ROOT, place, INK, typed);
    }

    fn title(&mut self, text: &str) {
        self.write(0, text, OF_BAR.dark);
    }
}
