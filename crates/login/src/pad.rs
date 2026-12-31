// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad on which a person logs in, and on which the same person opens a
//! screen that is locked. Keys, answers and the time go in. A [`Picture`] and
//! [`Call`]s come out.
//!
//! | State | What goes on |
//! |---|---|
//! | Closed | F12. Nothing typed is taken before |
//! | F12 was pressed, and no field is there yet | The provider is ready, and the wait after wrong tries is over |
//! | The name, and then the passphrase or a one-time code | Enter |
//! | A new passphrase, twice | Only behind something with a code's form |
//! | Checking | One call is under way |
//! | The date, and whether it goes back | Only behind the right passphrase of an administrator who logs in on a node without a date. An unlock never asks |
//! | This node was restored | Nothing. There is no field |
//!
//! **One press of F12 is good for one entry.** It clears whatever was there. So
//! does [`Pad::shut`], when the keys are gone without it.
//!
//! **The answer to a call that nobody waits for any more opens nothing.** If it
//! has a login, that is ended.

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::{fmt, mem};

use aspis_ceremony::code::Code;
use aspis_interfaces::aspis::login::v1::{
    consts,
    types::{WaitsFor, Weakness},
};
use aspis_pad::{
    clean::one_line,
    secret::SecretLine,
    taste::{ALT, CONTROL, META},
    wiped::Wiped,
};
use aspis_seal::{Phrase, phrase::Weak};
use aspis_words::when::{self, Moment, When};
use zeroize::Zeroizing;

use crate::{
    said::{No, Opened, Over, PersonId, Said},
    taste::{COLUMNS, Does, FIELD, KEYS, LOOK_AGAIN, MARK, RESTORED_AGAIN, ROWS, TRIAL_REALM},
    texts::{self, Rows, Why},
};

const SECOND: u64 = 1_000_000_000;
/// The longest name of a person, in octets.
const LONGEST_NAME: usize = consts::MAX_NAME as usize;
/// The longest text of a date.
const LONGEST_DATE: usize = 19;
/// How much of a name the bar and the pad show, in octets.
const SHOWN_NAME: usize = 48;

/// What a key does to a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Down,
    /// It is still down.
    Repeat,
    Up,
}

/// A key, as Display SVG tells it.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    /// The page of the USB HID Usage Tables in the upper 16 bits, the usage in
    /// the lower.
    pub usage: u32,
    pub action: Action,
    /// What is held beside it, as `aspis.surface/1` numbers it.
    pub modifiers: u8,
    /// What it types.
    pub text: &'a str,
}

/// What the other half is to do. **It has the only copy of what was typed,** and
/// wipes it with itself.
pub struct Call {
    /// The answer comes with this.
    pub number: u64,
    pub what: What,
}

pub enum What {
    /// Whether the provider is ready, and whether the node was restored.
    Look,
    LogIn {
        name: Wiped,
        phrase: Phrase,
    },
    /// The code is used up, and this is the passphrase from now on.
    First {
        name: Wiped,
        code: Phrase,
        phrase: Phrase,
    },
    /// It was `time` at `at`, in nanoseconds of the node's running count.
    Confirm {
        login: u64,
        time: i64,
        at: u64,
        go_back: bool,
    },
    /// This login is the screen's from now on: its tokens are to be there. It
    /// needs no answer.
    Keep {
        login: u64,
    },
    /// Nobody needs this login. It needs no answer.
    End {
        login: u64,
    },
}

/// It says what a call is for, and nothing of what was typed.
impl fmt::Debug for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.what {
            What::Look => "Look",
            What::LogIn { .. } => "LogIn",
            What::First { .. } => "First",
            What::Confirm { .. } => "Confirm",
            What::Keep { .. } => "Keep",
            What::End { .. } => "End",
        };
        write!(f, "{what} {}", self.number)
    }
}

/// Who is logged in.
#[derive(Clone, PartialEq, Eq)]
pub struct Who {
    /// The provider's number of the login.
    pub login: u64,
    pub person: PersonId,
    /// The name to log in with again.
    given: String,
    /// The same as it is shown: in one line, and not too long.
    name: String,
}

impl Who {
    fn of(opened: &Opened) -> Self {
        // Without memory nothing is shown.
        let shown = one_line(opened.name.as_bytes(), SHOWN_NAME);
        Who {
            login: opened.login,
            person: opened.person,
            given: opened.name.clone(),
            name: shown.map_or(String::new(), |line| line.text),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// The screen opens. What the person is to be told is in lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opens {
    /// Somebody has logged in.
    Begins(Vec<String>),
    /// The one whose screen it is came back.
    Unlocks(Vec<String>),
}

/// How a row looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Title,
    Plain,
    /// The choice that Enter would take.
    Chosen,
}

/// A text on the pad.
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    pub row: usize,
    pub column: usize,
    /// It may have been typed.
    pub text: Zeroizing<String>,
    pub look: Look,
}

/// All that the pad shows, and where its cursor is: the row and the column.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Picture {
    pub rows: Vec<Row>,
    pub cursor: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Closed,
    /// F12 was pressed, and there is no field yet.
    Waits,
    Name,
    Secret,
    New,
    Again,
    Checking,
    /// Whether the clock is right.
    Date,
    Setting,
    /// Whether the date goes back.
    Floor,
}

/// What is known of the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    Nothing,
    Ready,
    Restored,
    NotNow(WaitsFor),
    /// Nobody serves, or nobody answers.
    Away,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    LogIn,
    First,
    Confirm,
}

/// What is typed.
struct Form {
    /// It never moves, so a passphrase that is typed here by mistake leaves
    /// nothing behind.
    name: Zeroizing<String>,
    /// The line that is typed now, if it is a secret.
    secret: SecretLine,
    code: Option<Phrase>,
    /// The new passphrase as it was typed first, and its letters.
    new: Option<(Phrase, usize)>,
    date: String,
}

impl Form {
    fn new() -> Self {
        Self {
            name: Zeroizing::new(String::with_capacity(LONGEST_NAME)),
            secret: SecretLine::new(),
            code: None,
            new: None,
            date: String::new(),
        }
    }

    /// Hands over what was typed in the secret's line.
    fn take(&mut self) -> Phrase {
        mem::replace(&mut self.secret, SecretLine::new()).finish()
    }
}

/// See the [module](self).
pub struct Pad {
    now: u64,
    /// Whether the pad is on the screen, and not somebody's windows.
    is_up: bool,
    who: Option<Who>,
    /// Why the screen of whoever is logged in is locked.
    locked: Why,
    at: At,
    form: Form,
    says: Vec<Cow<'static, str>>,
    /// Until then the provider checks no try.
    wait: u64,
    known: Known,
    /// Whether that was asked since F12 was pressed.
    is_fresh: bool,
    /// The number of the question for it, if it is under way.
    look: Option<u64>,
    look_at: u64,
    asked: Option<(u64, Kind)>,
    /// The login of an administrator who is to say what the date is.
    held: Option<Opened>,
    /// The time that they gave, and when.
    given: (i64, u64),
    floor: i64,
    goes_back: bool,
    number: u64,
    calls: Vec<Call>,
    /// dm ended, and whoever was there has to hear what is gone.
    lost: bool,
}

impl Default for Pad {
    fn default() -> Self {
        Self::new()
    }
}

/// A new passphrase that is refused, in the provider's words.
fn weakness(weak: Weak) -> Weakness {
    match weak {
        Weak::TooShort => Weakness::TOO_SHORT,
        Weak::TooLong => Weakness::TOO_LONG,
        Weak::FewDifferent => Weakness::FEW_DIFFERENT,
        Weak::Listed => Weakness::LISTED,
    }
}

/// Whether this has the form of a one-time code. A person whose passphrase had
/// it could never log in, so none is taken.
fn is_code(phrase: &Phrase) -> bool {
    phrase.as_bytes().and_then(Code::read).is_some()
}

/// Reads `2026-12-30 21:45`, in seconds since 1970.
fn read_date(text: &str) -> Option<i64> {
    let (date, time) = text.trim().split_once(' ')?;
    let read = |text: &str| when::read(text.trim().as_bytes());
    match (read(date)?, read(time)?) {
        (
            When {
                date: Some(date),
                time: None,
            },
            When {
                date: None,
                time: Some(time),
            },
        ) => Some(Moment { date, time }.seconds()),
        _ => None,
    }
}

impl Pad {
    /// Nobody is logged in, and nobody has pressed F12.
    pub fn new() -> Self {
        Self {
            now: 0,
            is_up: true,
            who: None,
            locked: Why::ByHand,
            at: At::Closed,
            form: Form::new(),
            says: Vec::new(),
            wait: 0,
            known: Known::Nothing,
            is_fresh: false,
            look: None,
            look_at: 0,
            asked: None,
            held: None,
            given: (0, 0),
            floor: 0,
            goes_back: false,
            number: 0,
            calls: Vec::new(),
            lost: false,
        }
    }

    /// This dm isn't the node's first. The pad says so until somebody logs in.
    pub fn has_started_again(&mut self) {
        self.lost = true;
    }

    // ---- For whoever looks ------------------------------------------------

    /// Who is logged in, also while the screen is locked.
    pub fn who(&self) -> Option<&Who> {
        self.who.as_ref()
    }

    /// Whether somebody's windows are behind the pad.
    pub fn is_locked(&self) -> bool {
        self.is_up && self.who.is_some()
    }

    /// Whether F12 was pressed for what is there now. If not, no key does
    /// anything.
    pub fn is_open(&self) -> bool {
        self.at != At::Closed
    }

    /// Whether anybody waits for the answer to this call. If not, it can be
    /// canceled.
    pub fn waits_for(&self, number: u64) -> bool {
        self.look == Some(number) || self.asked.is_some_and(|(n, _)| n == number)
    }

    /// Whether what was typed was sent, and the answer isn't there yet. The person
    /// waits then, and has nothing to do.
    pub fn is_checking(&self) -> bool {
        matches!(self.at, At::Checking | At::Setting)
    }

    /// Whether there is anything typed that isn't sent.
    pub fn has_typed(&self) -> bool {
        let form = &self.form;
        !form.name.is_empty() || form.secret.dots() > 0 || form.code.is_some() || form.new.is_some()
    }

    // ---- What the other half does -----------------------------------------

    /// The next call to make. One after another, in this order.
    pub fn next_call(&mut self) -> Option<Call> {
        (!self.calls.is_empty()).then(|| self.calls.remove(0))
    }

    fn call(&mut self, what: What) -> u64 {
        self.number += 1;
        let number = self.number;
        self.calls.push(Call { number, what });
        number
    }

    fn end(&mut self, login: u64) {
        self.call(What::End { login });
    }

    // ---- What the person does ---------------------------------------------

    /// F12 was pressed: whatever was there is wiped, and a new entry begins.
    pub fn press(&mut self, now: u64) {
        let had_new = matches!(self.asked, Some((_, Kind::First)));
        self.shut(now);
        if had_new {
            // It may have been stored just before.
            self.says(texts::STOPPED_NEW);
        }
        self.at = At::Waits;
        self.look_at = now;
        self.is_fresh = false;
        self.turn(now);
    }

    /// The keys are gone, and F12 has to come before the next one. Nothing typed
    /// is left.
    pub fn shut(&mut self, now: u64) {
        self.now = now;
        self.form = Form::new();
        self.says.clear();
        self.asked = None;
        // What wasn't sent yet isn't sent.
        self.calls.retain(|call| {
            !matches!(
                call.what,
                What::LogIn { .. } | What::First { .. } | What::Confirm { .. }
            )
        });
        if let Some(held) = self.held.take() {
            self.end(held.login);
        }
        self.goes_back = false;
        self.at = At::Closed;
    }

    /// The screen is locked. Only in a login. Whatever was there is wiped.
    pub fn lock(&mut self, now: u64, why: Why) {
        self.shut(now);
        if self.who.is_none() {
            return;
        }
        // That the login is over counts for more than why it was locked before.
        if !self.is_up || matches!(why, Why::Over(_)) {
            self.locked = why;
        }
        self.is_up = true;
        self.look_at = now;
        self.is_fresh = false;
    }

    /// The person leaves. Their login is ended.
    pub fn log_out(&mut self, now: u64) {
        self.shut(now);
        if let Some(who) = self.who.take() {
            self.end(who.login);
        }
        self.is_up = true;
        self.look_at = now;
        self.is_fresh = false;
    }

    /// Whether this login is the one that the screen has, of which somebody says
    /// that it is over. Then the screen has to be locked, or the person be logged
    /// out.
    pub fn is_over(&mut self, login: u64, over: Over) -> bool {
        let is_ours = self.who.as_ref().is_some_and(|who| who.login == login);
        if is_ours {
            match over {
                Over::Gone => self.known = Known::Nothing,
                Over::Restored => self.known = Known::Restored,
                Over::TooOld | Over::Replaced | Over::NoToken | Over::Person => {}
            }
        }
        is_ours
    }

    /// The field that an entry begins with.
    fn first(&self) -> At {
        match self.who {
            None => At::Name,
            Some(_) => At::Secret,
        }
    }

    /// A key on the pad.
    pub fn key(&mut self, now: u64, key: &Key<'_>) {
        self.turn(now);
        if key.action == Action::Up {
            return;
        }
        let does = KEYS.iter().find(|(usage, _)| *usage == key.usage);
        let does = does.map(|(_, does)| *does);
        let once = matches!(does, Some(Does::Enter | Does::Next | Does::Clear));
        if once && key.action != Action::Down {
            // One that is still held is from before.
            return;
        }
        let is_command = key.modifiers & (CONTROL | META) != 0 && key.modifiers & ALT == 0;
        let text = match does {
            None if !is_command => key.text,
            _ => "",
        };
        match self.at {
            At::Name => self.name_key(does, text),
            At::Secret | At::New | At::Again => self.secret_key(does, text),
            At::Date => self.date_key(does, text),
            At::Floor => self.floor_key(does),
            At::Closed | At::Waits | At::Checking | At::Setting => {}
        }
    }

    fn begin_again(&mut self) {
        self.form = Form::new();
        self.at = self.first();
    }

    fn name_key(&mut self, does: Option<Does>, text: &str) {
        self.says.clear();
        let name = &mut self.form.name;
        match does {
            Some(Does::Enter | Does::Next) if !name.trim().is_empty() => self.at = At::Secret,
            Some(Does::Back) => {
                name.pop();
            }
            Some(Does::Clear) => self.begin_again(),
            Some(_) => {}
            None if text.chars().any(char::is_control) => {}
            None if name.len() + text.len() > LONGEST_NAME => self.says(texts::NAME_TOO_LONG),
            None => name.push_str(text),
        }
    }

    fn secret_key(&mut self, does: Option<Does>, text: &str) {
        self.says.clear();
        let line = &mut self.form.secret;
        match does {
            Some(Does::Enter) if line.dots() > 0 => self.enter(),
            Some(Does::Back) => {
                line.back();
            }
            Some(Does::Clear) => self.begin_again(),
            Some(_) => {}
            None => {
                if !line.type_text(text) {
                    self.says(texts::NOT_TYPED);
                }
            }
        }
    }

    /// Enter in a field with a secret.
    fn enter(&mut self) {
        let dots = self.form.secret.dots();
        let phrase = self.form.take();
        match self.at {
            At::New => {
                if let Err(weak) = phrase.check_new() {
                    self.says(texts::weak(weakness(weak)));
                } else if is_code(&phrase) {
                    self.says(texts::LIKE_A_CODE);
                } else {
                    self.form.new = Some((phrase, dots));
                    self.at = At::Again;
                }
            }
            At::Again => {
                let (new, code) = (self.form.new.take(), self.form.code.take());
                if new.is_some_and(|(new, _)| new == phrase)
                    && let Some(code) = code
                {
                    self.sends(Kind::First, |name| What::First { name, code, phrase });
                } else {
                    // The code is still good.
                    self.form.code = code;
                    self.says(texts::NOT_THE_SAME);
                    self.at = At::New;
                }
            }
            _ if phrase.as_bytes().is_none() => self.says(texts::NOT_SENT),
            _ if is_code(&phrase) => {
                self.form.code = Some(phrase);
                self.at = At::New;
            }
            _ => self.sends(Kind::LogIn, |name| What::LogIn { name, phrase }),
        }
    }

    /// Sends the entry, and nothing of it is left here.
    fn sends(&mut self, kind: Kind, what: impl FnOnce(Wiped) -> What) {
        let name = match &self.who {
            Some(who) => Wiped::of(&who.given),
            None => Wiped::of(self.form.name.trim()),
        };
        self.form = Form::new();
        let Ok(name) = name else {
            self.at = At::Closed;
            self.says(texts::NO_MEMORY);
            return;
        };
        let number = self.call(what(name));
        self.asked = Some((number, kind));
        self.at = At::Checking;
    }

    fn date_key(&mut self, does: Option<Does>, text: &str) {
        self.says.clear();
        let date = &mut self.form.date;
        match does {
            Some(Does::Enter) => {
                let clock = self.held.as_ref().and_then(|held| held.ask);
                let given = match date.trim() {
                    // "Yes, the clock is right."
                    "" => clock.and_then(|clock| Some((clock.time?, clock.at))),
                    typed => read_date(typed).map(|time| (time, self.now)),
                };
                match given {
                    Some(given) => {
                        self.given = given;
                        self.confirms(false);
                    }
                    None => self.says(texts::NO_SUCH_DATE),
                }
            }
            Some(Does::Back) => {
                date.pop();
            }
            Some(Does::Clear) => date.clear(),
            Some(_) => {}
            None => {
                let fits = date.len() + text.len() <= LONGEST_DATE;
                if fits && text.chars().all(|c| (' '..='~').contains(&c)) {
                    date.push_str(text);
                }
            }
        }
    }

    /// **The first Enter never sets the date back:** it takes the choice that is
    /// there first, which is no.
    fn floor_key(&mut self, does: Option<Does>) {
        match does {
            Some(Does::Up) => self.goes_back = false,
            Some(Does::Down) => self.goes_back = true,
            Some(Does::Enter) if self.goes_back => self.confirms(true),
            Some(Does::Enter | Does::Clear) => self.at = At::Date,
            _ => {}
        }
    }

    fn confirms(&mut self, go_back: bool) {
        self.form.date.clear();
        self.goes_back = false;
        let Some(login) = self.held.as_ref().map(|held| held.login) else {
            self.at = At::Closed;
            return;
        };
        let (time, at) = self.given;
        let number = self.call(What::Confirm {
            login,
            time,
            at,
            go_back,
        });
        self.asked = Some((number, Kind::Confirm));
        self.at = At::Setting;
    }

    // ---- What the provider says -------------------------------------------

    /// The answer to a call. Something is given back if the screen opens now.
    ///
    /// **If nobody waits for it, a login that it brings is ended.**
    pub fn answer(&mut self, now: u64, number: u64, said: Said) -> Option<Opens> {
        self.now = now;
        if self.look == Some(number) {
            self.look = None;
            self.looked(&said);
            self.ends(said);
            return None;
        }
        let kind = match self.asked {
            Some((n, kind)) if n == number => kind,
            _ => {
                self.ends(said);
                return None;
            }
        };
        self.asked = None;
        match (kind, said) {
            (Kind::LogIn | Kind::First, Said::Opened(opened)) => self.opened(*opened),
            (Kind::Confirm, Said::Done) => {
                let held = self.held.take()?;
                Some(self.takes(held))
            }
            (Kind::LogIn | Kind::First, Said::No(no)) => {
                self.refused(no, kind == Kind::First);
                None
            }
            (Kind::Confirm, Said::No(no)) => {
                self.not_set(no);
                None
            }
            // An answer to another question than this one.
            (Kind::Confirm, said @ Said::Opened(_)) => {
                self.ends(said);
                self.not_set(No::Odd);
                None
            }
            (Kind::LogIn | Kind::First, Said::Done) => {
                self.refused(No::Odd, kind == Kind::First);
                None
            }
        }
    }

    /// Nobody wants what this brings.
    fn ends(&mut self, said: Said) {
        if let Said::Opened(opened) = said {
            self.end(opened.login);
        }
    }

    /// The passphrase was right.
    fn opened(&mut self, opened: Opened) -> Option<Opens> {
        let is_another = |who: &Who| who.person != opened.person;
        if self.who.as_ref().is_some_and(is_another) {
            // Somebody else has this name now. They hear what a wrong
            // passphrase hears.
            self.end(opened.login);
            self.refused(No::Wrong(0), false);
            return None;
        }
        // Whoever comes back gets their screen, also without a date, and isn't
        // asked for one: they may not know it (ADR 0099, rule 20, proposed).
        if opened.no_date && self.who.is_none() {
            if opened.ask.is_some() {
                self.held = Some(opened);
                self.at = At::Date;
            } else {
                self.end(opened.login);
                self.closes(texts::NEEDS_A_DATE);
            }
            return None;
        }
        Some(self.takes(opened))
    }

    /// The login is the screen's. The one before is ended.
    fn takes(&mut self, opened: Opened) -> Opens {
        let old = self.who.replace(Who::of(&opened));
        self.call(What::Keep {
            login: opened.login,
        });
        self.form = Form::new();
        self.says.clear();
        self.at = At::Closed;
        self.is_up = false;
        self.lost = false;
        self.known = Known::Ready;
        let mut notices = texts::notices(&opened);
        if old.is_some() && opened.no_date && opened.ask.is_some() {
            notices.push(String::from(texts::UNDATED));
        }
        match old {
            None => Opens::Begins(notices),
            Some(old) => {
                self.end(old.login);
                Opens::Unlocks(notices)
            }
        }
    }

    fn says(&mut self, rows: Rows) {
        self.says = rows.iter().map(|row| Cow::Borrowed(*row)).collect();
    }

    /// Says this, and the next entry needs F12.
    fn closes(&mut self, rows: Rows) {
        self.form = Form::new();
        self.says(rows);
        self.at = At::Closed;
        self.is_fresh = false;
        self.look_at = self.now.saturating_add(LOOK_AGAIN);
    }

    /// No login came of it. **Everything that isn't named here is one more that
    /// nobody knows,** and opens nothing.
    fn refused(&mut self, no: No, is_new: bool) {
        self.learns(no);
        let rows = match no {
            No::Wrong(_) => texts::WRONG,
            No::Wait(_) => texts::NOT_CHECKED,
            No::Suspended => texts::SUSPENDED,
            No::BadPassphrase(why) => texts::weak(why),
            No::CodeUsed => texts::CODE_USED,
            No::CodeEnded => texts::CODE_ENDED,
            No::Unfinished if is_new => texts::UNFINISHED_NEW,
            No::Unfinished => texts::UNFINISHED,
            No::NotNow(what) => texts::waits(what),
            // The page about it says all.
            No::Restored => &[],
            _ if is_new => texts::NO_ANSWER_NEW,
            _ => texts::NO_ANSWER,
        };
        self.closes(rows);
        if matches!(no, No::NotNow(_)) {
            self.says.push(Cow::Borrowed(texts::TYPED_IS_GONE));
        }
        if let No::Wrong(wait_s) | No::Wait(wait_s) = no {
            let wait = u64::from(wait_s).saturating_mul(SECOND);
            self.wait = self.now.saturating_add(wait);
        }
    }

    /// The date wasn't set, or nobody knows. The administrator is still there,
    /// but for some answers.
    fn not_set(&mut self, no: No) {
        self.learns(no);
        self.at = At::Date;
        match no {
            No::BeforeFloor(floor) => {
                self.floor = floor;
                self.at = At::Floor;
            }
            No::BeforeBuild(build) => {
                self.says = Vec::from([Cow::Owned(texts::before_build(build))]);
            }
            No::ClockMoved(clock) => {
                if let Some(held) = &mut self.held {
                    held.ask = Some(clock);
                }
                self.says(texts::CLOCK_MOVED);
            }
            No::NotNow(what) => self.says(texts::waits(what)),
            No::Unfinished | No::Late | No::Lost => self.says(texts::MAYBE_SET),
            // The login is over, or nobody can say that it isn't.
            _ => {
                if let Some(held) = self.held.take() {
                    self.end(held.login);
                }
                self.closes(match no {
                    No::NotAdministrator => texts::NOT_ADMINISTRATOR,
                    No::Restored => &[],
                    _ => texts::NO_ANSWER,
                });
            }
        }
    }

    /// What an answer says of the provider, whatever was asked.
    fn learns(&mut self, no: No) {
        match no {
            No::Restored => self.known = Known::Restored,
            No::NotNow(what) => self.known = Known::NotNow(what),
            No::Gone | No::Late | No::Lost => self.known = Known::Nothing,
            _ => {}
        }
    }

    /// The answer to [`What::Look`].
    fn looked(&mut self, said: &Said) {
        self.is_fresh = true;
        self.known = match said {
            // It has no login of that number, so it has all that it needs to
            // say so.
            Said::No(No::Ended(_)) => Known::Ready,
            Said::No(No::Restored) => Known::Restored,
            Said::No(No::NotNow(what)) => Known::NotNow(*what),
            _ => Known::Away,
        };
        let after = match self.known {
            Known::Restored => RESTORED_AGAIN,
            _ => LOOK_AGAIN,
        };
        self.look_at = self.now.saturating_add(after);
        let is_field = matches!(self.at, At::Name | At::Secret | At::New | At::Again);
        if self.known == Known::Restored && is_field {
            self.form = Form::new();
            self.says.clear();
            self.at = At::Waits;
        }
        self.turn(self.now);
    }

    // ---- What time does ---------------------------------------------------

    /// Whether the pad asks what is known of the provider.
    fn wants_look(&self) -> bool {
        let may = !matches!(self.at, At::Checking | At::Date | At::Setting | At::Floor);
        self.is_up && may && self.look.is_none() && (!self.is_fresh || self.known != Known::Ready)
    }

    /// Time has gone by.
    pub fn turn(&mut self, now: u64) {
        self.now = self.now.max(now);
        if self.at == At::Waits && self.known == Known::Ready && self.wait <= self.now {
            self.at = self.first();
        }
        if self.wants_look() && self.look_at <= self.now {
            self.look = Some(self.call(What::Look));
        }
    }

    /// When [`turn`](Self::turn) has something to do next, or the picture
    /// changes by itself.
    pub fn next(&self) -> Option<u64> {
        if !self.is_up {
            return None;
        }
        let look = self.wants_look().then_some(self.look_at);
        // The second that is shown is over.
        let counts = self.left().map(|left| self.wait - (left - 1) * SECOND);
        let clock = self.held.as_ref().and_then(|held| held.ask);
        let minute = clock.filter(|_| self.at == At::Date).and_then(|clock| {
            let time = clock.time_at(self.now)?;
            let since = self.now.saturating_sub(clock.at) / SECOND;
            let more = u64::try_from(60 - time.rem_euclid(60)).ok()?;
            Some(clock.at.saturating_add((since + more) * SECOND))
        });
        look.into_iter().chain(counts).chain(minute).min()
    }

    /// The seconds until the next try is checked, rounded up.
    fn left(&self) -> Option<u64> {
        let left = self.wait.checked_sub(self.now)?.div_ceil(SECOND);
        (left > 0).then_some(left)
    }

    // ---- What a person sees -----------------------------------------------

    /// What the pad shows. Nothing of it is a program's word.
    pub fn picture(&self) -> Picture {
        let mut page = Page::default();
        if self.known == Known::Restored && !matches!(self.at, At::Checking) {
            page.title(texts::RESTORED);
            page.rows(2, texts::RESTORED_SAYS);
            if let Some(who) = &self.who {
                page.line(8, &texts::whose(&who.name, Why::Over(Over::Restored)));
                page.line(9, texts::RESTORED_WINDOWS);
            }
            return page.0;
        }
        let title = match self.who {
            None => texts::LOG_IN,
            Some(_) => texts::LOCKED,
        };
        match self.at {
            At::Closed => self.closed(&mut page, title),
            At::Waits => {
                page.title(title);
                if let Some(left) = self.left() {
                    page.line(2, &texts::next_try(left));
                    page.line(3, texts::LETTERS_LATER);
                } else {
                    self.status(&mut page, 2);
                }
                self.said(&mut page, 5);
            }
            At::Name | At::Secret => self.entry(&mut page, title),
            At::New | At::Again => self.new_passphrase(&mut page),
            At::Checking => {
                page.title(title);
                page.line(2, texts::CHECKING);
                page.line(3, texts::CHECKING_STOPS);
            }
            At::Date => self.date(&mut page),
            At::Setting => {
                page.title(texts::NO_DATE);
                page.line(2, texts::SETTING);
                page.line(3, texts::CHECKING_STOPS);
            }
            At::Floor => {
                page.title(texts::BACK);
                page.line(2, texts::HAS_HAD);
                page.line(3, &format!("  {} UTC", texts::date(self.floor)));
                page.line(4, texts::EARLIER);
                page.line(5, &format!("  {} UTC", texts::date(self.given.0)));
                page.rows(6, texts::BACK_MEANS);
                page.choice(8, texts::NOT_BACK, !self.goes_back);
                page.choice(9, texts::YES_BACK, self.goes_back);
                page.line(11, texts::CHOICE_KEYS);
            }
        }
        page.0
    }

    /// Before F12.
    fn closed(&self, page: &mut Page, title: &str) {
        page.title(title);
        let press = match self.who {
            None => texts::PRESS_TO_LOG_IN,
            Some(_) => texts::PRESS_TO_OPEN,
        };
        page.line(2, press);
        if !self.says.is_empty() || self.left().is_some() {
            let next = self.said(page, 4);
            if let Some(left) = self.left() {
                page.line(next, &texts::next_try(left));
            }
        } else if let Some(who) = &self.who {
            page.line(4, &texts::whose(&who.name, self.locked));
            page.rows(5, texts::why(self.locked));
        } else {
            self.status(page, 4);
        }
        page.rows(7, texts::PRESS_EACH_TIME);
        if self.who.is_none() && self.lost {
            page.rows(9, texts::LOST);
        } else if self.who.is_none() {
            page.rows(9, texts::DISKS);
            if TRIAL_REALM {
                page.line(11, texts::TRIAL);
            }
        }
    }

    /// What the provider isn't ready for.
    fn status(&self, page: &mut Page, row: usize) {
        let what = match self.known {
            Known::Nothing if self.at == At::Waits => texts::MOMENT,
            Known::NotNow(what) => texts::waits(what),
            Known::Away => texts::AWAY,
            Known::Nothing | Known::Ready | Known::Restored => return,
        };
        page.rows(row, what);
        if self.known != Known::Nothing {
            page.line(row + what.len(), texts::GOES_ON);
        }
    }

    /// Shows what there is to say, and gives back the next row.
    fn said(&self, page: &mut Page, from: usize) -> usize {
        let mut row = from;
        for text in &self.says {
            page.line(row, text);
            row += 1;
        }
        row
    }

    fn entry(&self, page: &mut Page, title: &str) {
        page.title(title);
        let form = &self.form;
        let is_name = self.at == At::Name;
        match &self.who {
            None => {
                page.typed(2, texts::NAME, NAMES, &form.name, is_name);
                page.line(4, texts::EITHER);
                page.typed(5, "", NAMES, &stars(form.secret.dots()), !is_name);
            }
            Some(who) => {
                page.line(2, &texts::whose(&who.name, self.locked));
                let stars = stars(form.secret.dots());
                page.typed(4, texts::PASSPHRASE, NAMES, &stars, true);
            }
        }
        self.said(page, 7);
        page.line(11, texts::FIELD_KEYS);
    }

    fn new_passphrase(&self, page: &mut Page) {
        page.title(texts::NEW);
        page.rows(2, texts::RULES);
        let (form, is_new) = (&self.form, self.at == At::New);
        let (first, second) = match &form.new {
            None => (form.secret.dots(), 0),
            Some((_, dots)) => (*dots, form.secret.dots()),
        };
        page.typed(6, texts::NEW_ONE, NEW_ONES, &stars(first), is_new);
        page.typed(7, texts::ONCE_MORE, NEW_ONES, &stars(second), !is_new);
        self.said(page, 9);
        page.line(11, texts::FIELD_KEYS);
    }

    fn date(&self, page: &mut Page) {
        page.title(texts::NO_DATE);
        let clock = self.held.as_ref().and_then(|held| held.ask);
        match clock.and_then(|clock| clock.time_at(self.now)) {
            Some(time) => {
                let time = texts::date(time);
                page.line(2, &format!("{}  {time} UTC", texts::CLOCK_SAYS));
                page.rows(3, texts::IS_IT_RIGHT);
            }
            None => {
                page.line(2, texts::NO_CLOCK);
                page.rows(4, texts::TYPE_IT);
            }
        }
        page.line(5, &format!("  {}", texts::FORM));
        page.typed(7, texts::DATE, NAMES, &self.form.date, true);
        self.said(page, 9);
        page.line(11, texts::ALL_UTC);
    }
}

/// The columns where what is typed begins: on the pad for a name and a
/// passphrase, and on that for a new one.
const NAMES: usize = 13;
const NEW_ONES: usize = 16;

fn stars(dots: usize) -> Zeroizing<String> {
    let shown = dots.min(FIELD);
    let mut all = Zeroizing::new(String::with_capacity(shown));
    all.extend((0..shown).map(|_| MARK));
    all
}

/// A picture that is being made.
#[derive(Default)]
struct Page(Picture);

impl Page {
    fn put(&mut self, row: usize, column: usize, text: &str, look: Look) {
        debug_assert!(
            row < ROWS && column + text.chars().count() <= COLUMNS,
            "{row}"
        );
        if text.is_empty() {
            return;
        }
        let mut copy = Zeroizing::new(String::with_capacity(text.len()));
        copy.push_str(text);
        self.0.rows.push(Row {
            row,
            column,
            text: copy,
            look,
        });
    }

    fn title(&mut self, text: &str) {
        self.put(0, 0, text, Look::Title);
    }

    fn line(&mut self, row: usize, text: &str) {
        self.put(row, 0, text, Look::Plain);
    }

    fn rows(&mut self, first: usize, rows: Rows) {
        for (text, row) in rows.iter().zip(first..) {
            self.line(row, text);
        }
    }

    fn choice(&mut self, row: usize, text: &str, is_chosen: bool) {
        let look = match is_chosen {
            true => Look::Chosen,
            false => Look::Plain,
        };
        self.put(row, 0, text, look);
    }

    /// A word and what is typed behind it, of which the end is shown.
    fn typed(&mut self, row: usize, word: &str, column: usize, typed: &str, is_here: bool) {
        self.line(row, word);
        let room = (COLUMNS - column - 1).min(FIELD);
        let long = typed.chars().count();
        let from = typed.char_indices().nth(long.saturating_sub(room));
        let shown = from.map_or("", |(at, _)| typed.get(at..).unwrap_or(""));
        self.put(row, column, shown, Look::Plain);
        if is_here {
            self.0.cursor = Some((row, column + long.min(room)));
        }
    }
}
