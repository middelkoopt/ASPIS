// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A person at this computer's terminal.
//!
//! From the first question to the end the terminal shows nothing that is typed
//! by itself, and gives each key at once, Control and C among them. So the
//! program is always there to delete its files and to put the terminal back. A
//! thread reads the keys, since a person may stop while the node works.
//!
//! **The two secrets are shown on the terminal's second screen,** as an editor
//! shows a file. Most terminals keep nothing of it, and the first screen and
//! what was above it stay as they are. **[`is_there`] tries that out before
//! anything is asked,** since a name in `TERM` proves nothing: GNU screen has no
//! second screen unless somebody turned it on, and tmux can be told to have
//! none. There the secrets would stay above the prompt, for whoever attaches
//! later. A terminal may keep what it showed all the same, and the person is
//! told so.
//!
//! **A window that is closed stops a founding, as Control and C do.** The system
//! ends a program whose terminal goes, by the signal SIGHUP, and nothing could
//! be deleted then. So this one runs without that signal ([`holds_on`]), and
//! learns that the terminal is gone from the input's end. Nothing here may
//! panic because a line has no reader any more.
//!
//! `tools/crash-copies/src/terminal.rs` reads a secret in the same way, but
//! waits for nothing else meanwhile.

use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aspis_seal::Phrase;
use zeroize::Zeroizing;

use super::person::{Person, Stopped};

/// The most octets of a line.
const LINE: usize = 512;
/// The most octets that are thrown away at the end. Who sends more isn't typing.
const REST: usize = 1 << 20;

/// Control and C, and Control and D.
const STOPS: [u8; 2] = [3, 4];
const ERASES: [u8; 2] = [8, 127];
/// Control and U.
const ERASES_ALL: u8 = 21;

/// The second screen, empty, and the first again.
const SECOND_SCREEN: &str = "\x1b[?1049h\x1b[2J\x1b[H";
const FIRST_SCREEN: &str = "\x1b[2J\x1b[H\x1b[?1049l";
/// The second screen with nothing cleared, and the first again.
const TO_SECOND: &str = "\x1b[?1049h";
const TO_FIRST: &str = "\x1b[?1049l";
/// Asks the terminal where its cursor is.
const WHERE: &str = "\x1b[6n";
/// How long it may take to say so.
const ANSWER: Duration = Duration::from_secs(3);

/// Set in the environment of a program that [`holds_on`] has started anew.
const HOLDS: &str = "ASPIS_FOUND_HOLDS_ON";

/// How the terminal was, in `stty`'s words, while a [`Terminal`] has it.
static WAS: Mutex<Option<String>> = Mutex::new(None);
/// Whether the second screen is shown.
static SHOWS: AtomicBool = AtomicBool::new(false);

/// Starts this program anew so that it goes on when its terminal is gone, if it
/// isn't so yet. It only returns where there is nothing to do.
///
/// The standard library can't ignore a signal, and the system's own call is
/// `unsafe`. The shell can, and what it ignores stays ignored in the program
/// that takes its place, and in those that it starts.
pub fn holds_on() -> Result<(), String> {
    if std::env::var_os(HOLDS).is_some() {
        return Ok(());
    }
    let program = std::env::current_exe().map_err(|e| format!("this program: {e}"))?;
    let args = std::env::args_os().skip(1);
    let e = without_hang_up(program, args).env(HOLDS, "1").exec();
    Err(format!("sh: {e}"))
}

/// A command that the end of its terminal doesn't end.
fn without_hang_up(
    program: impl AsRef<std::ffi::OsStr>,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "trap '' HUP; exec \"$0\" \"$@\""]);
    command.arg(program).args(args);
    command
}

/// Refuses if nobody is there to read and to type, or if the terminal can't
/// take back what it showed.
pub fn is_there() -> Result<(), String> {
    let kind = std::env::var("TERM").unwrap_or_default();
    let is_terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    is_one(is_terminal, &kind)?;
    let mut terminal = Terminal::new()?;
    match takes_back(show, || terminal.key_within(ANSWER))? {
        true => Ok(()),
        false => Err(NO_SECOND_SCREEN.into()),
    }
}

const NOBODY: &str = "a realm is founded by a person at a terminal, who writes down what is \
                      shown once. Nothing was written.";
const NO_SECOND_SCREEN: &str = "this terminal can't take back what it showed, and this shows two \
                                secrets. GNU screen can't unless it is told `altscreen on`, and \
                                tmux can't with `alternate-screen off`. Use a plain terminal \
                                window. Nothing was written.";

/// What can be said without asking the terminal.
fn is_one(is_terminal: bool, kind: &str) -> Result<(), String> {
    match (is_terminal, kind) {
        (false, _) => Err(NOBODY.into()),
        (true, "" | "dumb") => Err(NO_SECOND_SCREEN.into()),
        (true, _) => Ok(()),
    }
}

/// Whether the terminal has a second screen, and gives the first back. **By
/// what it does:** on the second screen the cursor goes to another place, and
/// the change back must bring it to where it was. A terminal that ignores both
/// changes leaves it in that other place. `next` gives what the terminal
/// answers, or None if nothing comes. Nothing is cleared, since that would be
/// what the person still needs.
fn takes_back(
    mut show: impl FnMut(&str),
    mut next: impl FnMut() -> Result<Option<u8>, Stopped>,
) -> Result<bool, Stopped> {
    // The start of a line, in case the shell's prompt is still there.
    show("\r");
    show(WHERE);
    let Some(first) = place(&mut next)? else {
        return Ok(false);
    };
    show(TO_SECOND);
    // It isn't there now, since it is at the start of a line.
    let other = (1, 3);
    show(&format!("\x1b[{};{}H", other.0, other.1));
    show(WHERE);
    let second = place(&mut next)?;
    show(TO_FIRST);
    show(WHERE);
    let back = place(&mut next)?;
    let is_good = second == Some(other) && back == Some(first);
    if !is_good {
        show(&format!("\x1b[{};{}H", first.0, first.1));
    }
    Ok(is_good)
}

/// Reads where the cursor is, `ESC [ row ; column R`. What else comes, such as
/// keys that somebody types, is thrown away.
fn place(
    next: &mut impl FnMut() -> Result<Option<u8>, Stopped>,
) -> Result<Option<(u32, u32)>, Stopped> {
    /// The most octets before it. Who sends more is no terminal.
    const MOST: usize = 4_096;
    let mut answer = Vec::new();
    for _ in 0..MOST {
        match next()? {
            None => return Ok(None),
            Some(0x1b) => answer.clear(),
            Some(b'R') => {
                let place = str::from_utf8(&answer).ok();
                let place = place.and_then(|a| a.strip_prefix('[')?.split_once(';'));
                let place =
                    place.and_then(|(row, column)| Some((row.parse().ok()?, column.parse().ok()?)));
                if place.is_some() {
                    return Ok(place);
                }
            }
            Some(octet) => answer.push(octet),
        }
    }
    Ok(None)
}

/// Puts the terminal back as it was, if a [`Terminal`] has it.
pub fn put_back() {
    if SHOWS.swap(false, Ordering::SeqCst) {
        show(FIRST_SCREEN);
    }
    let was = WAS.lock().map(|mut was| was.take());
    if let Ok(Some(was)) = was
        && let Err(e) = stty(&[&was])
    {
        warn(&format!("{e}: type `stty sane`"));
    }
}

/// Says something that went wrong, if somebody is still there to read it.
pub fn warn(text: &str) {
    let _ = writeln!(io::stderr(), "xtask: {text}");
}

pub struct Terminal {
    keys: mpsc::Receiver<u8>,
    is_over: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    /// They stopped. Nothing is asked any more.
    gone: bool,
}

impl Terminal {
    pub fn new() -> Result<Self, String> {
        let input = io::stdin().as_fd().try_clone_to_owned();
        let mut input = std::fs::File::from(input.map_err(|e| format!("input: {e}"))?);
        let was = stty(&["-g"])?;
        if let Ok(mut to) = WAS.lock() {
            *to = Some(was.trim().into());
        }
        // A read ends after a tenth of a second without a key.
        stty(&["-echo", "-icanon", "-isig", "min", "0", "time", "1"])?;
        let is_over = Arc::new(AtomicBool::new(false));
        let over = is_over.clone();
        let (to, keys) = mpsc::channel();
        let reader = thread::spawn(move || read(&mut input, &to, &over));
        Ok(Self {
            keys,
            is_over,
            reader: Some(reader),
            gone: false,
        })
    }

    /// Waits for a key. One that stops ends everything.
    fn key(&mut self) -> Result<u8, Stopped> {
        if self.gone {
            return Err(Stopped);
        }
        match self.keys.recv() {
            Ok(key) if !STOPS.contains(&key) => Ok(key),
            _ => {
                self.gone = true;
                show("\n");
                Err(Stopped)
            }
        }
    }

    /// The same, or None if none comes for that long.
    fn key_within(&mut self, most: Duration) -> Result<Option<u8>, Stopped> {
        match self.keys.recv_timeout(most) {
            Ok(key) if !STOPS.contains(&key) => Ok(Some(key)),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            _ => {
                self.gone = true;
                Err(Stopped)
            }
        }
    }
}

/// Passes each key on, until `over` is set and no key comes for a tenth of a
/// second: what is still in the terminal then would go to the shell, which
/// shows it and keeps it.
fn read(input: &mut impl Read, to: &mpsc::Sender<u8>, over: &AtomicBool) {
    let mut left = REST;
    // A terminal that is gone gives nothing at once, again and again.
    let mut at_once = 0;
    loop {
        let began = Instant::now();
        let mut key = [0];
        match input.read(&mut key) {
            Ok(0) => {
                if over.load(Ordering::SeqCst) {
                    return;
                }
                at_once += 1;
                if began.elapsed() > Duration::from_millis(20) {
                    at_once = 0;
                }
                if at_once > 100 {
                    return;
                }
            }
            Ok(_) => {
                let _ = to.send(std::mem::take(&mut key[0]));
                std::hint::black_box(&key);
                left -= usize::from(over.load(Ordering::SeqCst));
                if left == 0 {
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::SeqCst);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        put_back();
    }
}

/// Takes keys up to the end of a line. `push` says whether a character goes,
/// `pop` whether there was one to take back, and `shows` whether they are
/// shown. False if one didn't go: it is only an error at the line's end.
fn line(
    mut next: impl FnMut() -> Result<u8, Stopped>,
    mut push: impl FnMut(u8) -> bool,
    mut pop: impl FnMut() -> bool,
    mut show: impl FnMut(&str),
) -> Result<bool, Stopped> {
    let mut is_good = true;
    loop {
        match next()? {
            b'\r' | b'\n' => return Ok(is_good),
            key if ERASES.contains(&key) => {
                if pop() {
                    show("\x08 \x08");
                }
            }
            ERASES_ALL => {
                while pop() {
                    show("\x08 \x08");
                }
            }
            key @ b' '..=b'~' if push(key) => show(char::from(key).encode_utf8(&mut [0; 4])),
            _ => is_good = false,
        }
    }
}

fn show(text: &str) {
    // Who sees nothing stops it.
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

impl Person for Terminal {
    fn tell(&mut self, text: &str) -> Result<(), Stopped> {
        show(&format!("{text}\n"));
        Ok(())
    }

    fn ask(&mut self, question: &str) -> Result<String, Stopped> {
        loop {
            show(&format!("\n{question} "));
            let typed = std::cell::RefCell::new(String::new());
            let is_good = line(
                || self.key(),
                |key| {
                    let mut typed = typed.borrow_mut();
                    let has_room = typed.len() < LINE;
                    if has_room {
                        typed.push(char::from(key));
                    }
                    has_room
                },
                || typed.borrow_mut().pop().is_some(),
                show,
            )?;
            show("\n");
            if is_good {
                return Ok(typed.into_inner());
            }
            show("Only letters, digits and signs of an English keyboard go here.\n");
        }
    }

    fn hidden(&mut self, question: &str) -> Result<Phrase, Stopped> {
        loop {
            show(&format!("\n{question}\nWhat you type isn't shown: "));
            let phrase = std::cell::RefCell::new(Phrase::new());
            let is_good = line(
                || self.key(),
                |key| phrase.borrow_mut().push(char::from(key)),
                || phrase.borrow_mut().pop(),
                |_| {},
            )?;
            show("\n");
            if is_good {
                return Ok(phrase.into_inner());
            }
            show("Only letters, digits and signs of an English keyboard go here.\n");
        }
    }

    fn shows(
        &mut self,
        text: &Zeroizing<String>,
        then: &mut dyn FnMut(&mut dyn Person) -> Result<(), String>,
    ) -> Result<(), String> {
        SHOWS.store(true, Ordering::SeqCst);
        show(SECOND_SCREEN);
        show(text);
        let done = then(self);
        if SHOWS.swap(false, Ordering::SeqCst) {
            show(FIRST_SCREEN);
        }
        done
    }

    /// What was typed before anybody asked is thrown away.
    fn stops(&mut self) -> bool {
        loop {
            match self.keys.try_recv() {
                Ok(key) if STOPS.contains(&key) => self.gone = true,
                Ok(_) => {}
                Err(mpsc::TryRecvError::Empty) => return self.gone,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.gone = true;
                    return true;
                }
            }
        }
    }
}

/// Runs `stty`, which every system with a terminal has, on standard input. To
/// ask the system itself takes `unsafe`, or one more dependency.
fn stty(args: &[&str]) -> Result<String, String> {
    let fails = |why: &str| format!("the terminal can't be set to hide what is typed ({why})");
    let done = Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .output()
        .map_err(|e| fails(&format!("stty: {e}")))?;
    if !done.status.success() {
        return Err(fails(String::from_utf8_lossy(&done.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(keys: &[u8]) -> (Result<bool, Stopped>, Vec<u8>, String) {
        let mut keys = keys.iter().copied();
        let typed = std::cell::RefCell::new(Vec::new());
        let mut shown = String::new();
        let next = || match keys.next() {
            Some(key) if !STOPS.contains(&key) => Ok(key),
            _ => Err(Stopped),
        };
        let push = |key| {
            typed.borrow_mut().push(key);
            true
        };
        let pop = || typed.borrow_mut().pop().is_some();
        let done = line(next, push, pop, |text| shown += text);
        (done, typed.into_inner(), shown)
    }

    #[test]
    fn a_typed_line() {
        for (keys, want) in [
            (&b"alice\nmore"[..], &b"alice"[..]),
            (b"alice\r", b"alice"),
            (b"wrong\x15alixx\x7f\x08ce\n", b"alice"),
            (b"\x7f\x15alice\n", b"alice"),
            (b"\n", b""),
        ] {
            let (done, typed, _) = of(keys);
            assert_eq!((done, &typed[..]), (Ok(true), want));
        }
        assert_eq!(of(b"ab\x7fc\n").2, "ab\x08 \x08c");
    }

    /// A wrong key is an error at the line's end, and not before: the rest of
    /// the line may be most of a secret.
    #[test]
    fn a_wrong_key_and_a_stop() {
        for keys in [&b"al\tice\n"[..], b"\x1b[Dalice\n", b"\xc3\xa9lice\n"] {
            assert_eq!(of(keys).0, Ok(false));
        }
        for keys in [&b"alice\x03\n"[..], b"alice\x04", b"alice", b""] {
            assert_eq!(of(keys).0, Err(Stopped));
        }
    }

    /// A terminal with a cursor, as far as [`takes_back`] asks it.
    struct Screens {
        /// Whether it has a second screen.
        has_two: bool,
        /// Whether it says where its cursor is.
        answers: bool,
        cursor: (u32, u32),
        saved: Option<(u32, u32)>,
        said: std::collections::VecDeque<u8>,
    }

    impl Screens {
        fn show(&mut self, text: &str) {
            match text {
                "\r" => self.cursor.1 = 1,
                WHERE if self.answers => {
                    let (row, column) = self.cursor;
                    self.said.extend(format!("\x1b[{row};{column}R").bytes());
                }
                WHERE => {}
                TO_SECOND if self.has_two => self.saved = Some(self.cursor),
                TO_FIRST if self.has_two => self.cursor = self.saved.take().unwrap(),
                TO_SECOND | TO_FIRST => {}
                _ => {
                    let to = text.strip_prefix("\x1b[").and_then(|t| t.strip_suffix('H'));
                    let (row, column) = to.unwrap().split_once(';').unwrap();
                    self.cursor = (row.parse().unwrap(), column.parse().unwrap());
                }
            }
        }
    }

    /// GNU screen without `altscreen on` ignores both changes, and says `xterm`
    /// or `screen` in `TERM` as any other does.
    #[test]
    fn a_terminal_that_takes_nothing_back() {
        for (has_two, answers, want) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
            (false, false, false),
        ] {
            for cursor in [(1, 1), (1, 3), (24, 80)] {
                // Somebody types before the first answer comes.
                let said = b"ab\x1b[AR\x1b[1;R".iter().copied().collect();
                let model = std::cell::RefCell::new(Screens {
                    has_two,
                    answers,
                    cursor,
                    saved: None,
                    said,
                });
                let next = || Ok(model.borrow_mut().said.pop_front());
                let done = takes_back(|text| model.borrow_mut().show(text), next);
                assert_eq!(done, Ok(want), "{has_two} {answers} {cursor:?}");
                // The cursor is where the person's next line goes.
                let model = model.into_inner();
                assert_eq!(model.cursor, (cursor.0, 1));
                assert!(model.saved.is_none());
            }
        }
        assert_eq!(takes_back(|_| {}, || Err(Stopped)), Err(Stopped));
        // Something that never stops sending is no terminal.
        assert_eq!(takes_back(|_| {}, || Ok(Some(b'x'))), Ok(false));
    }

    #[test]
    fn what_is_no_terminal() {
        for kind in ["", "dumb", "xterm-256color"] {
            assert_eq!(is_one(false, kind), Err(NOBODY.into()));
        }
        for kind in ["", "dumb"] {
            assert_eq!(is_one(true, kind), Err(NO_SECOND_SCREEN.into()));
        }
        // What these can do is tried out.
        for kind in ["xterm-256color", "screen", "tmux-256color"] {
            assert_eq!(is_one(true, kind), Ok(()));
        }
    }

    /// The signal that a closed window sends ends a program, and not one that
    /// was started like this. Its arguments come through as they are.
    #[test]
    fn a_closed_window_ends_nothing() {
        let args = ["-c", "kill -HUP $$; printf %s \"$1\"", "sh", "a 'b' $c"];
        let args = args.map(std::ffi::OsString::from);
        let goes_on = without_hang_up("/bin/sh", args).output().unwrap();
        assert!(goes_on.status.success());
        assert_eq!(goes_on.stdout, b"a 'b' $c");
    }

    /// Everything that is still there is read before the thread ends, and an
    /// input that is gone ends it.
    #[test]
    fn the_keys_come_through() {
        let (to, keys) = mpsc::channel();
        let over = AtomicBool::new(true);
        read(&mut &b"rest of a secret\n"[..], &to, &over);
        assert_eq!(keys.try_iter().count(), 17);
        over.store(false, Ordering::SeqCst);
        read(&mut &b"alice"[..], &to, &over);
        drop(to);
        assert_eq!(keys.iter().count(), 5);
    }
}
