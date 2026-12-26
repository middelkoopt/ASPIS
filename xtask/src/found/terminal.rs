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
//! what was above it stay as they are. A terminal may keep it all the same, and
//! the person is told so.
//!
//! `tools/crash-copies/src/terminal.rs` reads a secret in the same way, but
//! waits for nothing else meanwhile.

use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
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

/// How the terminal was, in `stty`'s words, while a [`Terminal`] has it.
static WAS: Mutex<Option<String>> = Mutex::new(None);
/// Whether the second screen is shown.
static SHOWS: AtomicBool = AtomicBool::new(false);

/// Refuses if nobody is there to read and to type.
pub fn is_there() -> Result<(), String> {
    let kind = std::env::var("TERM").unwrap_or_default();
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "a realm is founded by a person at a terminal, who writes down what is shown once. \
             Nothing was written."
                .into(),
        );
    }
    match kind.as_str() {
        "" | "dumb" => Err(
            "this terminal can't take back what it showed, and this shows two secrets. Use \
             another one. Nothing was written."
                .into(),
        ),
        _ => Ok(()),
    }
}

/// Puts the terminal back as it was, if a [`Terminal`] has it.
pub fn put_back() {
    if SHOWS.swap(false, Ordering::SeqCst) {
        print!("{FIRST_SCREEN}");
        let _ = io::stdout().flush();
    }
    let was = WAS.lock().map(|mut was| was.take());
    if let Ok(Some(was)) = was
        && let Err(e) = stty(&[&was])
    {
        eprintln!("xtask: {e}: type `stty sane`");
    }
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
                println!();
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
