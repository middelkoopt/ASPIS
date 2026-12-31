// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rows in which a person founds a realm (C35; ADR 0094). The person is a
//! scripted one ([`Scripted`]), and all else is what `cargo xtask found` does
//! (`found`): the same questions, disks and images, and the same boot. **Only
//! the keys are a test's,** which everybody has: a real search takes minutes.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use aspis_ceremony::code::Code;
use aspis_ceremony::disk::Body;
use aspis_ceremony::hand_over::RecoveryKey;
use aspis_ceremony::types;
use idl_rt::view::Bytes;

use super::*;
use crate::found::scripted::Scripted;
use crate::found::{self, Founded, InQemu, Machine, Machines, Names, person};
use crate::{accel, login_window, typed};

/// What the person answers. The name is the one of the provider's own tests,
/// whose world the code is tried in (`tools/first-login`).
const DOMAIN: &str = "realm.test";
const ADMINISTRATOR: &str = "alice";
/// The node's disk.
const DISK: &str = "realm.img";

/// What a row does with the disk of a founding.
#[derive(Clone, Copy, Debug)]
pub(super) enum Then {
    /// Starts it without the ceremony, and tries the first code.
    Starts,
    /// Tries to found another realm on it.
    Again,
    /// The founding itself is ended at each of [`ENDS`], and the disk starts
    /// once more.
    Stops,
    /// The power goes at every write of the founding.
    Power,
    /// Searches the machine's memory, twice while the ceremony runs and once
    /// after its end.
    Memory,
    /// So does `cargo xtask run --window --login`, without the window
    /// ([`LOGIN_WINDOW_COMMAND`]).
    AsTheCommand,
    /// Somebody stays logged in for longer than their tokens last
    /// ([`LOGIN_WINDOW_LONG`]).
    Stays,
    /// People log in at its screen ([`LOGIN_WINDOW`]).
    LogsIn,
}

/// A realm from a person's answers, and the first start after it (C35).
///
/// 1. The founding itself, as a person has it.
/// 2. The everyday image, without the ceremony, with a client that says what is
///    there: the same realm and node, the live keys, the first signed root, and
///    the object that the provider starts with. It ends by an orderly shutdown.
///
/// Then neither secret may be in any file of the run or in any line. The code is
/// good once, on this very disk (`tools/first-login`).
pub(super) const FOUND: Run = Run {
    name: "ceremony-found",
    images: Images::FoundedAsked,
    when: When::Nightly,
    args: "root.keys.test-key=0",
    limit_s: LONG,
    store: Some(Store::Founds(Then::Starts)),
    ..EMPTY
};
/// A second founding on a node that has a realm. Between the two, the disk
/// starts the everyday image as it is. Then somebody has the first answers on
/// the root key's disk, and insists on "found". After all of it the realm and
/// its keys are the same.
pub(super) const AGAIN: Run = Run {
    name: "ceremony-again",
    when: When::Nightly,
    store: Some(Store::Founds(Then::Again)),
    ..FOUND
};
/// QEMU is ended behind five lines of the ceremony, with no shutdown. The next
/// start of the same image has no realm and asks anew, or it has the whole one.
/// Behind the last line it has it.
pub(super) const STOPS: Run = Run {
    name: "ceremony-stops",
    images: Images::Founding,
    when: When::Nightly,
    store: Some(Store::Founds(Then::Stops)),
    ..FOUND
};
/// The power goes at every write of a founding on the smallest volume. What each
/// leaves has no realm, or a whole one in which the code is good
/// (`tools/first-login`).
pub(super) const POWER: Run = Run {
    name: "ceremony-power",
    images: Images::Founding,
    when: When::Nightly,
    store: Some(Store::Founds(Then::Power)),
    ..FOUND
};
/// What is left of the two secrets in the machine's memory, written down three
/// times ([`LOOKS`]). **Twice the ceremony's process still lives,** so its own
/// clearing of its stack, its heap and its messages is what this looks at: the
/// kernel clears all of a process's memory only when it ends.
pub(super) const MEMORY: Run = Run {
    name: "ceremony-memory",
    images: Images::Founding,
    when: When::Nightly,
    store: Some(Store::Founds(Then::Memory)),
    ..FOUND
};

/// The everyday image, on whose screen people log in (C38 and C46a, step L9).
/// The realm is founded once, as a person has it, and each boot gets a copy of
/// its disk with the serial number of the first ([`logs_in`]).
pub(super) const LOGIN_WINDOW: Run = Run {
    name: "login-window",
    images: Images::LoginWindow,
    when: When::Nightly,
    keyboards: true,
    resolution: Some("1024x768"),
    store: Some(Store::Founds(Then::LogsIn)),
    ..FOUND
};

/// Somebody stays logged in for a quarter of an hour, and longer than the ten
/// minutes that a token lasts: nobody does anything for two minutes, and then one
/// command asks its server again and again.
pub(super) const LOGIN_WINDOW_LONG: Run = Run {
    name: "login-window-long",
    when: When::ByHand,
    store: Some(Store::Founds(Then::Stays)),
    ..LOGIN_WINDOW
};

/// All that `cargo xtask run --window --login` does, but for the window: it founds
/// the trial realm, and starts it twice. Keys come through QEMU's monitor. The
/// second time the person has a passphrase.
pub(super) const LOGIN_WINDOW_COMMAND: Run = Run {
    name: "login-window-command",
    when: When::ByHand,
    store: Some(Store::Founds(Then::AsTheCommand)),
    ..LOGIN_WINDOW
};

/// Any start after a founding.
const LATER: Run = Run {
    // The founding has the first nine.
    args: "root.keys.test-key=9",
    types: LATER_START,
    require: &[
        "shutdown: authz: finished, after ",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    reject: SICK,
    script_step: LONG,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};
/// The everyday image, with a client that looks.
const ASKED: Run = Run {
    images: Images::FoundedAsked,
    script: &[("asked: the realm is as it was founded", "poweroff")],
    ..LATER
};
/// The everyday image itself.
const EVERYDAY: Run = Run {
    images: Images::Founded,
    script: &[(SERVES, ""), ("ever:boot complete: ", "poweroff")],
    ..LATER
};
const SERVES: &str = "authz: serves the realm's tree at epoch 1, by its key 1";
/// The image that founds a realm, once more.
const ASKS_AGAIN: Run = Run {
    images: Images::Founding,
    script: &[(QUESTIONS, "poweroff")],
    ..LATER
};
/// The images of all of these boots.
pub(super) const IMAGES: [Images; 3] = [Images::Founding, Images::Founded, Images::FoundedAsked];
/// The end of a run that has questions.
const QUESTIONS: &str = "Open questions: ";
const NOTHING: &str = "There is no realm, and nothing was changed. ";

/// What no boot with these servers may show.
const SICK: &[&str] = &[
    " panicked: ",
    "started authz run 2",
    "started keys run 2",
    "storage: the volume has stopped",
    "it didn't answer in time",
    "authz: what is stored isn't what it must be",
    "authz: the tree is damaged",
    "authz: nobody knows whether a commit was stored",
];
const ASKED_REALM: &str = "asked: the realm's ID is ";
const ASKED_NODE: &str = "asked: this is the node ";
/// What the client says the same of in each boot of one disk.
const AS_BEFORE: &[&str] = &[
    ASKED_REALM,
    ASKED_NODE,
    "asked: its live keys' IDs have the hash ",
    "asked: the provider's object has 279040 octets, and their hash is ",
];

/// Whether the ceremony found the realm, changed nothing, and said `why`.
fn says(seen: &str, done: &Done, why: &str) -> Result<(), String> {
    let stands = format!(
        "The realm {} exists, and nothing of it was changed. {QUESTIONS}1",
        done.founded.realm
    );
    let missing = [&*stands, why].into_iter().find(|t| !seen.contains(t));
    missing.map_or(Ok(()), |text| {
        Err(format!("a second founding didn't say \"{text}\""))
    })
}

/// Answers "found" to the first question as the node asked it in `seen`.
fn insists(root_key: &Path, seen: &str) -> Result<(), String> {
    let facts = "founding: ceremony: question 1 facts 1 of 1: ";
    let [digits] = words_after(seen, facts)[..] else {
        return Err("the first question has no facts, or came twice".into());
    };
    let octet = |at| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok();
    let facts: Option<Vec<u8>> = (0..digits.len()).step_by(2).map(octet).collect();
    let facts = facts.ok_or("the facts aren't digits")?;
    let mut disk = found::disk::Second::open(root_key)?;
    let old = disk.answers()?;
    let mut answers = old.as_answers().ok_or("no answers")?;
    answers.session = Some(types::SessionAnswer {
        facts: Bytes::from(&facts[..]),
        kind: types::SessionKind::Found,
    });
    disk.answer(&Body::of_answers(&answers).ok_or("too long")?)
}

/// Whether a log has come so far.
type Reached = fn(&str) -> bool;

/// What is done to the machine, beside the person.
#[derive(Clone, Copy, Default)]
enum Meanwhile {
    #[default]
    Nothing,
    /// QEMU is ended once the log is like this, and both disks are kept.
    Ends(Reached),
    /// The memory is written down at each of [`LOOKS`], and before the machine
    /// is turned off.
    Memory,
}

/// What the test keeps of a founding.
#[derive(Default)]
struct Kept {
    /// How long the log of writes was when the node said that the realm exists.
    writes: Option<u64>,
    /// Why something couldn't be kept.
    failed: Option<String>,
}

/// [`InQemu`], with what a test does to it.
struct Watched {
    inner: InQemu,
    does: Meanwhile,
    kept: Rc<RefCell<Kept>>,
}

struct Machined {
    qemu: qemu::Qemu,
    does: Meanwhile,
    kept: Rc<RefCell<Kept>>,
    write_log: Option<PathBuf>,
    /// Both disks, and where they are kept.
    disks: [(PathBuf, PathBuf); 2],
    is_ended: bool,
    /// How many of [`LOOKS`] are done.
    looks: usize,
}

/// When the memory is written down while the ceremony runs, by the line that it
/// logs first in a step, and into which file.
///
/// 1. The recovery key is encrypted, and of no use any more. The code is still
///    needed, so it must be there: that shows that the search sees the memory
///    of this process.
/// 2. The code's hash is stored too, and neither may be there.
///
/// Both times [`MARK`] must be there once.
const LOOKS: [(&str, &str); 2] = [
    ("ceremony: step 8: ", "saved.mem"),
    ("ceremony: step 10: ", "stored.mem"),
];

/// What the program's test build leaves all over its stack after each step, and
/// once on its heap (`programs/ceremony/src/measure.rs`).
const MARK: &[u8] = b"ASPIS-STACK-LEFT";

const BEFORE: &str = "before.img";
const STOPPED: [&str; 2] = ["stopped.img", "stopped-root-key.img"];
const MEMORY_FILE: &str = "ended.mem";

impl Machines for Watched {
    fn new_disk(&mut self, disk: &Path) -> Result<(), String> {
        self.inner.new_disk(disk)
    }

    fn start(
        &mut self,
        disk: &Path,
        root_key: &Path,
        serial: &str,
    ) -> Result<Box<dyn Machine>, String> {
        let dir = disk.parent().ok_or("no directory")?;
        if self.inner.write_log.is_some() {
            copy(disk, &dir.join(BEFORE))?;
        }
        Ok(Box::new(Machined {
            qemu: self.inner.launch(disk, root_key, serial),
            does: self.does,
            kept: self.kept.clone(),
            write_log: self.inner.write_log.clone(),
            disks: [
                (disk.into(), dir.join(STOPPED[0])),
                (root_key.into(), dir.join(STOPPED[1])),
            ],
            is_ended: false,
            looks: 0,
        }))
    }

    fn everyday(&mut self, disk: &Path) -> Result<(), String> {
        self.inner.everyday(disk)
    }

    fn log(&self) -> Option<PathBuf> {
        self.inner.log()
    }
}

impl Machined {
    /// Stops the machine, and writes its whole memory into a file of the run's.
    fn write_memory(&self, file: &str) -> Result<(), String> {
        let dump = format!(
            "pmemsave {{\"val\": 1073741824, \"size\": 1073741824, \"filename\": \"{file}\"}}"
        );
        self.qemu.tell("stop")?;
        self.qemu.tell(&dump)
    }

    /// Does what this row does to the machine once the log is so far.
    fn does(&mut self, seen: &mut String) {
        if let Meanwhile::Memory = self.does
            && let Some((line, file)) = LOOKS.get(self.looks)
            && seen.contains(line)
        {
            self.looks += 1;
            let mut written = self.write_memory(file);
            // All that it had logged by then.
            self.qemu.take_lines(seen);
            if seen.contains("ended founding run 1: ") {
                written = Err(format!("{file} is too late: the ceremony had ended"));
            }
            let written = written.and(self.qemu.tell("cont"));
            let mut kept = self.kept.borrow_mut();
            kept.failed = kept.failed.take().or(written.err());
        }
        let mut kept = self.kept.borrow_mut();
        // All that is in the log of writes from here on came after the line.
        if let Some(log) = &self.write_log
            && kept.writes.is_none()
            && exists(seen)
        {
            kept.writes = fs::metadata(log).ok().map(|m| m.len());
        }
        if let Meanwhile::Ends(at) = self.does
            && !self.is_ended
            && at(seen)
        {
            self.is_ended = true;
            self.qemu.kill();
            // The power went there, whatever else came in the same moment.
            seen.truncate(so_far(seen, at));
            for (from, to) in &self.disks {
                if let Err(e) = copy(from, to) {
                    kept.failed = Some(e);
                }
            }
        }
    }
}

impl Machine for Machined {
    fn take_lines(&mut self, seen: &mut String) {
        if self.is_ended {
            // What came after its end counts for nothing.
            return self.qemu.take_lines(&mut String::new());
        }
        self.qemu.take_lines(seen);
        self.does(seen);
    }

    fn finish(&mut self, seen: &mut String) {
        if self.is_ended {
            return self.qemu.finish(&mut String::new());
        }
        self.qemu.finish(seen);
        self.does(seen);
    }

    fn rest(&self) -> &str {
        self.qemu.rest()
    }

    fn send(&mut self, text: &str) {
        if matches!(self.does, Meanwhile::Memory) && text.trim() == "poweroff" {
            let written = self.write_memory(MEMORY_FILE);
            let written = written.and(self.qemu.tell("cont"));
            let mut kept = self.kept.borrow_mut();
            kept.failed = kept.failed.take().or(written.err());
        }
        self.qemu.send(text);
    }

    fn ended(&mut self) -> Option<i32> {
        self.qemu.exited()
    }

    fn wait(&mut self) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// How much of the log there was when it first was so far, up to the end of a
/// line. `at` holds for the whole log, and goes on holding once it does.
fn so_far(seen: &str, at: Reached) -> usize {
    let ends: Vec<_> = seen.match_indices('\n').map(|(n, _)| n + 1).collect();
    let first = ends.partition_point(|end| !at(&seen[..*end]));
    ends.get(first).copied().unwrap_or(seen.len())
}

/// Whether the node has said that the realm exists.
fn exists(seen: &str) -> bool {
    let mut lines = seen
        .lines()
        .filter_map(|l| l.split_once("ceremony: the realm "));
    lines.any(|(_, rest)| rest.trim_end().ends_with(" exists"))
}

/// A founding that is done.
struct Done {
    founded: Founded,
    /// The two secrets, as the person saw them.
    secrets: [String; 2],
    kept: Rc<RefCell<Kept>>,
}

/// Where a row has its files, and the person's two among them.
struct Place {
    dir: PathBuf,
    names: Names,
}

impl Place {
    /// The run's directory, with nothing of an earlier founding. The logs that
    /// lie there are this boot's own (`side_by_side`).
    fn new(r: &Run) -> Result<Self, String> {
        let dir = side_by_side::dir(r.name);
        let of = |e| format!("{}: {e}", dir.display());
        fs::create_dir_all(&dir).map_err(of)?;
        for file in fs::read_dir(&dir).map_err(of)? {
            let file = file.map_err(of)?;
            if !file.file_name().as_encoded_bytes().starts_with(b"log") {
                fs::remove_file(file.path()).map_err(of)?;
            }
        }
        let names = Names::of(&dir.join(DISK))?;
        Ok(Self { dir, names })
    }

    fn disk<'r>(&self, r: &'r Run) -> Disk<'r> {
        Disk {
            run: r,
            image: self.names.disk.clone(),
            dir: self.dir.clone(),
        }
    }

    /// Whether the person has the two disks, and nothing else with their name.
    fn has_two_files(&self) -> Result<(), String> {
        let files = fs::read_dir(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let names = files.flatten().map(|f| f.file_name().display().to_string());
        let mut names: Vec<_> = names.filter(|n| n.starts_with(DISK)).collect();
        names.sort();
        match names[..] == [DISK.into(), format!("{DISK}-root-key")] {
            true => Ok(()),
            false => Err(format!("the person has {}", names.join(", "))),
        }
    }

    /// Founds a realm, as a person would.
    fn founds(&self, r: &Run, does: Meanwhile, is_logged: bool) -> Result<Done, String> {
        let not_yet = self.names.disk.clone();
        let mut person = Scripted::new(DOMAIN, ADMINISTRATOR, FIXED, not_yet);
        let kept = Rc::new(RefCell::new(Kept::default()));
        let mut machines = Watched {
            inner: InQemu {
                founding: made(Images::Founding),
                everyday: made(Images::Founded),
                work: side_by_side::work(r.name),
                args: format!("{} {}", found::ARGS, r.args),
                smp: r.smp,
                config: r.config.into(),
                hvf: accel::now(),
                store_mib: if is_logged {
                    POWER_MIB
                } else {
                    found::STORE_MIB
                },
                write_log: is_logged.then(|| self.dir.join("writes.log")),
            },
            does,
            kept: kept.clone(),
        };
        let most = Duration::from_secs(limit(r, env::var_os("CI").is_some()));
        let founded = found::found(&self.names, &mut person, &mut machines, most)?;
        eprintln!(
            "xtask: the node took {:.1} s to found a realm",
            founded.took.as_secs_f32()
        );
        for line in founded.log.lines().filter(|l| l.contains("measured: ")) {
            eprintln!("xtask: {line}");
        }
        self.has_two_files()?;
        if !person.is_done() {
            return Err("the secrets were left on the screen".into());
        }
        let secrets = person.secrets.map(|s| s.map(|s| s.to_string()));
        let secrets = secrets.ok_or("nobody saw the secrets")?;
        healthy(&founded.log)?;
        if let Some(why) = kept.borrow_mut().failed.take() {
            return Err(why);
        }
        if let Some(line) = phrase::shown(&founded.log, &phrase::phrases(FIXED)) {
            return Err(format!(
                "line {line} of the founding's log has a passphrase"
            ));
        }
        Ok(Done {
            founded,
            secrets,
            kept,
        })
    }
}

/// Whether nothing went wrong beside the founding.
fn healthy(seen: &str) -> Result<(), String> {
    let bad = NEVER.iter().chain(SICK).find(|t| seen.contains(**t));
    bad.map_or(Ok(()), |t| Err(format!("the founding's log has \"{t}\"")))
}

/// [`Store::Founds`].
pub(super) fn founds(r: &Run, then: Then) -> Result<String, String> {
    let at = Place::new(r)?;
    match then {
        Then::Starts => starts(r, &at),
        Then::Again => again(r, &at),
        Then::Stops => stops(r, &at),
        Then::Power => power(r, &at),
        Then::Memory => in_memory(r, &at),
        Then::LogsIn => logs_in(r, &at, &FIRST_LOGIN),
        Then::Stays => logs_in(r, &at, &LONG_LOGIN),
        Then::AsTheCommand => as_the_command(r, &at),
    }
}

/// [`FOUND`].
fn starts(r: &Run, at: &Place) -> Result<String, String> {
    let done = at.founds(r, Meanwhile::Nothing, false)?;
    let disk = at.disk(r);
    let first = disk.look(1, &done.founded.log)?;
    let seen = boot(&disk, &ASKED, 2, None)?;
    let second = disk.look(2, &seen)?;
    store_disk::went_on(&first.volume, &second.volume)?;
    is_the_same(&done.founded, &seen)?;
    nowhere(&done.secrets, &at.dir, &[&done.founded.log, &seen])?;
    let key = &second.keys.key;
    // The second time is another run of the tool, over what the first left.
    for does in ["take", "taken"] {
        first_login(does, &disk.image, key, &done, |_| {})?;
    }
    Ok(seen)
}

/// [`AGAIN`].
fn again(r: &Run, at: &Place) -> Result<String, String> {
    let done = at.founds(r, Meanwhile::Nothing, false)?;
    let disk = at.disk(r);
    boot(&disk, &EVERYDAY, 2, None)?;
    let before = boot(&disk, &ASKED, 3, None)?;
    is_the_same(&done.founded, &before)?;

    let root_key = &at.names.root_key;
    let read = || fs::read(root_key).map_err(|e| format!("{}: {e}", root_key.display()));
    let was = read()?;
    // The answers of the founding are about a node without a realm.
    let asks = boot(&disk, &ASKS_AGAIN, 4, Some(root_key))?;
    says(&asks, &done, "was given for other facts")?;
    if read()? != was {
        return Err("a second start changed the root key's disk".into());
    }
    // So somebody who insists answers what the node asks now.
    insists(root_key, &asks)?;
    let was = read()?;
    let refused = boot(&disk, &ASKS_AGAIN, 5, Some(root_key))?;
    says(
        &refused,
        &done,
        "The answer on the disk can't be taken: a realm is founded only where there is none",
    )?;
    if read()? != was {
        return Err("the second founding changed the root key's disk".into());
    }

    let after = boot(&disk, &ASKED, 6, None)?;
    let both = before + &after;
    if let Some(why) = same_words(&both, AS_BEFORE) {
        return Err(format!("after a second founding: {why}"));
    }
    nowhere(&done.secrets, &at.dir, &[&asks, &refused, &both])?;
    Ok(after)
}

/// Where a founding is ended: what each is called, and when the log is so far.
/// The key service names no key in the log, so the first is after two pauses
/// for more entropy, or once all the keys are there.
const ENDS: [(&str, Reached); 5] = [
    ("while the realm's keys are made", |seen| {
        let after = seen.split_once("ceremony: the root key is there");
        let waits = |rest: &str| rest.matches("keys: waits for entropy").count() >= 2;
        after.is_some_and(|(_, rest)| waits(rest) || rest.contains("ceremony: step 6: "))
    }),
    ("behind the save", |seen| {
        seen.contains("ceremony: the root key is saved, was read back")
    }),
    ("behind the node's certificate", |seen| {
        seen.contains("ceremony: step 9: ")
    }),
    ("behind the first login", |seen| {
        seen.contains("ceremony: the first administrator can log in")
    }),
    ("behind the commit", exists),
];

/// [`STOPS`].
fn stops(r: &Run, at: &Place) -> Result<String, String> {
    let mut all = String::new();
    for (n, (what, ends)) in ENDS.into_iter().enumerate() {
        let of = |e: String| format!("ended {what}: {e}");
        eprintln!("xtask: a founding that is ended {what}");
        let done = at.founds(r, Meanwhile::Ends(ends), false);
        match done.map(|d| d.founded.realm) {
            Ok(realm) => return Err(of(format!("the realm {realm} was founded"))),
            Err(e) if e.contains("The node stopped too early") => {}
            Err(e) => return Err(of(e)),
        }
        // Whoever founds a realm has nothing left of it.
        let Names { disk, root_key, .. } = &at.names;
        at.names.are_free().map_err(of)?;
        for (from, to) in STOPPED.iter().zip([disk, root_key]) {
            let from = at.dir.join(from);
            fs::rename(&from, to).map_err(|e| of(format!("{}: {e}", from.display())))?;
        }
        let on = at.disk(r);
        let seen = boot(&on, &ASKS_AGAIN, 2, Some(root_key)).map_err(of)?;
        on.look(2, &seen).map_err(of)?;
        let has_none = seen.contains(NOTHING);
        let has_one = seen.contains(" exists, and nothing of it was changed. ");
        eprintln!("xtask: ended {what}, there is a realm: {has_one}");
        let is_last = n + 1 == ENDS.len();
        if has_none == has_one || has_one != seen.contains(SERVES) || is_last && !has_one {
            return Err(of("there is no realm, or not a whole one".into()));
        }
        for file in [disk, root_key] {
            fs::remove_file(file).map_err(|e| of(format!("{}: {e}", file.display())))?;
        }
        all += &seen;
    }
    Ok(all)
}

/// [`POWER`].
fn power(r: &Run, at: &Place) -> Result<String, String> {
    let done = at.founds(r, Meanwhile::Nothing, true)?;
    let left = at.disk(r).look(1, &done.founded.log)?;
    let writes = done.kept.borrow().writes;
    let writes = writes.ok_or("nobody saw when the realm existed")?;
    let seed = match env::var(SEED) {
        Ok(seed) => seed.parse().map_err(|e| format!("{SEED}: {e}"))?,
        Err(_) => LOSSES,
    };
    let before = at.dir.join(BEFORE);
    first_login("replay", &before, &left.keys.key, &done, |c| {
        c.arg("--log").arg(at.dir.join("writes.log"));
        c.args(["--after", &writes.to_string(), "--seed", &seed.to_string()]);
    })?;
    Ok(done.founded.log)
}

/// [`MEMORY`].
fn in_memory(r: &Run, at: &Place) -> Result<String, String> {
    let done = at.founds(r, Meanwhile::Memory, false)?;
    let judged = left_in(at, &done);
    for file in LOOKS.map(|(_, file)| file).iter().chain([&MEMORY_FILE]) {
        let _ = fs::remove_file(at.dir.join(file));
    }
    judged.map(|()| done.founded.log)
}

/// [`LOGIN_WINDOW`] and [`LOGIN_WINDOW_LONG`], whose person does what `then` says.
fn logs_in(r: &Run, at: &Place, then: &Run) -> Result<String, String> {
    let done = at.founds(r, Meanwhile::Nothing, false)?;
    let [_, code] = &done.secrets;
    let serial = qemu::serial_to_be(&at.names.disk).map_err(|e| e.to_string())?;
    let args = login_window::arguments(done.founded.node.authority())?;
    let copied = Disk {
        image: at.dir.join("first.img"),
        ..at.disk(r)
    };
    copy(&at.names.disk, &copied.image)?;
    let seen = boot_as(&copied, &with_code(then, code), 2, None, |o| {
        qemu::Options {
            args: format!("{} {args}", o.args),
            disk_serial: Some(serial),
            ..o
        }
    })?;
    copied.look(2, &seen)?;
    says_no_secret(&seen)?;
    nowhere(&done.secrets, &at.dir, &[&done.founded.log, &seen])?;
    Ok(seen)
}

/// [`LOGIN_WINDOW_COMMAND`].
fn as_the_command(r: &Run, at: &Place) -> Result<String, String> {
    let options = || {
        let asked = ["--window", "--login"].map(String::from);
        qemu::Options::try_parse(&asked).map(|o| qemu::Options {
            hvf: accel::now(),
            ..o
        })
    };
    let place = login_window::Place::new(&at.dir)?;
    let realm = place.found(&format!("boot-test/run-{}", r.name), &options()?)?;
    if place.realm()?.as_ref() != Some(&realm) {
        return Err("the second start wouldn't find the realm".into());
    }
    let disk = Disk {
        image: place.disk(),
        ..at.disk(r)
    };
    let start = |r: &Run, n: u32| {
        let mut o = options()?;
        place.boots(&realm, &at.dir, &mut o)?;
        // All that the command gives QEMU, but for the window.
        disk.boot_with(&disk.on(r), n, |test| qemu::Options {
            args: o.args,
            images: o.images,
            disk: o.disk,
            resolution: o.resolution,
            smp: o.smp,
            memory: o.memory,
            network: o.network,
            hvf: o.hvf,
            ..test
        })
    };
    let first = start(&with_code(&FIRST_LOGIN, &realm.code), 2)?;
    let second = start(&SECOND_LOGIN, 3)?;
    [&first, &second]
        .map(|seen| says_no_secret(seen))
        .into_iter()
        .collect::<Result<(), _>>()?;
    Ok(second)
}

/// `r`, whose script types this one-time code.
fn with_code(r: &Run, code: &str) -> Run {
    // They live as long as this program, which makes each of these rows once.
    let code: &'static str = format!("line:{code}").leak();
    let steps = r.script.iter().map(|&(when, send)| match send {
        CODE_HERE => (when, code),
        _ => (when, send),
    });
    let steps: Vec<_> = steps.collect();
    Run {
        script: steps.leak(),
        ..*r
    }
}

fn says_no_secret(seen: &str) -> Result<(), String> {
    typed::driver_says_little(seen)?;
    typed::is_said_nowhere(seen, CHOSEN)
}

/// What the person chooses.
const CHOSEN: &str = "maple orbit cinnamon lake";
const TYPES_CHOSEN: &str = "line:maple orbit cinnamon lake";
/// Where [`with_code`] puts the one-time code.
const CODE_HERE: &str = "the code";
/// The second of the three choices.
const LOCKS: &str = "keys:20 down ret";

/// A new person at a new realm: they choose a passphrase, use the shell, lock the
/// screen and open it again, log out, and log in once more.
const FIRST_LOGIN: Run = Run {
    images: Images::LoginWindow,
    keyboards: true,
    resolution: Some("1024x768"),
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        ("screen:Press F12 to log in.", "keys:20 f12"),
        ("screen:Name:", "line:alice"),
        ("screen:Passphrase or one-time code:", CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        (
            "screen:$ && RIGHTS LEGEND && made your one-time code",
            "line:ld /",
        ),
        ("screen:$ ld / && 1 entry", "line:crd /lab"),
        ("screen:$ crd /lab", "line:ld /"),
        ("screen:lab && 2 entries", "line:obty /lab"),
        ("screen:$ obty /lab && aspis.directory", "line:date"),
        ("screen:$ date", "line:date -a"),
        ("screen:$ date -a && It isn't before", "keys:20 f12"),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && !$ date && !lab",
            "keys:20 f12",
        ),
        ("screen:Passphrase", TYPES_CHOSEN),
        ("screen:$ date -a && It isn't before", "line:lo"),
        ("screen:Press F12 to log in. && !$ date", "keys:20 f12"),
        ("screen:Name:", "line:alice"),
        ("screen:Passphrase or one-time code:", TYPES_CHOSEN),
        (
            "screen:$ && !made your one-time code && !$ date",
            "line:ld /",
        ),
        ("screen:lab && 2 entries", ""),
        // How much of its stacks and its heap dm has used, once a minute.
        ("dm: measured: heaps at their fullest: ", "poweroff"),
    ],
    reject: LOGIN_NEVER,
    ..LATER
};

/// [`LOGIN_WINDOW_LONG`]. dm's measures come once a minute.
const LONG_LOGIN: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        ("screen:Press F12 to log in.", "keys:20 f12"),
        ("screen:Name:", "line:alice"),
        ("screen:Passphrase or one-time code:", CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        ("screen:$ && made your one-time code", ""),
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        // Nothing was locked meanwhile.
        ("screen:$ && made your one-time code", "line:pst -r 20"),
        ("screen:$ pst -r 20 && processes", ""),
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        ("screen:processes && !? (", "keys:20 +shift f8 -shift"),
        ("screen:Stopped.", "line:ld /"),
        ("screen:$ ld / && 1 entry", "poweroff"),
    ],
    limit_s: 2 * LONGER,
    ..FIRST_LOGIN
};
const A_MINUTE: (&str, &str) = ("dm: measured: in the last minute: ", "");

/// Every program starts once, but for the shell of a login that is over.
const LOGIN_NEVER: &[&str] = &[
    "FAILED: ",
    " panicked: ",
    ": fault ",
    "started dm run 2",
    "started display-svg run 2",
    "started provider run 2",
    "started names run 2",
    "started authz run 2",
    "started keys run 2",
    "display-svg: the thread that takes keys is held up",
    "storage: the volume has stopped",
    "authz: the tree is damaged",
    "it didn't answer in time",
    "not started ",
    "resource_limit",
    "no answer from ",
];

/// The same person after a new start of the node.
const SECOND_LOGIN: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        ("screen:Press F12 to log in.", "keys:20 f12"),
        ("screen:Name:", "line:alice"),
        ("screen:Passphrase or one-time code:", TYPES_CHOSEN),
        ("screen:$ && !made your one-time code", "line:ld /"),
        ("screen:lab && 2 entries", "line:shut"),
        ("screen:$ shut && Shut down?", "line:y"),
    ],
    ..FIRST_LOGIN
};

/// What [`MEMORY`] finds in the files of the machine's memory.
fn left_in(at: &Place, done: &Done) -> Result<(), String> {
    let [recovery, code] = &done.secrets;
    let [first, second] = LOOKS.map(|(_, file)| at.dir.join(file));
    let of = |e| format!("{}: {e}", first.display());
    let wanted = wanted(recovery, code)?;
    let found = fs::File::open(&first).and_then(|f| wanted.find(f));
    let found = found.map_err(of)?;
    let (codes, keys): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|(what, _)| [CODE, CODE_TEXT].contains(what));
    if let Some((what, at)) = keys.first() {
        return Err(format!("{} has {what}, at {at:#x}", first.display()));
    }
    eprintln!(
        "xtask: {} has the code {} times",
        first.display(),
        codes.len()
    );
    if codes.is_empty() {
        return Err(of(std::io::Error::other(
            "no code, so the search is no good, or it came too late",
        )));
    }
    let mut mark = Secrets::new();
    mark.whole("the stack's mark", MARK.to_vec());
    for file in [&first, &second] {
        let found = fs::File::open(file).and_then(|f| mark.find(f));
        let found = found.map_err(|e| format!("{}: {e}", file.display()))?;
        if found.len() != 1 {
            return Err(format!(
                "{} has the stack's mark {} times and not once, so the ceremony doesn't clear its \
                 stack after each step",
                file.display(),
                found.len()
            ));
        }
    }
    // Nothing else may have the code from here on.
    fs::remove_file(&first).map_err(of)?;

    // The search is only good if it finds what must be there.
    let mut realm = Secrets::new();
    realm.whole("the realm's ID", done.founded.realm.octets().to_vec());
    for file in [second, at.dir.join(MEMORY_FILE), at.names.root_key.clone()] {
        let of = |e| format!("{}: {e}", file.display());
        let found = fs::File::open(&file)
            .and_then(|f| realm.find(f))
            .map_err(of)?;
        eprintln!(
            "xtask: {} has the realm's ID {} times",
            file.display(),
            found.len()
        );
        if found.is_empty() {
            return Err(of(std::io::Error::other("no ID, so the search is no good")));
        }
    }
    nowhere(&done.secrets, &at.dir, &[&done.founded.log])
}

/// Boot `n` of the disk, with the images of `r` on it from now on, and the root
/// key's disk if there is one.
fn boot(disk: &Disk<'_>, r: &Run, n: u32, root_key: Option<&Path>) -> Result<String, String> {
    boot_as(disk, r, n, root_key, |o| o)
}

/// The same with other options for QEMU.
fn boot_as(
    disk: &Disk<'_>,
    r: &Run,
    n: u32,
    root_key: Option<&Path>,
    with: impl FnOnce(qemu::Options) -> qemu::Options,
) -> Result<String, String> {
    let esp = disk.dir.join("esp.img");
    let images = made(r.images);
    image::replace_esp(&disk.image, &esp, &images, &esp::Boot::default())?;
    disk.boot_with(&disk.on(r), n, |o| {
        with(qemu::Options {
            second: root_key.map(found::second),
            ..o
        })
    })
}

/// Runs `tools/first-login` on the disk of a founding.
fn first_login(
    does: &str,
    disk: &Path,
    key: &[u8; 32],
    done: &Done,
    more: impl FnOnce(&mut Command),
) -> Result<(), String> {
    let hex = |octets: &[u8]| {
        octets
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect::<String>()
    };
    let place = image::partition(disk, Guid::ASPIS_STORE)?;
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root()).stdin(Stdio::piped());
    c.args(["run", "--locked", "--quiet", "-p", "first-login", "--"]);
    c.arg(does).arg("--image").arg(disk);
    c.args(["--first", &place.first.to_string()]);
    c.args(["--last", &place.last.to_string()]);
    c.args(["--node", &hex(&done.founded.node.authority().octets())]);
    c.args(["--name", ADMINISTRATOR]);
    more(&mut c);
    let [_, code] = &done.secrets;
    let ended = c.spawn().and_then(|mut tool| {
        // Neither is on a command line.
        let lines = format!("{}\n{code}\n", hex(key));
        let sent = tool
            .stdin
            .take()
            .map(|mut to| to.write_all(lines.as_bytes()));
        sent.unwrap_or(Ok(())).and(tool.wait())
    });
    match ended {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("tools/first-login {does}: {status}")),
        Err(e) => Err(format!("tools/first-login {does}: {e}")),
    }
}

/// Whether the client of a later boot found the realm that was founded.
fn is_the_same(founded: &Founded, seen: &str) -> Result<(), String> {
    let hex = |id: &[u8]| id.iter().map(|o| format!("{o:02x}")).collect::<String>();
    for (before, want) in [
        (ASKED_REALM, hex(&founded.realm.octets())),
        (ASKED_NODE, hex(&founded.node.authority().octets())),
        ("asked: its live keys are for the purposes ", "[1,".into()),
    ] {
        if words_after(seen, before)[..] != [&want[..]] {
            return Err(format!("no \"{before}{want}\""));
        }
    }
    match seen.contains(&format!("of the realm {DOMAIN}")) {
        true => Ok(()),
        false => Err("the realm has another name".into()),
    }
}

/// Looks for both secrets in every file of the run and in what the boots
/// showed: as octets, as digits in either case, and as they were shown.
fn nowhere(secrets: &[String; 2], dir: &Path, logs: &[&str]) -> Result<(), String> {
    let [recovery, code] = secrets;
    let wanted = wanted(recovery, code)?;
    let of = |e: std::io::Error| format!("{}: {e}", dir.display());
    for file in fs::read_dir(dir).map_err(of)? {
        let file = file.map_err(of)?.path();
        if !file.is_file() {
            continue;
        }
        let found = fs::File::open(&file).and_then(|f| wanted.find(f));
        if let Some((what, at)) = found.map_err(of)?.first() {
            return Err(format!("{} has {what}, at {at:#x}", file.display()));
        }
    }
    for log in logs {
        let found = wanted.find(log.as_bytes()).map_err(of)?;
        if let Some((what, at)) = found.first() {
            return Err(format!("a log has {what}, at {at:#x}"));
        }
    }
    Ok(())
}

/// Both secrets in every form that they could have.
fn wanted(recovery: &str, code: &str) -> Result<Secrets, String> {
    let digits = recovery.replace(' ', "");
    let octets: Option<Vec<u8>> = (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok())
        .collect();
    let octets: Option<[u8; 32]> = octets.and_then(|o| o.try_into().ok());
    let octets = octets.ok_or("what was shown is no recovery key")?;
    // As the person's program reads them, so that this looks for the right
    // thing.
    let key = RecoveryKey::copied(&octets).ok_or("the recovery key is zeros")?;
    if *person::recovery_text(&key) != recovery {
        return Err("the recovery key was shown in another form".into());
    }
    let read = Code::read(code.as_bytes()).ok_or("what was shown is no code")?;
    let mut all = Secrets::new();
    all.octets(RECOVERY, &octets);
    all.whole(CODE, read.octets().to_vec());
    let plain = [
        (RECOVERY_TEXT, recovery.to_string()),
        (RECOVERY_TEXT, digits),
        (CODE_TEXT, code.to_string()),
        (CODE_TEXT, code.replace('-', "")),
    ];
    for (what, text) in plain {
        // A half is enough.
        for text in [text.to_uppercase(), text] {
            all.octets(what, text.as_bytes());
        }
    }
    Ok(all)
}

const RECOVERY: &str = "the recovery key";
const RECOVERY_TEXT: &str = "the recovery key's digits";
const CODE: &str = "the first administrator's code";
const CODE_TEXT: &str = "the digits of the first administrator's code";

#[cfg(test)]
mod tests {
    use super::*;

    /// The search finds each secret in each form, wherever it is, and nothing
    /// where there is none.
    #[test]
    fn the_search_finds_what_is_planted() {
        let octets: [u8; 32] = std::array::from_fn(|i| (i * 5 + 0x31) as u8);
        let code = Code::copied(&std::array::from_fn(|i| (i * 9 + 0x42) as u8)).unwrap();
        let recovery = person::recovery_text(&RecoveryKey::copied(&octets).unwrap());
        let secrets = [recovery.to_string(), code.text().as_str().to_string()];
        let dir = std::env::temp_dir().join(format!("aspis-nowhere-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("realm.img");
        let blank = vec![0xa5; 9_000];
        fs::write(&file, &blank).unwrap();
        assert_eq!(nowhere(&secrets, &dir, &["a log"]), Ok(()));

        let digits = secrets[0].replace(' ', "");
        for planted in [
            octets.to_vec(),
            octets[16..].to_vec(),
            digits.clone().into_bytes(),
            digits.to_uppercase().into_bytes(),
            secrets[0].clone().into_bytes(),
            code.octets().to_vec(),
            secrets[1].clone().into_bytes(),
            secrets[1].to_uppercase().into_bytes(),
            secrets[1].replace('-', "").into_bytes(),
        ] {
            for at in [0, 4_090, blank.len()] {
                let there = [&blank[..at], &planted, &blank[at..]].concat();
                fs::write(&file, there).unwrap();
                assert!(nowhere(&secrets, &dir, &[]).is_err(), "{planted:x?}");
            }
            fs::write(&file, &blank).unwrap();
            if let Ok(line) = String::from_utf8(planted) {
                let log = format!("[ 1.0] founding: {line}\n");
                assert!(nowhere(&secrets, &dir, &[&log]).is_err());
            }
        }
        fs::remove_dir_all(&dir).unwrap();
        assert!(wanted("no key", &secrets[1]).is_err());
        assert!(wanted(&secrets[0], "no code").is_err());
    }

    /// Where a founding is ended.
    #[test]
    fn the_ends_come_with_their_lines() {
        let line = |text: &str| format!("user:8f: founding: ceremony: {text}\r\n");
        let waits = "user:8a: keys: waits for entropy\r\n".to_string();
        let mut log = waits.repeat(3) + &line("step 5: the keys");
        let reached = |log: &str| ENDS.iter().filter(|(_, at)| at(log)).count();
        for (n, more) in [
            line("the root key is there, and stored nowhere") + &waits,
            waits,
            line("the root key is saved, was read back, and is erased from memory"),
            line("step 9: the first login"),
            line("the first administrator can log in with the code, once there is a realm"),
            line("the realm b05f0d15-2a0b exists"),
        ]
        .into_iter()
        .enumerate()
        {
            log += &more;
            assert_eq!(reached(&log), n, "{more}");
        }
        assert!(!exists(
            "ceremony: the realm on its disk: none\n it exists\n"
        ));
    }

    /// A slow host may read the line that ends a founding and the program's own
    /// end at once. The log then ends with that line all the same.
    #[test]
    fn what_comes_after_the_end_doesnt_count() {
        let line = |text: &str| format!("user:8f: founding: ceremony: {text}\r\n");
        let at = line("step 10: the commit") + &line("the realm b05f0d15-2a0b exists");
        let all = at.clone() + &line("The realm b05f0d15-2a0b was founded. ") + "root: ended";
        assert_eq!(so_far(&all, exists), at.len());
        assert_eq!(so_far(&at, exists), at.len());
    }

    #[test]
    fn a_founding_that_wasnt_well() {
        assert_eq!(healthy("founding: ceremony: step 1"), Ok(()));
        for line in [
            "keys panicked: a test",
            "started authz run 2",
            "can't keep ",
        ] {
            assert!(healthy(line).is_err(), "{line}");
        }
    }
}
