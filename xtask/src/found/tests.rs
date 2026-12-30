// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A founding over a modeled node. It asks the ceremony's own questions, reads
//! the answers and writes its areas with the ceremony's own code, and what it
//! hands over is encrypted as on a real one. It logs the same lines. **After
//! each run the files are compared:** there is a realm, or nothing at all.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_ceremony::code::Code;
use aspis_ceremony::disk::{self as areas, Area, Body, Disk, SECTOR};
use aspis_ceremony::hand_over::{RecoveryKey, seal};
use aspis_ceremony::questions::{self, Look, Outcome, Plan, Row, Said as Network, Standing};
use aspis_ceremony::types;
use aspis_object_id::{Uuid, well_known};
use idl_rt::view::{Array, Bytes, Seq, Str};

use super::scripted::Scripted;
use super::*;

const PHRASE: &str = "quince harbor lantern velvet otter";
const RECOVERY: [u8; 32] = *b"TEST recovery key, not a secret!";
const CODE: [u8; 16] = *b"TEST code, open!";
const NODE: [u8; 16] = *b"aspis-\x80t\x80est-one";

/// What goes wrong.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    /// QEMU doesn't start.
    NoMachine,
    /// The machine ends by itself while the keys are made.
    EndsEarly,
    /// The kernel panics.
    Panics,
    /// The program gives up.
    Stops,
    /// It says that it can't found a realm, and ends.
    NoNumber,
    /// There is a key of an earlier ceremony, question 6.
    Leftovers,
    /// Question 1 is about a node that has a realm.
    Realm,
    /// A line of a question's facts is missing.
    LineMissing,
    /// The node isn't turned off in good order.
    OffTooSoon,
    /// The last sector of what is handed over was never written.
    CutRecord,
    /// What is handed over is another node's.
    OtherNode,
    /// It was made for another root key's file.
    OtherFile,
    /// The node found another public key among the answers.
    OtherKey,
    /// The results name another realm than the log.
    OtherRealm,
    /// There are no results.
    NoResults,
    /// The everyday image can't be written.
    NoEveryday,
    /// The program panics while it writes that.
    Breaks,
}

struct Model {
    second: areas_file::File,
    fault: Fault,
    phase: Phase,
    log: String,
    /// What comes only once the machine is off, and somebody waits for it.
    late: String,
    rest: String,
    began: Instant,
    ended: Option<i32>,
}

#[derive(PartialEq)]
enum Phase {
    Prompts(u32),
    Asks { seen: Option<[u8; 32]> },
    Off,
}

/// The second disk, as the node has it.
mod areas_file {
    use std::os::unix::fs::FileExt;

    pub struct File(pub std::fs::File);

    impl super::Disk for File {
        type Error = std::io::Error;

        fn read(&mut self, first: u32, to: &mut [u8]) -> std::io::Result<()> {
            self.0.read_exact_at(to, u64::from(first) * 512)
        }

        fn write(&mut self, first: u32, from: &[u8]) -> std::io::Result<()> {
            self.0.write_all_at(from, u64::from(first) * 512)
        }
    }
}

impl Model {
    fn say(&mut self, line: &str) {
        self.log += &format!("[    1.234567] {line}\n");
    }

    /// Logs a line of the program's as the program does: what is too long goes
    /// on in the next line.
    fn ceremony(&mut self, line: &str) {
        let line = format!("ceremony: {line}");
        let mut part = String::new();
        for word in line.split(' ') {
            if part.len() + 1 + word.len() > 240 {
                self.say(&format!("founding: {part}"));
                part.clear();
            }
            if !part.is_empty() {
                part.push(' ');
            }
            part += word;
        }
        self.say(&format!("founding: {part}"));
    }

    fn answers(&mut self) -> Option<Body> {
        areas::read(&mut self.second, Area::Answers).ok().flatten()
    }

    /// One run of the program.
    fn run(&mut self) {
        self.ceremony("step 1: what is there");
        self.ceremony("step 2: the questions");
        let leftover = Row {
            row: 3,
            state: questions::KeyState::LIVE,
            key: well_known::node(Uuid::from_octets(NODE), 7),
            purpose: Some(questions::Purpose::RPC_CA),
        };
        let look = Look {
            node: Uuid::from_octets(NODE),
            former: None,
            standing: match self.fault {
                Fault::Realm => Standing::Realm(realm()),
                _ => Standing::NoRealm,
            },
            bound: None,
            trusted: false,
            rows: match self.fault {
                Fault::Leftovers => &[leftover][..],
                _ => &[],
            },
            root_file: None,
            hand_over: None,
            said: Network::NotAsked,
        };
        let body = self.answers();
        let answers = body.as_ref().and_then(Body::as_answers);
        match questions::ask(&look, answers.as_ref()).unwrap() {
            Outcome::Open(open) => {
                let mut numbers = Vec::new();
                for question in open {
                    let number = question.number as u8;
                    numbers.push(number.to_string());
                    for line in question.to_string().lines() {
                        self.ceremony(line);
                    }
                    let pieces = question.facts.chunks(64);
                    let count = pieces.len();
                    for (n, piece) in (1..).zip(pieces) {
                        let digits: String = piece.iter().map(|o| format!("{o:02x}")).collect();
                        if self.fault != Fault::LineMissing || number != 4 {
                            self.ceremony(&format!(
                                "question {number} facts {n} of {count}: {digits}"
                            ));
                        }
                    }
                }
                self.ceremony(&format!(
                    "There is no realm, and nothing was changed. Open questions: {}.",
                    numbers.join(", ")
                ));
                let seen = areas::digest(&mut self.second, Area::Answers).unwrap();
                self.phase = Phase::Asks { seen };
            }
            Outcome::Ready(Plan::Found(founding)) => {
                assert_eq!(founding.domain.as_str(), "realm.example");
                assert_eq!(founding.administrator, "alice");
                let now = i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                );
                let now = aspis_time::Date::new(now.unwrap(), 0).unwrap();
                let questions::Vouched::Person(time) = founding.time else {
                    panic!("nobody vouched for the time");
                };
                assert_eq!(time.moment(now), Ok(now));
                self.founds(&founding.hand_over);
            }
            other => panic!("{other:?}"),
        }
    }

    fn founds(&mut self, to: &aspis_ceremony::hand_over::XWingPublicKey) {
        self.ceremony("step 3: the clock");
        self.ceremony("step 5: the keys");
        match self.fault {
            Fault::EndsEarly => return self.ended = Some(0),
            Fault::Panics => return self.say("KERNEL PANIC: a test"),
            Fault::Stops => {
                self.ceremony(
                    "Stopped in step 5: the keys. The key service didn't answer. This run made \
                     no realm",
                );
                return self.over();
            }
            _ => {}
        }
        let node = well_known::node_object(Uuid::from_octets(NODE)).unwrap();
        let other = well_known::node_object(Uuid::from_octets(*b"other-\x80n\x80ode-one")).unwrap();
        let file = [7; 900];
        let of_file = Body::of_file(&file);
        areas::write(&mut self.second, Area::RootFile, &of_file).unwrap();
        let about = About {
            realm: &realm(),
            node: if self.fault == Fault::OtherNode {
                &other
            } else {
                &node
            },
            file: if self.fault == Fault::OtherFile {
                &file[1..]
            } else {
                &file
            },
        };
        let theirs = PrivateKey::from_bytes(b"TEST key of somebody else, open!").unwrap();
        let theirs = theirs.public_key();
        let to = if self.fault == Fault::OtherKey {
            &theirs
        } else {
            to
        };
        let recovery = RecoveryKey::copied(&RECOVERY).unwrap();
        let code = Code::copied(&CODE).unwrap();
        let record = seal(to, &about, &recovery, &code, &[9; 64]).unwrap();
        areas::write(&mut self.second, Area::HandOver, &record).unwrap();
        if self.fault == Fault::CutRecord {
            let last = Area::HandOver.first() + 2;
            self.second.write(last, &[0; SECTOR]).unwrap();
        }
        self.ceremony(&format!(
            "the recovery key and the first administrator's code are encrypted to the key {}",
            KeyName::of(to)
        ));
        let said = realm();
        let named = match self.fault {
            Fault::OtherRealm => other,
            _ => said,
        };
        let results = types::Results {
            kind: types::SessionKind::Found,
            realm: named.octets(),
            domain: Str::Borrowed("realm.example"),
            node: node.octets(),
            administrator: None,
            administrators: None,
            service: None,
            fingerprint: Array(Seq::Slice(&[5; 32])),
            epoch: 1,
            crl_number: 1,
            root: Bytes::Borrowed(&[1]),
            files: Seq::Slice(&[]),
            octets: Bytes::Borrowed(&[]),
        };
        if self.fault != Fault::NoResults {
            let results = Body::of_results(&results).unwrap();
            areas::write(&mut self.second, Area::Results, &results).unwrap();
        }
        self.ceremony(&format!(
            "The realm {said} was founded. Its fingerprint is {}. The root key's file also has \
             the emergency key for encrypted copies of crashed servers' memory. It counts from \
             the node's next start",
            "05".repeat(32)
        ));
        self.over();
    }

    fn over(&mut self) {
        self.say("root: ended founding run 1: exit status 0");
        self.phase = Phase::Off;
    }
}

fn realm() -> ObjectId {
    well_known::node_object(Uuid::from_octets(*b"realm-\x80r\x80ealm-01")).unwrap()
}

impl Machine for Model {
    fn take_lines(&mut self, seen: &mut String) {
        // A bound of the test's own.
        assert!(self.began.elapsed() < Duration::from_secs(60), "{seen}");
        *seen += &std::mem::take(&mut self.log);
    }

    fn finish(&mut self, seen: &mut String) {
        assert!(self.ended.is_some());
        self.take_lines(seen);
        *seen += &std::mem::take(&mut self.late);
    }

    fn rest(&self) -> &str {
        &self.rest
    }

    fn send(&mut self, text: &str) {
        match self.phase {
            Phase::Prompts(n) => {
                assert_eq!(text, format!("{PHRASE}\n"));
                self.say("the stub took a line");
                self.rest.clear();
                self.phase = Phase::Prompts(n + 1);
            }
            Phase::Off => {
                assert_eq!(text, "poweroff\n");
                if self.fault != Fault::OffTooSoon {
                    self.say("shutdown: storage: finished, after 12 ms");
                }
                self.late = "[    2.345678] power: off, reason 1\n".into();
                self.ended = Some(0);
            }
            Phase::Asks { .. } => panic!("typed to nobody"),
        }
    }

    fn ended(&mut self) -> Option<i32> {
        self.ended
    }

    fn wait(&mut self) {
        match &self.phase {
            Phase::Prompts(0) => self.rest = "New passphrase: ".into(),
            Phase::Prompts(1) => self.rest = "Once more: ".into(),
            Phase::Prompts(_) if self.fault == Fault::NoNumber => {
                self.say("founding: This build can't found a realm. Nothing was changed.");
                self.over();
            }
            Phase::Prompts(_) => self.run(),
            Phase::Asks { seen } => {
                let now = areas::digest(&mut self.second, Area::Answers).unwrap();
                if now != *seen && self.answers().is_some() {
                    self.run();
                }
            }
            Phase::Off => {}
        }
    }
}

struct Models {
    fault: Fault,
    /// The first disk's serial number at the start.
    serial: Rc<RefCell<String>>,
}

impl Machines for Models {
    fn new_disk(&mut self, disk: &Path) -> Result<(), String> {
        fs::write(disk, "founds").map_err(|e| e.to_string())
    }

    fn start(
        &mut self,
        disk: &Path,
        root_key: &Path,
        serial: &str,
    ) -> Result<Box<dyn Machine>, String> {
        assert_eq!(fs::read(disk).unwrap(), b"founds");
        *self.serial.borrow_mut() = serial.into();
        if self.fault == Fault::NoMachine {
            return Err("no QEMU".into());
        }
        let file = File::options().read(true).write(true).open(root_key);
        Ok(Box::new(Model {
            second: areas_file::File(file.unwrap()),
            fault: self.fault,
            phase: Phase::Prompts(0),
            log: String::new(),
            late: String::new(),
            rest: String::new(),
            began: Instant::now(),
            ended: None,
        }))
    }

    fn everyday(&mut self, disk: &Path) -> Result<(), String> {
        match self.fault {
            Fault::NoEveryday => Err("no room".into()),
            Fault::Breaks => panic!("a test"),
            _ => fs::write(disk, "everyday").map_err(|e| e.to_string()),
        }
    }

    fn log(&self) -> Option<PathBuf> {
        None
    }
}

/// A directory of a test's own.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aspis-found-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn files(&self) -> Vec<String> {
        let all = fs::read_dir(&self.0).unwrap();
        let mut all: Vec<_> = all
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }

    fn person(&self) -> Scripted {
        Scripted::new("realm.example", "alice", PHRASE, self.0.join("r.img"))
    }

    fn found(&self, person: &mut Scripted, fault: Fault) -> Result<Founded, String> {
        let names = Names::of(&self.0.join("r.img")).unwrap();
        let mut models = Models {
            fault,
            serial: Rc::default(),
        };
        let serial = models.serial.clone();
        let done = found(&names, person, &mut models, Duration::from_secs(60));
        if done.is_ok() {
            // The number that the file has now is the one that the node saw.
            assert_eq!(qemu::serial_of(&names.disk).unwrap(), *serial.borrow());
        }
        done
    }

    /// No file has a secret in it, in any form.
    fn has_no_secret(&self) {
        let code = Code::copied(&CODE).unwrap();
        let key = person::recovery_text(&RecoveryKey::copied(&RECOVERY).unwrap());
        for file in self.files() {
            let octets = fs::read(self.0.join(&file)).unwrap();
            for secret in [
                &RECOVERY[..],
                &CODE,
                key.as_bytes(),
                key.replace(' ', "").as_bytes(),
                code.text().as_str().as_bytes(),
                PHRASE.as_bytes(),
            ] {
                let is_there = octets.windows(secret.len()).any(|w| w == secret);
                assert!(!is_there, "{file}");
            }
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BOTH: [&str; 2] = ["r.img", "r.img-root-key"];

#[test]
fn a_founding() {
    let dir = Dir::new("whole");
    let mut person = dir.person();
    let founded = dir.found(&mut person, Fault::None).unwrap();
    assert_eq!(founded.realm, realm());
    assert_eq!(dir.files(), BOTH);
    assert_eq!(fs::read(dir.0.join("r.img")).unwrap(), b"everyday");
    let [key, code] = person.secrets.as_ref().unwrap();
    assert_eq!(
        &**key,
        &*person::recovery_text(&RecoveryKey::copied(&RECOVERY).unwrap())
    );
    assert_eq!(&**code, Code::copied(&CODE).unwrap().text().as_str());
    assert!(person.is_done());
    // The second disk has the root key's file and the results, and nothing
    // that opens anything.
    let mut second = disk::Second::open(&dir.0.join("r.img-root-key")).unwrap();
    assert_eq!(second.root_file().unwrap(), [7; 900]);
    assert!(second.results().is_ok());
    assert!(second.hand_over().is_err());
    dir.has_no_secret();
    for secret in [&key[..], &code[..]] {
        assert!(!person.told.contains(secret));
        assert!(!founded.log.contains(secret));
    }
    for step in ["step 1", "step 2", "step 3", "step 5"] {
        assert_eq!(person.told.matches(step).count(), 1, "{step}");
    }
}

/// Only its owner may read either disk.
#[test]
fn the_disks_are_their_owners() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("owner");
    dir.found(&mut dir.person(), Fault::None).unwrap();
    for file in BOTH {
        let mode = fs::metadata(dir.0.join(file)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
}

/// Whoever types something wrong may try again, five times in all.
#[test]
fn wrong_answers() {
    let dir = Dir::new("wrong");
    let mut person = dir.person();
    person.wrong = 4;
    dir.found(&mut person, Fault::None).unwrap();
    assert_eq!(dir.files(), BOTH);
    for what in ["the recovery key", "the first code"] {
        let last = person.told.lines().filter(|l| l.contains("Tries left: 1"));
        assert_eq!(last.filter(|l| l.contains(what)).count(), 1, "{what}");
    }

    // Five wrong names, before anything is written.
    let dir = Dir::new("too-wrong");
    let mut person = dir.person();
    person.wrong = 5;
    let why = dir.found(&mut person, Fault::None).unwrap_err();
    assert!(why.contains("enough tries"), "{why}");
    assert!(person.secrets.is_none());
    assert!(dir.files().is_empty());
}

/// One of the secrets is typed wrong five times, after all else went well: there
/// is no realm.
#[test]
fn a_secret_that_nobody_wrote_down() {
    for (forgets, other) in [
        ("recovery key", "first code"),
        ("first code", "recovery key"),
    ] {
        nobody_wrote_down(forgets, other);
    }
}

fn nobody_wrote_down(what: &'static str, other: &str) {
    struct Forgets(Scripted, &'static str);
    impl Person for Forgets {
        fn tell(&mut self, text: &str) -> Result<(), Stopped> {
            self.0.tell(text)
        }
        fn ask(&mut self, question: &str) -> Result<String, Stopped> {
            self.0.ask(question)
        }
        fn hidden(&mut self, question: &str) -> Result<Phrase, Stopped> {
            self.0.wrong = if question.contains(self.1) {
                u32::MAX
            } else {
                0
            };
            self.0.hidden(question)
        }
        fn shows(
            &mut self,
            text: &Zeroizing<String>,
            then: &mut dyn FnMut(&mut dyn Person) -> Result<(), String>,
        ) -> Result<(), String> {
            let mut done = Ok(());
            self.0.shows(text, &mut |_| Ok(()))?;
            if done.is_ok() {
                done = then(self);
            }
            done
        }
        fn stops(&mut self) -> bool {
            self.0.stops()
        }
    }
    let dir = Dir::new(&format!("forgets-{}", &what[..5]));
    let names = Names::of(&dir.0.join("r.img")).unwrap();
    let mut models = Models {
        fault: Fault::None,
        serial: Rc::default(),
    };
    let mut person = Forgets(dir.person(), what);
    let done = found(&names, &mut person, &mut models, Duration::from_secs(60));
    let why = done.unwrap_err();
    assert!(
        why.contains(&format!("The {what} was typed wrong 5 times")),
        "{why}"
    );
    assert!(why.contains("There is no realm"), "{why}");
    let wrong = |what| person.0.told.matches(&format!("isn't the {what}")).count();
    assert_eq!((wrong(what), wrong(other)), (4, 0));
    assert!(dir.files().is_empty(), "{:?}", dir.files());
}

/// A stop at each question, an end of the input there, and a stop while the
/// node works: there is no realm, and no file.
#[test]
fn a_person_who_stops() {
    let dir = Dir::new("stops");
    let mut person = dir.person();
    dir.found(&mut person, Fault::None).unwrap();
    let all = person.asked;
    assert_eq!(all, 9);
    for file in BOTH {
        fs::remove_file(dir.0.join(file)).unwrap();
    }
    for n in 0..all {
        let mut person = dir.person();
        person.stops_at = Some(n);
        let why = dir.found(&mut person, Fault::None).unwrap_err();
        assert!(why.contains("Stopped."), "{why}");
        assert!(dir.files().is_empty(), "{n}: {:?}", dir.files());
        // The two secrets are the last questions.
        assert_eq!(person.secrets.is_some(), n + 2 >= all);
    }
    for text in ["The node starts", "step 2", "step 5", "The realm is made"] {
        let mut person = dir.person();
        person.stops_after = Some(text.into());
        let why = dir.found(&mut person, Fault::None).unwrap_err();
        assert!(why.contains("Stopped."), "{text}: {why}");
        assert!(dir.files().is_empty(), "{text}: {:?}", dir.files());
        assert!(person.secrets.is_none());
    }
}

/// Whatever goes wrong with the node, there is no realm, no file, and no secret
/// was shown.
#[test]
fn a_node_that_fails() {
    for (fault, says) in [
        (Fault::NoMachine, "no QEMU"),
        (Fault::EndsEarly, "stopped too early"),
        (Fault::Panics, "kernel panicked"),
        (Fault::Stops, "The key service didn't answer"),
        (Fault::NoNumber, "founded no realm"),
        (Fault::Leftovers, "can't have"),
        (Fault::Realm, "isn't about a new node"),
        (Fault::LineMissing, "question 4"),
        (Fault::OffTooSoon, "good order"),
        (Fault::CutRecord, "isn't whole"),
        (Fault::OtherNode, "doesn't open"),
        (Fault::OtherFile, "doesn't open"),
        (Fault::OtherKey, "Somebody changed the second disk"),
        (Fault::OtherRealm, "isn't what the node logged"),
        (Fault::NoResults, "has no results"),
    ] {
        let dir = Dir::new(&format!("fault-{fault:?}"));
        let mut person = dir.person();
        let why = dir.found(&mut person, fault).unwrap_err();
        assert!(why.contains(says), "{fault:?}: {why}");
        assert!(why.contains("There is no realm."), "{fault:?}: {why}");
        assert!(dir.files().is_empty(), "{fault:?}: {:?}", dir.files());
        assert!(person.secrets.is_none(), "{fault:?}");
    }
    let dir = Dir::new("no-everyday");
    let mut person = dir.person();
    let why = dir.found(&mut person, Fault::NoEveryday).unwrap_err();
    assert!(why.contains("no room"), "{why}");
    assert!(person.is_done());
    assert!(dir.files().is_empty());

    // This program's own fault.
    let dir = Dir::new("breaks");
    let mut person = dir.person();
    let broken = std::panic::AssertUnwindSafe(|| dir.found(&mut person, Fault::Breaks));
    assert!(std::panic::catch_unwind(broken).is_err());
    assert!(dir.files().is_empty(), "{:?}", dir.files());
}

/// What a founding left whose computer stopped is deleted, and the person is
/// told. A founding that runs is left alone.
#[test]
fn leftovers_and_two_at_once() {
    let dir = Dir::new("leftovers");
    for file in [
        "r.img.founding",
        "r.img-root-key.founding",
        "r.img.founding.lock",
    ] {
        fs::write(dir.0.join(file), "old").unwrap();
    }
    let lock = Lock::take(&dir.0.join("r.img.founding.lock"), "busy").unwrap();
    let before = dir.files();
    let mut person = dir.person();
    let why = dir.found(&mut person, Fault::None).unwrap_err();
    assert!(why.contains("another founding"), "{why}");
    assert_eq!(dir.files(), before);
    assert_eq!(fs::read(dir.0.join("r.img.founding")).unwrap(), b"old");
    drop(lock);

    let mut person = dir.person();
    dir.found(&mut person, Fault::None).unwrap();
    assert_eq!(person.told.matches("was left by a founding").count(), 2);
    assert_eq!(dir.files(), BOTH);
}

/// A second founding, a lone root key's disk and a name that comes up while the
/// person answers: nothing is touched.
#[test]
fn names_that_are_taken() {
    let dir = Dir::new("taken");
    dir.found(&mut dir.person(), Fault::None).unwrap();
    let octets = |name: &str| fs::read(dir.0.join(name)).unwrap();
    let before = BOTH.map(octets);
    let mut person = dir.person();
    let why = dir.found(&mut person, Fault::None).unwrap_err();
    assert!(why.contains("may have a realm"), "{why}");
    assert!(why.contains("Nothing was written"), "{why}");
    assert_eq!(person.asked, 0);
    assert_eq!(BOTH.map(octets), before);

    // As after a stop between the two last changes: the realm is whole, and who
    // does what the text says has it.
    let (disk, now) = (dir.0.join("r.img"), dir.0.join("r.img.founding"));
    let serial = qemu::serial_of(&disk).unwrap();
    fs::rename(&disk, &now).unwrap();
    let left = dir.files();
    let why = dir.found(&mut dir.person(), Fault::None).unwrap_err();
    assert!(why.contains("Its realm is whole"), "{why}");
    assert_eq!(dir.files(), left);
    let mut words = why.lines().find_map(|l| l.trim().strip_prefix("mv '"));
    let (from, to) = words.take().unwrap().split_once("' '").unwrap();
    fs::rename(from, to.trim_end_matches('\'')).unwrap();
    assert_eq!(BOTH.map(octets), before);
    assert_eq!(qemu::serial_of(&disk).unwrap(), serial);

    // The root key's disk of a realm that is elsewhere, alone or beside what
    // another founding left that was cut off earlier.
    fs::remove_file(&disk).unwrap();
    for left in [&[][..], &["r.img.founding", "r.img-root-key.founding"]] {
        for file in left {
            fs::write(dir.0.join(file), "old").unwrap();
        }
        let why = dir.found(&mut dir.person(), Fault::None).unwrap_err();
        assert!(why.contains("only copy"), "{why}");
        assert!(!why.contains("whole"), "{why}");
        assert_eq!(octets("r.img-root-key"), before[1]);
        assert_eq!(dir.files().len(), 1 + left.len());
    }

    // Somebody makes a file of this name at the last moment.
    let dir = Dir::new("taken-late");
    let made = Made::default();
    let (from, to) = (dir.0.join("a"), dir.0.join("b"));
    fs::write(&from, "ours").unwrap();
    fs::write(&to, "theirs").unwrap();
    made.add(&from);
    assert!(rename(&made, &from, &to).is_err());
    assert!(made.delete().is_empty());
    assert_eq!(dir.files(), ["b"]);
    assert_eq!(fs::read(&to).unwrap(), b"theirs");
}

/// A founding has images that nobody else writes to.
#[test]
fn its_own_images() {
    let dir = Dir::new("own");
    let made = dir.0.join("made");
    fs::create_dir(&made).unwrap();
    assert!(own(&made, &dir.0.join("none")).is_err());
    for file in ["aspis.efi", "initfs.img"] {
        fs::write(made.join(file), "the realm's").unwrap();
    }
    let ours = own(&made, &dir.0.join("ours")).unwrap();
    for file in ["aspis.efi", "initfs.img"] {
        fs::write(made.join(file), "another's").unwrap();
        assert_eq!(fs::read(ours.join(file)).unwrap(), b"the realm's");
    }
}

/// Without `--test-build` nothing is written, and the text says why and what
/// else there is.
#[test]
fn only_a_test_realm() {
    let parse = |line: &str| {
        let args: Vec<_> = line.split_whitespace().map(String::from).collect();
        parse(&args)
    };
    for line in ["", "--disk r.img"] {
        let why = parse(line).unwrap_err();
        assert!(why.contains("can't found a realm that lasts yet"), "{why}");
        assert!(why.contains("cargo xtask found --test-build"), "{why}");
        assert!(why.contains("Nothing was written"), "{why}");
    }
    assert_eq!(
        parse("--test-build --disk r.img"),
        Ok(PathBuf::from("r.img"))
    );
    assert_eq!(parse("--test-build"), Ok(build_dir().join(DISK)));
    for line in ["--test-build --disk", "--test-build --show", "x"] {
        assert!(parse(line).unwrap_err().contains("usage"), "{line}");
    }
    // A directory that isn't there is said before anything is asked.
    assert!(Names::of(Path::new("/none/here/r.img")).is_err());
    assert!(Names::of(Path::new("/")).is_err());
}
