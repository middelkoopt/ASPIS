// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the person at the keyboard does, and what has to come of it:
//!
//! 1. all of `typed.txt`, each line with exactly what the pad shows;
//! 2. somebody who may do nothing with the node: each command of the node
//!    manager is refused, and none for who was there first;
//! 3. a `y` that was typed before its question;
//! 4. a STOP at a manager that gives no answer;
//! 5. Tab, on a name that no one could type;
//! 6. a STOP at a command that takes the core for good;
//! 7. a shell that dies in the middle of a change;
//! 8. `lo`, and the next login.
//!
//! **How it knows that a line has ended:** it types an empty line behind it. The
//! shell takes that one once the first is over, and dm writes it into the pad
//! at that moment. **How it knows that a line is where it wants it:** the shell of
//! a test build says so in the pad's title (`programs/shell/src/seam.rs`). So
//! nothing here depends on how fast the machine is, and a limit on the time of a
//! STOP is kept if one of [`TRIES`] keeps it.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use aspis_driver::{Process, opts, say, stay};
use aspis_pad::taste::Action;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::view::Unknown;

use crate::desk::{Desk, now};
use crate::errands::Who;
use crate::interfaces::org::example::arranges::v1 as arranges;
use crate::names::begin_anew;
use crate::script::{How, Script, Step, Typed, is_shown};
use crate::{HEAP, SERVES};

/// How long a line may take, on a machine many times slower than ours.
const LINE_MS: u64 = 60_000;
/// A STOP gives the pad back in this time, if the line can be ended.
const AT_ONCE_MS: u64 = 1_000;
/// A Tab's 300 ms, and 2 s in which it has to end.
const TAB_MS: u64 = 2_300;
const TABS: u64 = 10;
const TYPES_MS: u64 = 500;
/// And in this if it can't.
const WITHIN_MS: u64 = 3_000;
/// A machine may be busy for a while. One that is slow each time fails. The root
/// server starts a shell again 8 times a minute.
const TRIES: u64 = 3;
/// How long the root server may take to start the next shell.
const NEXT_MS: u64 = 60_000;

const MS: u64 = 1_000_000;
/// The number of the first entry that a name service makes.
const FIRST_POSITION: u64 = 5_000;
const ENDED: &str = "The shell has ended.";
const NOT_YES: &str = "? (shut) - You didn't say yes.";
const UNKNOWN: &str = "It may or may not have happened. The shell ended before it said.";
/// What a manager says to a bind that nothing allows: not even that it is there.
const REFUSED: &str = " - It isn't there, or you may not see it. (aspis.rpc)";

pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    assert!(HEAP.inner().claim(SERVES), "no heap");
    let desk = Desk::new(p, bell);
    let names = p.named("names");
    let mut binder = Binder::new(p.caller, p.named("arranges"));
    let want = Want::all(&arranges::META, "test-dm");
    let node: Session<'_, Rt> = match binder.bind(&want, aspis_driver::limit()) {
        Ok(session) => session,
        Err(e) => panic!("no session with the node's stand-in: {e:?}"),
    };
    begin_anew(p, names);
    p.ready();
    say!(p, "ready");
    let mut play = Play {
        p,
        desk,
        names,
        node: arranges::Client { channel: node },
        times: BTreeMap::new(),
        further: None,
    };
    play.desk.is_now(Who::Administrator);
    play.desk.opens_a_pad();
    if !play.desk.wait(NEXT_MS, Desk::has_a_shell) {
        play.desk.fails(0, "no shell takes the pad");
    }
    play.types_the_list();
    play.says_times();
    play.is_somebody_else();
    play.types_ahead();
    play.stops_at_a_silent_server();
    play.completes();
    play.measures();
    play.stops_a_loop();
    play.kills_a_change();
    play.logs_out();
    say!(p, "all of the play is done");
    stay()
}

/// The line with `-r 1`, whatever stands there.
fn every_second(line: &str) -> String {
    let mut words = line.split(' ').peekable();
    let mut text = String::new();
    while let Some(word) = words.next() {
        text.push_str(word);
        if word == "-r" {
            words.next();
            text.push_str(" 1");
        }
        if words.peek().is_some() {
            text.push(' ');
        }
    }
    text
}

/// When the person stops a line.
#[derive(Clone, Copy)]
enum Stops {
    /// So many lines are there.
    After(usize),
    /// One of its calls waits for just that.
    InACall,
}

struct Play<'p, 's, 'q> {
    p: &'p Process<'s, 'q>,
    desk: Desk<'s>,
    names: CSlot,
    node: arranges::Client<Session<'s, Rt>>,
    /// Of each command how often it ran, all of its times from Enter to the
    /// next prompt, and the longest, in microseconds.
    times: BTreeMap<&'static str, (u64, u64, u64)>,
    /// How much greater the positions of names are than in the file, since the
    /// node began.
    further: Option<u64>,
}

impl Play<'_, '_, '_> {
    fn arrange(&mut self, what: &str) {
        let req = arranges::methods::arrange::Request {
            what: what.into(),
            unknown_: Unknown::default(),
        };
        if let Err(e) = self.node.arrange(&opts(), req) {
            panic!("the node's stand-in takes no {what}: {e:?}");
        }
    }

    /// Waits until the shell tells this, and not what it told before.
    fn hears(&mut self, what: &str, told: &mut String, from: u64, text: &str) {
        let is_told = |desk: &Desk<'_>| desk.title().starts_with(what) && desk.title() != *told;
        if !self.desk.wait(LINE_MS, is_told) {
            say!(self.p, "it tells {:?}, and not {what}", self.desk.title());
            self.desk.fails(from, text);
        }
        *told = self.desk.title().into();
    }

    /// A line, with what the person answers, and all that comes of it. `stops`
    /// says after how many lines somebody stops it.
    fn line(&mut self, text: &str, answers: &[&str], stops: Option<Stops>) -> (Vec<String>, u64) {
        let from = self.desk.end();
        let mut told = String::from(self.desk.title());
        let began = now();
        self.desk.enters(text);
        for answer in answers {
            self.hears("asks", &mut told, from, text);
            self.desk.enters(answer);
        }
        match stops {
            Some(Stops::After(lines)) => {
                let there = |desk: &Desk<'_>| desk.shown(from, usize::MAX).len() >= lines;
                if !self.desk.wait(LINE_MS, there) {
                    self.desk.fails(from, text);
                }
                self.desk.acts(Action::Stop);
            }
            // There it waits for this.
            Some(Stops::InACall) => {
                self.hears("in a call", &mut told, from, text);
                self.desk.acts(Action::Stop);
            }
            None => {}
        }
        self.desk.enters("");
        // Each answer is a line as well.
        let people = 2 + answers.len();
        if !self.desk.wait(LINE_MS, |desk| desk.typed(from) >= people) {
            self.desk.fails(from, text);
        }
        let took = now().saturating_sub(began);
        (self.desk.shown(from, people), took)
    }

    fn enters(&mut self, text: &str) -> Vec<String> {
        self.line(text, &[], None).0
    }

    /// Whether the pad shows a line of the file. The name service numbers its
    /// entries on and on, and here it goes on from one node to the next. So those
    /// numbers may all be greater by the same.
    fn is_same(&mut self, file: &str, pad: &str) -> bool {
        if is_shown(file, pad) {
            return true;
        }
        let split = |line: &str| -> Option<(usize, u64)> {
            let at = line.rfind(' ')?;
            Some((at, line.get(at + 1..)?.parse().ok()?))
        };
        let (Some((f, is)), Some((p, now))) = (split(file), split(pad)) else {
            return false;
        };
        let (Some(more), Some(file), Some(pad)) =
            (now.checked_sub(is), file.get(..f), pad.get(..p))
        else {
            return false;
        };
        is >= FIRST_POSITION && is_shown(file, pad) && *self.further.get_or_insert(more) == more
    }

    fn has_no_fault(&mut self, typed: &Typed, from: u64, shown: &[String]) {
        let mut each = typed.shows.iter().zip(shown);
        if shown.len() == typed.shows.len() && each.all(|(l, s)| self.is_same(l, s)) {
            return;
        }
        for line in &typed.shows {
            say!(self.p, "the file: {line}");
        }
        self.desk.fails(from, &format!("line {}", typed.number));
    }

    /// The same node, as if it had just started, and a login with sessions of
    /// its own. The shell goes on.
    fn begins_anew(&mut self, who: Who) {
        self.arrange("new");
        begin_anew(self.p, self.names);
        self.desk.silent = [false; 2];
        self.further = None;
        self.desk.is_now(who);
        self.enters("wd /");
    }

    fn types_the_list(&mut self) {
        let mut rounds = false;
        let mut spoiled = None;
        let mut count = 0;
        for step in Script::new() {
            match step {
                Step::Node(name) => {
                    say!(self.p, "typing: {name}");
                    self.begins_anew(Who::Administrator);
                }
                Step::Arrange(what) => match what {
                    "rounds 2" => rounds = true,
                    "silent names" | "silent node" => {
                        // dm keeps no session from before.
                        self.desk.is_now(Who::Administrator);
                        self.desk.silent[usize::from(what == "silent node")] = true;
                    }
                    _ if what.starts_with("wd ") => assert!(self.enters(what).is_empty(), "{what}"),
                    _ => {
                        if what == "forbids" {
                            self.desk.is_now(Who::WithoutNames);
                        }
                        self.arrange(what);
                    }
                },
                Step::Spoil(spoil) => {
                    spoiled = Some(spoil.how);
                    let how = match spoil.how {
                        How::Unanswered => "unanswered",
                        How::Ends => "ends",
                        How::Unreadable => "unreadable",
                        How::Stop => "stop",
                        How::StopBefore => "stop-before",
                    };
                    let line = format!("test-call {} {how}", spoil.after);
                    assert!(self.enters(&line).is_empty(), "{line}");
                }
                Step::Line(typed) => {
                    let (rounds, how) = (core::mem::take(&mut rounds), spoiled.take());
                    let stops = match how {
                        Some(How::Stop | How::StopBefore) => Some(Stops::InACall),
                        _ => rounds.then(|| Stops::After(typed.before_stop())),
                    };
                    let from = self.desk.end();
                    let text = match rounds {
                        // Nobody waits here for as long as the file says.
                        true => every_second(typed.text),
                        false => typed.text.into(),
                    };
                    let (shown, took) = self.line(&text, &typed.answers, stops);
                    self.has_no_fault(&typed, from, &shown);
                    count += 1;
                    if stops.is_none() && how.is_none() && typed.answers.is_empty() {
                        let name = typed.text.split(' ').next().unwrap_or("");
                        let (n, all, most) = self.times.entry(name).or_default();
                        *n += 1;
                        *all += took / 1_000;
                        *most = (*most).max(took / 1_000);
                    }
                }
            }
        }
        say!(self.p, "all {count} lines show what they must");
    }

    fn says_times(&self) {
        for (name, (n, all, most)) in &self.times {
            say!(
                self.p,
                "measured: {name}: {n} times, {} us, and {most} us at most",
                all / n
            );
        }
    }

    /// The lines of the list that need the node manager.
    fn is_somebody_else(&mut self) {
        let mut lines = Vec::new();
        let mut is_there = false;
        for step in Script::new() {
            match step {
                Step::Node(name) => is_there = name == "somebody who may not",
                Step::Line(typed) if is_there && !typed.text.starts_with("lusr") => {
                    lines.push(typed);
                }
                _ => {}
            }
        }
        for who in [Who::Guest, Who::Administrator] {
            self.begins_anew(who);
            for typed in &lines {
                // Of the rounds the first one is enough.
                let text = typed.text.split(" -r 5").next().unwrap_or("");
                // The question comes once the manager has given a session. The
                // stand-in shuts nothing down.
                let asks = who != Who::Guest && !typed.answers.is_empty();
                let answers: &[&str] = if asks { &["y"] } else { &[] };
                let shown = self.line(text, answers, None).0;
                let is_refused = shown.iter().any(|l| l.contains(REFUSED));
                if is_refused != (who == Who::Guest) {
                    say!(self.p, "{who:?}: {text}: {shown:?}");
                    self.desk.fails(u64::MAX, "somebody has the wrong rights");
                }
            }
        }
        say!(
            self.p,
            "{} commands of the node's are refused to somebody else, and to nobody before",
            lines.len()
        );
    }

    /// A `y` that was entered before the question stood there is a line of its own.
    fn types_ahead(&mut self) {
        self.begins_anew(Who::Administrator);
        let from = self.desk.end();
        let mut told = String::from(self.desk.title());
        self.desk.enters("shut");
        self.desk.enters("y");
        self.hears("asks", &mut told, from, "no question");
        self.desk.enters("n");
        self.desk.enters("");
        if !self.desk.wait(LINE_MS, |desk| desk.typed(from) >= 4) {
            self.desk.fails(from, "a line that was typed ahead");
        }
        let shown = self.desk.shown(from, 4);
        let is_no = shown.get(1).is_some_and(|l| l == NOT_YES);
        if !is_no || !shown.get(3).is_some_and(|l| l.starts_with("? (shell) - ")) {
            self.desk.fails(from, "a y that was typed ahead");
        }
        say!(self.p, "a y that was typed ahead answered no question");
    }

    /// The server has given a session when it falls silent, so the shell waits for
    /// a call, and then for the close of the session.
    fn stops_at_a_silent_server(&mut self) {
        for _ in 0..TRIES {
            self.begins_anew(Who::Administrator);
            self.arrange("silent in a call");
            self.enters("test-call 0 tells");
            let from = self.desk.end();
            let mut told = String::from(self.desk.title());
            self.desk.enters("pst");
            self.hears("in a call", &mut told, from, "pst");
            let stopped = now();
            self.desk.acts(Action::Stop);
            self.desk.enters("wd");
            self.desk.wait(LINE_MS, |desk| {
                desk.lines(from).any(|(_, text)| text == "/")
            });
            let took = now().saturating_sub(stopped) / MS;
            if !self.desk.dm_says(from, "Stopped.") {
                self.desk.fails(from, "a STOP at a silent server");
            }
            say!(
                self.p,
                "a STOP at a silent server: the next line ran after {took} ms"
            );
            // Until the server is there again.
            self.desk.wait(crate::node::SILENT_MS, |_| false);
            if took <= AT_ONCE_MS {
                return;
            }
        }
        self.desk
            .fails(0, "each STOP at a silent server came too late");
    }

    fn completes(&mut self) {
        self.begins_anew(Who::Administrator);
        let made = self.enters(r#"crd /t "/t/@:ff@:1b[31m it's #1""#);
        let from = self.desk.end();
        const TYPED: &str = "dlt /t/";
        // The shell's share of its core has been used up by the line before. A
        // person takes longer to type.
        self.desk.wait(TYPES_MS, |_| false);
        self.desk.types(TYPED);
        // A Tab has 300 ms, whatever the host does meanwhile. One that is too
        // late adds nothing, and a person presses it again.
        let found = (1..=TABS).find(|_| {
            self.desk.acts(Action::Complete);
            self.desk
                .wait(TAB_MS, |desk| desk.input().len() > TYPED.len())
        });
        let Some(tabs) = found else {
            self.desk.fails(from, "Tab");
        };
        let line = String::from(self.desk.input());
        let shown = self.enters("");
        let left = self.enters("ld -tab -col name /t");
        if !made.is_empty() || !shown.is_empty() || !left.is_empty() {
            say!(self.p, "{made:?} {line:?} {shown:?} {left:?}");
            self.desk.fails(from, "Tab");
        }
        say!(
            self.p,
            "Tab found a name that nobody can type, at press {tabs}"
        );
    }

    /// Waits for the end of the shell, and for the next one, which gets the same
    /// pad. How long the end took.
    fn next_shell(&mut self, from: u64, since: u64) -> u64 {
        if !self.desk.wait(LINE_MS, |desk| desk.dm_says(from, ENDED)) {
            self.desk.fails(from, "the shell doesn't end");
        }
        let took = now().saturating_sub(since) / MS;
        if !self.desk.wait(NEXT_MS, Desk::has_a_shell) {
            self.desk.fails(from, "no other shell takes the pad");
        }
        if self.enters("wd") != ["/"] {
            self.desk.fails(from, "the next shell");
        }
        took
    }

    /// The first thread says how full all is, once no line runs.
    fn measures(&mut self) {
        let from = self.desk.end();
        let mut told = String::from(self.desk.title());
        self.desk.enters("test-measure");
        self.hears("measured", &mut told, from, "nothing is measured");
    }

    fn stops_a_loop(&mut self) {
        for _ in 0..TRIES {
            let from = self.desk.end();
            let mut told = String::from(self.desk.title());
            self.desk.enters("test-loop");
            self.hears("loops", &mut told, from, "no loop");
            let stopped = now();
            self.desk.acts(Action::Stop);
            let took = self.next_shell(from, stopped);
            say!(self.p, "a STOP at a loop: the shell ended after {took} ms");
            if took <= WITHIN_MS {
                return;
            }
        }
        self.desk.fails(0, "each STOP at a loop came too late");
    }

    fn kills_a_change(&mut self) {
        self.enters("test-die");
        let from = self.desk.end();
        self.desk.enters("shut -nq");
        self.next_shell(from, now());
        let unknown = self.desk.lines(from).any(|(_, text)| text == "?? shut");
        if !unknown || !self.desk.dm_says(from, UNKNOWN) {
            self.desk.fails(from, "a change that nobody knows of");
        }
        say!(
            self.p,
            "dm says of the dead shell's change that nobody knows"
        );
    }

    fn logs_out(&mut self) {
        self.desk.enters("lo");
        if !self.desk.wait(LINE_MS, |desk| !desk.has_pads()) {
            self.desk.fails(0, "lo");
        }
        self.begins_a_login();
        say!(self.p, "lo ended the login, and the next one has a shell");
    }

    fn begins_a_login(&mut self) {
        self.desk.is_now(Who::Administrator);
        self.desk.opens_a_pad();
        if !self.desk.wait(NEXT_MS, Desk::has_a_shell) {
            self.desk.fails(0, "no shell for the next login");
        }
        if self.enters("stcode") != ["Nothing has failed since this shell began."] {
            self.desk.fails(0, "the next login's shell");
        }
    }
}
