// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the ceremony's program says in the node's log, and the answers.
//!
//! The program (`programs/ceremony`) asks all that it can ask at once: for each
//! question some lines of words, and its *facts* in hexadecimal digits, which an
//! answer repeats. The later questions name the realm, so there is more than one
//! round. The person has answered everything already, so nothing here waits for
//! them.
//!
//! **What is answered is looked at first.** The facts must be about this node
//! and this realm. Questions 6 to 8 are about what an earlier ceremony left,
//! which two new disks can't have. If one comes up, nothing is answered.

use std::collections::BTreeMap;

use aspis_ceremony::disk::Body;
use aspis_ceremony::hand_over::XWingPublicKey;
use aspis_ceremony::types;
use aspis_object_id::Uuid;
use idl_rt::view::{Array, Bytes, Seq, Str};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use super::Said;
use super::person::Given;

/// The entry of the ceremony's program, with which its lines begin.
const ENTRY: &str = "founding";
/// What each line of the program's begins with, after that.
const BEGINS: &str = "ceremony: ";

/// How often the node is answered. Two rounds are enough.
const ROUNDS: u32 = 8;
/// From how long before the present to how long after it an answer on the time
/// is good, in seconds. The node may be slow.
const WINDOW: (i64, i64) = (300, 1_500);

/// What the node has said that somebody must do something about.
#[derive(Debug, PartialEq, Eq)]
pub enum Heard {
    /// A step began.
    Step(String),
    /// Questions are open.
    Asks,
    /// The program has ended.
    Over,
}

/// The facts of a question, as they come.
#[derive(Default)]
struct Facts {
    octets: Vec<u8>,
    pieces: usize,
    of: usize,
}

pub struct Talk {
    /// The whole log.
    pub seen: String,
    /// How much of it was read.
    read: usize,
    /// The program's lines since the last answer. One that was too long for
    /// the node's log is whole again here.
    lines: Vec<String>,
    facts: BTreeMap<u8, Facts>,
    rounds: u32,
    /// The last step that was told.
    step: u8,
    /// The node's authority, by its questions.
    node: Option<Uuid>,
    domain: String,
    administrator: String,
    key: [u8; aspis_ceremony::hand_over::PUBLIC_KEY_LEN],
}

impl Talk {
    pub fn new(given: &Given, key: XWingPublicKey) -> Self {
        Self {
            seen: String::new(),
            read: 0,
            lines: Vec::new(),
            facts: BTreeMap::new(),
            rounds: 0,
            step: 0,
            node: None,
            domain: given.domain.clone(),
            administrator: given.administrator.clone(),
            key: key.to_bytes(),
        }
    }

    /// Reads the log on, up to the next thing that somebody must act on.
    pub fn next(&mut self) -> Option<Heard> {
        loop {
            let rest = self.seen.get(self.read..)?;
            let end = rest.find('\n')?;
            let line = rest[..end].trim_end().to_string();
            self.read += end + 1;
            if let Some(heard) = self.line(&line) {
                return Some(heard);
            }
        }
    }

    fn line(&mut self, line: &str) -> Option<Heard> {
        if line.contains(&format!("ended {ENTRY} run 1: "))
            || line.contains(&format!("not started {ENTRY}: "))
        {
            return Some(Heard::Over);
        }
        let (_, said) = line.split_once(&format!(" {ENTRY}: "))?;
        let Some(said) = said.strip_prefix(BEGINS) else {
            // The rest of a long line, or the program's own.
            match self.lines.last_mut() {
                Some(last) if !said.starts_with("measured: ") => {
                    last.push(' ');
                    last.push_str(said);
                }
                _ => {}
            }
            return None;
        };
        self.lines.push(said.into());
        if let Some(rest) = said.strip_prefix("question ") {
            self.facts(rest);
        }
        if said.starts_with("There is no realm, and nothing was changed. Open questions:") {
            return Some(Heard::Asks);
        }
        let number = said.strip_prefix("step ")?.split(':').next()?;
        let number = number.parse().ok()?;
        // Each round begins with the first two.
        (number > self.step).then(|| {
            self.step = number;
            Heard::Step(said.into())
        })
    }

    /// `N facts I of COUNT: HEX`
    fn facts(&mut self, rest: &str) {
        let words: Vec<_> = rest.split(' ').collect();
        let [number, "facts", piece, "of", of, digits] = words[..] else {
            return;
        };
        let read = || {
            let octets = digits.as_bytes().chunks(2);
            let octets = octets.map(|two| u8::from_str_radix(str::from_utf8(two).ok()?, 16).ok());
            Some((
                number.parse::<u8>().ok()?,
                piece.parse::<usize>().ok()?,
                of.strip_suffix(':')?.parse::<usize>().ok()?,
                octets.collect::<Option<Vec<u8>>>()?,
            ))
        };
        let Some((number, piece, of, octets)) = read() else {
            return;
        };
        let facts = self.facts.entry(number).or_default();
        if piece == 1 {
            *facts = Facts::default();
        }
        // A piece that is missing leaves the question without facts.
        if piece == facts.pieces + 1 {
            facts.octets.extend(octets);
            (facts.pieces, facts.of) = (piece, of);
        }
    }

    /// The answers to what is known so far: at first there is nothing but the
    /// key that the secrets are encrypted to. `now` is the time, in seconds
    /// since 1970.
    pub fn answers(&mut self, now: i64) -> Result<Body, String> {
        let asked = self.asked()?;
        self.rounds += 1;
        if self.rounds > ROUNDS + 1 {
            return Err(self.why(&format!("The node asked more than {ROUNDS} times.")));
        }
        if let Some(number) = asked.iter().find(|n| !self.is_whole(n)) {
            return Err(self.why(&format!("A line of question {number} is missing.")));
        }
        for number in &asked {
            self.check(*number)?;
        }
        let of = |number: u8| {
            let facts = self.facts.get(&number).filter(|_| self.is_whole(&number))?;
            Some(Bytes::Borrowed(&facts.octets))
        };
        let date = |seconds| types::Date { seconds, nanos: 0 };
        let answers = types::Answers {
            session: of(1).map(|facts| types::SessionAnswer {
                facts,
                kind: types::SessionKind::Found,
            }),
            name: of(2).map(|facts| types::NameAnswer {
                facts,
                domain: Str::Borrowed(&self.domain),
                again: Str::Borrowed(&self.domain),
            }),
            time: of(3).map(|facts| types::TimeAnswer {
                facts,
                earliest: date(now - WINDOW.0),
                latest: date(now + WINDOW.1),
                offset_s: 0,
                go_back: false,
            }),
            administrator: of(4).map(|facts| types::AdministratorAnswer {
                facts,
                name: Str::Borrowed(&self.administrator),
            }),
            number: of(5).map(|facts| types::NumberAnswer {
                facts,
                number: types::PolicyNumber::Documentation,
            }),
            leftovers: None,
            file: None,
            before: None,
            hand_over: Some(Array(Seq::Slice(&self.key))),
        };
        let body = Body::of_answers(&answers);
        let body = body.ok_or("The answers are too long.")?;
        self.lines.clear();
        Ok(body)
    }

    /// Whether every piece of this question's facts has come.
    fn is_whole(&self, number: &u8) -> bool {
        let facts = self.facts.get(number);
        facts.is_some_and(|f| f.pieces > 0 && f.pieces == f.of)
    }

    /// The numbers of the open questions, by the last line.
    fn asked(&self) -> Result<Vec<u8>, String> {
        if self.rounds == 0 {
            return Ok(Vec::new());
        }
        let (_, numbers) = self
            .lines
            .last()
            .and_then(|l| l.split_once("Open questions: "))
            .ok_or("The node asked nothing.")?;
        let numbers: Result<Vec<u8>, _> = numbers
            .trim_end_matches('.')
            .split(", ")
            .map(str::parse)
            .collect();
        numbers.map_err(|_| self.why("The node's questions can't be read."))
    }

    /// Whether a question may be answered, by its facts.
    fn check(&mut self, number: u8) -> Result<(), String> {
        let octets = self.facts.get(&number).map_or(&[][..], |f| &f.octets);
        let node = match number {
            1 => {
                let facts = of(octets, types::SessionFacts::decode);
                let facts = facts.filter(|f| f.standing == types::Standing::NoRealm);
                facts.map(|f| f.node)
            }
            2 => {
                let facts = of(octets, types::NameFacts::decode);
                facts.filter(|f| f.bound.is_none()).map(|f| f.node)
            }
            3 => of(octets, types::TimeFacts::decode).map(|f| f.node),
            4 => {
                let facts = of(octets, types::AdministratorFacts::decode);
                let facts = facts.filter(|f| *f.domain == *self.domain);
                facts.map(|f| f.node)
            }
            5 => {
                let facts = of(octets, types::NumberFacts::decode);
                return match facts.is_some_and(|f| *f.domain == *self.domain) {
                    true => Ok(()),
                    false => Err(self.why("Question 5 is about another realm.")),
                };
            }
            _ => {
                return Err(self.why(
                    "The node asks about something that a new node can't have. So this isn't the \
                     founding that was asked for.",
                ));
            }
        };
        let node = node.map(Uuid::from_octets);
        if node.is_none() || self.node.is_some_and(|was| Some(was) != node) {
            return Err(self.why(&format!(
                "Question {number} isn't about a new node without a realm."
            )));
        }
        self.node = node;
        Ok(())
    }

    /// `what`, and what the node said last, without the facts.
    fn why(&self, what: &str) -> String {
        const MOST: usize = 40;
        let from = self.lines.len().saturating_sub(MOST);
        let lines = self.lines[from..].iter();
        let words = lines.filter(|l| !l.contains(" facts "));
        let words: Vec<_> = words.map(|l| format!("  {l}")).collect();
        match words.is_empty() {
            true => what.into(),
            false => format!("{what} The node said:\n{}", words.join("\n")),
        }
    }

    /// What the program said of the realm that it founded, or why it founded
    /// none.
    pub fn founded(&self) -> Result<Said, String> {
        let after = |before: &str| {
            let lines = self.lines.iter().rev();
            lines.filter_map(|l| l.strip_prefix(before)).next()
        };
        let realm = after("The realm ").and_then(|l| l.split_once(" was founded. "));
        let key =
            after("the recovery key and the first administrator's code are encrypted to the key ");
        match (realm, key, self.node) {
            (Some((realm, _)), Some(key), Some(node)) => Ok(Said {
                realm: realm.into(),
                key: key.into(),
                node,
            }),
            _ => Err(self.why("The node founded no realm.")),
        }
    }
}

fn of<'a, T>(
    octets: &'a [u8],
    decode: impl FnOnce(
        &mut idl_rt::wire::Reader<'a>,
        &mut DecodeCx,
    ) -> Result<T, idl_rt::wire::DecodeError>,
) -> Option<T> {
    let minor = aspis_interfaces::aspis::ceremony::record::v1::MINOR;
    decode_all(octets, &mut DecodeCx::new(minor, Mode::Strict, 0), decode).ok()
}
