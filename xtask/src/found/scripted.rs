// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A person for the tests, who answers as one would. **They know only what they
//! are shown:** the two secrets that they type back are those that they read in
//! the text.
//!
//! **They keep both secrets,** for a test to look for. So `cargo xtask found`, whose
//! realm is a person's own, never has this one. The boot test does, and this
//! module's own tests, and `cargo xtask run --window --login` (`login_window`): its
//! realm is for trying the login out, everybody has its keys, and a person has to be
//! told the code.

use std::path::PathBuf;

use aspis_seal::Phrase;
use zeroize::Zeroizing;

use super::person::{Person, Stopped};

pub struct Scripted {
    pub domain: String,
    pub administrator: String,
    pub passphrase: String,
    /// How often the names, the passphrase and the two secrets are typed wrong
    /// first.
    pub wrong: u32,
    /// They stop when they are asked for the so many-th time, from 0.
    pub stops_at: Option<u32>,
    /// They stop once this was told.
    pub stops_after: Option<String>,
    /// The file that mustn't be there as long as they are asked anything: with
    /// it there would be a realm already.
    pub not_yet: PathBuf,
    /// How often they were asked.
    pub asked: u32,
    /// All that they were told, without the secrets.
    pub told: String,
    /// What was shown once: the recovery key and the code, as they were
    /// written.
    pub secrets: Option<[Zeroizing<String>; 2]>,
    /// Only the node's steps go to the terminal: a person who didn't ask for a
    /// founding has nothing to do about the rest.
    pub says_steps_alone: bool,
    /// Whether the secrets are shown now.
    is_shown: bool,
    tries: [u32; 5],
}

impl Scripted {
    pub fn new(domain: &str, administrator: &str, passphrase: &str, not_yet: PathBuf) -> Self {
        Self {
            domain: domain.into(),
            administrator: administrator.into(),
            passphrase: passphrase.into(),
            wrong: 0,
            stops_at: None,
            stops_after: None,
            not_yet,
            asked: 0,
            told: String::new(),
            secrets: None,
            says_steps_alone: false,
            is_shown: false,
            tries: [0; 5],
        }
    }

    /// Whether the secrets were shown and taken back.
    pub fn is_done(&self) -> bool {
        self.secrets.is_some() && !self.is_shown
    }

    /// What they type to this question.
    fn answer(&mut self, question: &str) -> Result<String, Stopped> {
        assert!(
            !self.not_yet.exists(),
            "there is a realm already, and they are asked: {question}"
        );
        let is_now = self.stops_at == Some(self.asked);
        self.asked += 1;
        if is_now {
            return Err(Stopped);
        }
        let shown = |n: usize| match &self.secrets {
            Some(secrets) => secrets[n].to_string(),
            None => panic!("nobody has shown them this: {question}"),
        };
        let (kind, right) = if question.contains("The realm's name") {
            (0, self.domain.clone())
        } else if question.contains("same name once more") {
            return Ok(self.domain.clone());
        } else if question.contains("first administrator will type") {
            (1, self.administrator.clone())
        } else if question.contains("clock says") {
            return Ok(String::new());
        } else if question.contains("A passphrase for the node's disk") {
            return Ok(self.passphrase.clone());
        } else if question.contains("passphrase once more") {
            (2, self.passphrase.clone())
        } else if question.contains("Type \"found\"") {
            return Ok("found".into());
        } else if question.contains("Type the recovery key") {
            (3, shown(0))
        } else if question.contains("Type the first code") {
            (4, shown(1))
        } else {
            panic!("a question that nobody expects: {question}");
        };
        self.tries[kind] += 1;
        Ok(match self.tries[kind] <= self.wrong {
            // One character less, which no question takes for the right one.
            true => format!("-{}", &right[1..]),
            false => right,
        })
    }
}

impl Person for Scripted {
    fn tell(&mut self, text: &str) -> Result<(), Stopped> {
        self.told += text;
        self.told += "\n";
        if !self.says_steps_alone {
            eprintln!("found: {text}");
        } else if text.trim_start().starts_with("step ") {
            eprintln!("xtask: {text}");
        }
        Ok(())
    }

    fn ask(&mut self, question: &str) -> Result<String, Stopped> {
        self.answer(question)
    }

    fn hidden(&mut self, question: &str) -> Result<Phrase, Stopped> {
        let typed = Zeroizing::new(self.answer(question)?);
        let mut phrase = Phrase::new();
        assert!(typed.chars().all(|c| phrase.push(c)));
        Ok(phrase)
    }

    fn shows(
        &mut self,
        text: &Zeroizing<String>,
        then: &mut dyn FnMut(&mut dyn Person) -> Result<(), String>,
    ) -> Result<(), String> {
        // They stand alone in their lines.
        let mut lines = text.lines().filter_map(|l| l.strip_prefix("    "));
        let mut next = || Zeroizing::new(lines.next().expect("a secret").to_string());
        self.secrets = Some([next(), next()]);
        assert!(lines.next().is_none());
        self.is_shown = true;
        let done = then(self);
        self.is_shown = false;
        done
    }

    fn stops(&mut self) -> bool {
        let text = self.stops_after.as_ref();
        text.is_some_and(|text| self.told.contains(text.as_str()))
    }
}
