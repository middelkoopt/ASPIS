// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread: it does one thing after another, each as the first hands
//! it over ([`Worker::turn`]).

use aspis_commands::{run::run, world::Setting};
use aspis_session::Kernel;
use aspis_words::{check::check, ending, help::Key, parse::parse, shell::SHELL};

use crate::{
    between::Work,
    hands::Hands,
    own::{self, Memory},
    tab,
};

/// What stands before the input line.
pub const PROMPT: &str = "$ ";

/// See the [module](self).
pub struct Worker<'a, K: Kernel + 'a> {
    hands: Hands<'a, K>,
    memory: Memory,
    /// Which build of ASPIS this is, for `-version`.
    build: &'a str,
    /// The function keys, for `help keys`.
    keys: &'a [Key<'a>],
}

impl<'a, K: Kernel + 'a> Worker<'a, K> {
    pub fn new(hands: Hands<'a, K>, build: &'a str, keys: &'a [Key<'a>]) -> Self {
        Worker {
            hands,
            memory: Memory::default(),
            build,
            keys,
        }
    }

    /// Waits for something to do, and does it. `first` gets each line before
    /// anybody reads it, and says whether it has dealt with it: a test build has
    /// a line that no command can be.
    pub fn turn(&mut self, first: impl FnOnce(&str) -> bool) {
        match self.hands.next_work() {
            Some(Work::Begin) => self.hands.prompt(PROMPT),
            Some(Work::Line { job, text, entered }) => {
                self.hands.begin(job, None);
                self.hands.time_begins();
                if !first(&text) {
                    self.line(&text, entered);
                }
                // What was typed goes before anybody hears that it is done.
                drop(text);
                self.hands.end();
            }
            Some(Work::Tab {
                job,
                input,
                text,
                cursor,
                columns,
                until,
            }) => {
                self.hands.begin(job, Some(until));
                let input = tab::Input {
                    number: input,
                    text: &text,
                    cursor,
                    columns,
                    until,
                };
                tab::complete(&mut self.hands, &input, self.memory.directory());
                drop(text);
                self.hands.end();
            }
            // An answer to nothing.
            Some(Work::Answer { .. }) | None => {}
        }
    }

    fn line(&mut self, text: &str, entered: Option<u64>) {
        let line = match parse(text).and_then(|parsed| check(&parsed, &SHELL)) {
            Ok(line) => line,
            Err(fault) => {
                let now = self.hands.kernel().now();
                self.memory.faulty(entered.unwrap_or(now));
                match ending::fault("shell", &fault) {
                    Ok(lines) => _ = self.hands.write(&lines),
                    Err(_) => self.hands.has_no_memory(),
                }
                return;
            }
        };
        let directory = self.memory.directory().to_vec();
        let setting = Setting {
            directory: &directory,
            entered,
            build: self.build,
        };
        let (memory, keys) = (&mut self.memory, self.keys);
        let ended = run(&mut self.hands, &line, &setting, |run| {
            own::call(run, memory, keys)
        });
        let now = self.hands.kernel().now();
        self.memory.ended(&line, &directory, &ended.each, now);
    }
}
