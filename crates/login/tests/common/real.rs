// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad and the thread that works for it, with the real provider's server,
//! its real authorization service and everything else that the provider asks, all
//! on one fake kernel. The key service is a false one with a real key.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_interfaces::aspis::{
    login::v1 as login, people::v1 as people, tree::record::v1::types::PrincipalState,
};
use aspis_login::{
    client::{ANSWER, REQUEST},
    pad::{Action, Key, Opens, Pad},
    said::{Over, Said},
    tokens::ROOM,
    work::{Given, Work},
};
use aspis_object_id::well_known;
use aspis_provider::outside::{Change, Note, Outside as _, Set};
use aspis_session::{
    Kernel as _, Long, TokenBinder, Until, Want, shown::NotShown, testing::Thread,
};

use aspis_tree::{
    key::Key as Key_,
    record::{Entry, decode, encode},
};

use crate::common::{BACK, ENTER, LETTER, SECOND, TAB};
use crate::node::{
    desk::hash_of,
    keys::Keys,
    outside::{ADAS, ada, first_code},
    serving::{PAD, Serving, opts, u},
    site::Process,
    stage::buffer,
    town::authority,
};

/// The key service's key for the window manager.
const SESSION_KEY: usize = 2;

pub struct Real {
    /// The window manager's process.
    pub of: Process,
    pub keys: Keys,
    pub work: Work<'static, Thread>,
    pub pad: Pad,
    /// What the pad gave back since somebody looked.
    pub opens: Vec<Opens>,
    /// Which logins the other half said to be over.
    pub over: Vec<(u64, Over)>,
    slots: u64,
    /// The last, since its node's end takes what the others still use.
    pub serving: Rc<RefCell<Serving>>,
}

fn long(of: &Process, slot: u64, request: usize, answer: usize) -> Long<'static, Thread> {
    Long {
        copier: of.k.copier(answer as u64 / 4_096 + 2),
        answer: Vec::leak(vec![0; answer]),
        out: (request > 0).then(|| buffer(of, slot, request.div_ceil(4_096))),
    }
}

fn starts(serving: &Serving, keys: &Keys) -> (Process, Work<'static, Thread>) {
    let of = serving.program(PAD).of;
    keys.grant((&of.k, of.k.slot(2)));
    let given = Given {
        login: (of.k.slot(1), long(&of, 100, REQUEST, ANSWER)),
        key: (of.k.slot(2), long(&of, 101, 0, ROOM)),
    };
    let work = Work::new(&of.caller(), given);
    (of, work)
}

impl Real {
    /// Ada has her code, and nobody has pressed a key.
    pub fn new() -> Real {
        let serving = Serving::new();
        let keys = Keys::on(&serving.town.node, authority());
        keys.c.key.set(SESSION_KEY);
        let (of, work) = starts(&serving, &keys);
        let mut real = Real {
            serving: Rc::new(RefCell::new(serving)),
            of,
            keys,
            work,
            pad: Pad::new(),
            opens: Vec::new(),
            over: Vec::new(),
            slots: 0,
        };
        real.goes_on();
        real
    }

    /// Ada has used her code, and has her windows.
    pub fn logged_in() -> Real {
        let mut real = Real::new();
        let code = first_code().text().as_str().to_owned();
        real.f12();
        real.types("ada");
        real.tap(TAB);
        for text in [&*code, ADAS, ADAS] {
            real.types(text);
            real.tap(ENTER);
        }
        assert!(matches!(real.opened(), Some(Opens::Begins(_))));
        assert!(real.work.has_tokens());
        real
    }

    /// The window manager ends and starts again. Its sessions are closed for it.
    pub fn crash(&mut self) {
        let (of, work) = starts(&self.serving.borrow(), &self.keys);
        self.of = of;
        self.work = work;
        self.pad = Pad::new();
        self.opens.clear();
        self.over.clear();
        self.goes_on();
    }

    /// The time in nanoseconds.
    pub fn now(&self) -> u64 {
        self.serving.borrow().town.node.now() * 1_000_000
    }

    /// The node's date, if it has one.
    pub fn date(&self) -> Option<i64> {
        date(&self.serving)
    }

    /// Everything that is to be done now is done.
    pub fn goes_on(&mut self) {
        for _ in 0..100 {
            let now = self.now();
            self.pad.turn(now);
            let Some(call) = self.pad.next_call() else {
                self.turns();
                if self.work.next().is_none_or(|at| at > self.now()) {
                    return;
                }
                continue;
            };
            if let Some((number, said)) = self.work.does(call) {
                self.answers(number, said);
            }
        }
        panic!("it never comes to rest");
    }

    pub fn answers(&mut self, number: u64, said: Said) {
        let opens = self.pad.answer(self.now(), number, said);
        self.opens.extend(opens);
    }

    /// The other half's own work. What the window manager does with a login that
    /// is over is done here too.
    pub fn turns(&mut self) {
        let serving = self.serving.clone();
        if let Some((login, over)) = self.work.turn(move || date(&serving)) {
            self.over.push((login, over));
            let now = self.now();
            if self.pad.is_over(login, over) {
                match over {
                    Over::Person => self.pad.log_out(now),
                    _ => self.pad.lock(now, aspis_login::texts::Why::Over(over)),
                }
            }
        }
    }

    /// Nobody does anything for so many seconds, and everybody else does what is
    /// due.
    pub fn wait(&mut self, seconds: u64) {
        let end = self.now() + seconds * SECOND;
        loop {
            self.goes_on();
            let now = self.now();
            if now >= end {
                return;
            }
            let due = [self.pad.next(), self.work.next()];
            let next = due.into_iter().flatten().min().unwrap_or(end).min(end);
            let until = next.div_ceil(1_000_000).max(now / 1_000_000 + 1);
            let serving = self.serving.borrow();
            let node = &serving.town.node;
            for step in 0.. {
                assert!(step < 100_000, "the provider never comes to rest");
                let due = serving.with(|serve| serve.work()).0 / 1_000_000;
                if due > node.now() && node.now() >= until {
                    break;
                }
                node.pass(due.min(until).saturating_sub(node.now()));
            }
        }
    }

    pub fn f12(&mut self) {
        self.pad.press(self.now());
        self.goes_on();
    }

    pub fn key(&mut self, usage: u32, action: Action, text: &str) {
        let key = Key {
            usage,
            action,
            modifiers: 0,
            text,
        };
        self.pad.key(self.now(), &key);
    }

    pub fn tap(&mut self, usage: u32) {
        self.key(usage, Action::Down, "");
        self.goes_on();
    }

    pub fn types(&mut self, text: &str) {
        for c in text.chars() {
            self.key(LETTER, Action::Down, c.encode_utf8(&mut [0; 4]));
        }
    }

    /// Types what the pad asks for, up to the last Enter, which it leaves out.
    pub fn fills(&mut self, name: &str, phrase: &str) {
        self.f12();
        if self.pad.who().is_none() {
            self.types(name);
            self.types("x");
            self.key(BACK, Action::Down, "");
            self.tap(TAB);
        }
        self.types(phrase);
    }

    pub fn log_in(&mut self, name: &str, phrase: &str) -> Option<Opens> {
        self.fills(name, phrase);
        self.tap(ENTER);
        self.opened()
    }

    /// What opened since somebody looked: one thing at most.
    pub fn opened(&mut self) -> Option<Opens> {
        assert!(self.opens.len() <= 1, "{:?}", self.opens);
        self.opens.pop()
    }

    /// How many logins are open at the provider, whosever they are.
    pub fn open(&self) -> usize {
        let serving = self.serving.borrow();
        serving.idle(0);
        serving.with(|serve| serve.provider().open_logins())
    }

    /// Another administrator suspends her. The provider reads it in the tree.
    pub fn suspend(&self) {
        let path = Key_::Principal(ada()).path();
        let serving = self.serving.borrow();
        let town = &serving.town;
        let old = town.desk().c.records.borrow()[&path].clone();
        let Entry::Principal(mut record) = decode(&old).unwrap() else {
            panic!("no person");
        };
        record.state = PrincipalState::SUSPENDED;
        let record = encode(&Entry::Principal(record)).unwrap();
        let set = Set {
            change: Change::Put {
                path,
                record,
                was: Some(hash_of(&old)),
            },
            next: town.desk().epoch() + 1,
            actor: None,
        };
        let until = town.within(10);
        let done = serving.with(|serve| serve.provider().outside_mut().submit(&set, until));
        done.unwrap();
        serving.idle(5);
    }

    /// She changes her passphrase in another window manager.
    pub fn changes_passphrase(&self, old: &str, new: &str) {
        let serving = self.serving.borrow();
        let mut other = serving.program(PAD).login();
        let request = login::methods::log_in::Request {
            name: "ada".into(),
            method: login::types::Method::Passphrase(login::types::TypedPassphrase {
                text: old.into(),
            }),
            unknown_: u(),
        };
        let number = other.log_in(&opts(), request).unwrap().opened.login;
        let request = login::methods::change_passphrase::Request {
            login: number,
            old: old.into(),
            new: new.into(),
            unknown_: u(),
        };
        other.change_passphrase(&opts(), request).unwrap();
    }

    pub fn restart(&self) {
        self.serving.borrow_mut().restart();
    }

    pub fn notes(&self) -> Vec<Note> {
        self.serving.borrow().town.notes.borrow().clone()
    }

    /// Room for long messages, in memory of its own.
    fn room(&mut self) -> Long<'static, Thread> {
        let slot = 110 + self.slots % 8;
        self.slots += 1;
        let at = self.of.k.slot(slot);
        if self.of.k.holds(at).is_some() {
            assert!(self.of.k.revoke(at) && self.of.k.delete(at));
        }
        long(&self.of, slot, 24 << 10, 32 << 10)
    }

    /// Binds the realm's people with the login's tokens, and asks who it is.
    pub fn me(&mut self) -> Result<[u8; 32], NotShown> {
        let mut binder = TokenBinder::new(&self.of.caller(), self.of.k.slot(1), self.room());
        let want = Want {
            object: Some(well_known::people_type().octets()),
            ..Want::all(&people::META, "dm")
        };
        let until = Until::At(self.of.k.node().now() + 30_000);
        let date = date(&self.serving).ok_or(NotShown::Nothing)?;
        let shows = self.work.shows(date).ok_or(NotShown::Nothing)?;
        let mut session = binder.bind(&want, shows, until)?.session;
        session.set_long(Some(self.room()));
        let mut client = people::Client { channel: session };
        let request = people::methods::me::Request {
            after: None,
            unknown_: Default::default(),
        };
        let options = idl_rt::channel::CallOptions::new(until.deadline());
        Ok(client.me(&options, request).unwrap().person)
    }
}

pub fn date(serving: &Rc<RefCell<Serving>>) -> Option<i64> {
    let serving = serving.borrow();
    let town = &serving.town;
    town.clock
        .c
        .date
        .get()
        .map(|first| first + (town.node.now() / 1_000) as i64)
}
