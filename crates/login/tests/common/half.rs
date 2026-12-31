// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is behind the pad: the thread that works for it, the real provider's
//! server with its real authorization service and everything else that it asks,
//! all on one fake kernel. The key service is a false one with a real key.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::cell::RefCell;
use std::rc::Rc;

use aspis_interfaces::aspis::{
    login::v1 as login, people::v1 as people, tree::record::v1::types::PrincipalState,
};
use aspis_login::{
    client::{ANSWER, REQUEST},
    said::Over,
    tokens::ROOM,
    work::{Given, Work},
};
use aspis_object_id::well_known;
use aspis_provider::outside::{Change, Note, Outside as _, Set};
use aspis_session::{
    Kernel as _, Long, Session, TokenBinder, Until, Want, shown::NotShown, testing::Thread,
};
use aspis_tree::{
    key::Key as Key_,
    record::{Entry, decode, encode},
};

use crate::node::{
    desk::hash_of,
    keys::Keys,
    outside::ada,
    serving::{PAD, Serving, opts, u},
    site::Process,
    stage::buffer,
    town::authority,
};

/// The key service's key for the window manager.
const SESSION_KEY: usize = 2;
/// The slot of the memory for long requests to the provider.
pub const REQUESTS: u64 = 100;

pub struct Half {
    /// The window manager's process.
    pub of: Process,
    pub keys: Keys,
    pub work: Work<'static, Thread>,
    slots: u64,
    /// The last, since its node's end takes what the others still use.
    pub serving: Rc<RefCell<Serving>>,
}

/// A session with the realm's people, as a shell has a copy of one.
pub type People = people::Client<Session<'static, Thread>>;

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
        login: (of.k.slot(1), long(&of, REQUESTS, REQUEST, ANSWER)),
        key: (of.k.slot(2), long(&of, 101, 0, ROOM)),
    };
    let work = Work::new(&of.caller(), given);
    (of, work)
}

impl Half {
    /// Ada has her code, and nobody is logged in.
    pub fn new() -> Half {
        let serving = Serving::new();
        let keys = Keys::on(&serving.town.node, authority());
        keys.c.key.set(SESSION_KEY);
        let (of, work) = starts(&serving, &keys);
        Half {
            serving: Rc::new(RefCell::new(serving)),
            of,
            keys,
            work,
            slots: 0,
        }
    }

    /// The window manager ends and starts again. Its sessions are closed for it.
    pub fn crash(&mut self) {
        let (of, work) = starts(&self.serving.borrow(), &self.keys);
        self.of = of;
        self.work = work;
    }

    /// The time in nanoseconds.
    pub fn now(&self) -> u64 {
        self.serving.borrow().town.node.now() * 1_000_000
    }

    /// The node's date, if it has one.
    pub fn date(&self) -> Option<i64> {
        date(&self.serving)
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

    /// Binds the realm's people with the login's tokens.
    pub fn people(&mut self) -> Result<People, NotShown> {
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
        Ok(people::Client { channel: session })
    }

    /// The same, and asks who it is.
    pub fn me(&mut self) -> Result<[u8; 32], NotShown> {
        let mut people = self.people()?;
        Ok(self.who(&mut people).unwrap())
    }

    /// Asks who the session is of. None if it has ended.
    pub fn who(&self, people: &mut People) -> Option<[u8; 32]> {
        let request = people::methods::me::Request {
            after: None,
            unknown_: u(),
        };
        let until = Until::At(self.of.k.node().now() + 30_000);
        let options = idl_rt::channel::CallOptions::new(until.deadline());
        let me = people.me(&options, request);
        me.ok().map(|me| me.person)
    }

    /// Everybody but the window manager does what is due until then.
    pub fn passes(&self, until: u64) {
        let until = until.div_ceil(1_000_000);
        let serving = self.serving.borrow();
        let node = &serving.town.node;
        for step in 0.. {
            assert!(step < 100_000, "the provider never comes to rest");
            // Rounded up, or time would stand still just before it is due.
            let due = serving.with(|serve| serve.work()).0.div_ceil(1_000_000);
            if due > node.now() && node.now() >= until {
                break;
            }
            // The provider looks at its tree five times a second. In a long time
            // it does so more seldom here, or that alone would be all of a test.
            let left = until.saturating_sub(node.now());
            node.pass(due.saturating_sub(node.now()).max(left / 50).min(left));
        }
    }

    /// The other half's own work. It gives back which login is over.
    pub fn turns(&mut self) -> Option<(u64, Over)> {
        let serving = self.serving.clone();
        self.work.turn(move || date(&serving))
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
