// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider over its sessions, for a while: a person uses the first code,
//! logs in and gets tokens, and an administrator puts the date back, so the
//! token key has to go. **At each call of all that, the answer gets lost, every
//! server starts again, or the provider's process ends.** The provider signs
//! with no key that the realm's tree doesn't have, it replaces that key and
//! touches no other record, and afterwards everything goes on.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_provider::{
    Provider,
    login::Refused,
    outside::{Date, Outside as _},
};
use aspis_provider_sessions::wire::Node as _;
use aspis_seal::SealCost;
use aspis_session::testing::Thread;
use aspis_tree::{
    Key,
    key::TokenSlot,
    record::{Entry, decode},
};
use common::{
    outside::{ADAS, DISCOVER, PAD, PROGRAM_KEY, first_code, public, realm},
    serving::programs,
    town::{Town, Us},
    wrong::{before, each_part, sent},
};

/// The key in this record.
fn key_in(record: &[u8]) -> Vec<u8> {
    match decode(record).unwrap() {
        Entry::TokenKey(key) => key.key.to_vec(),
        _ => panic!("another record"),
    }
}

struct Life {
    /// It clears its buffers when it goes, so it goes before the town.
    provider: Provider<Us>,
    town: Town,
}

fn provider(town: &Town) -> Provider<Us> {
    let cost = SealCost::weak_for_tests();
    Provider::with_cost(town.outside(), realm(), programs(), cost)
}

impl Life {
    fn new() -> Life {
        let town = Town::new();
        let c = town.desk().c.clone();
        let looks = move |key: &[u8]| {
            let path = Key::TokenKey(TokenSlot::new(1).unwrap()).path();
            let records = c.records.borrow();
            assert!(
                key_in(&records[&path]) == key,
                "a key that isn't in the tree"
            );
        };
        *town.keys.c.looks.borrow_mut() = Some(Box::new(looks));
        let mut life = Life {
            provider: provider(&town),
            town,
        };
        life.idle(10);
        life
    }

    /// Lets the provider do what it does by itself, for so many seconds.
    fn idle(&mut self, seconds: u64) {
        let end = self.town.node.now() + seconds * 1_000;
        for _ in 0..20_000 {
            let tree = self.provider.outside_mut().step();
            let next = self.provider.work().min(tree).0 / 1_000_000;
            let now = self.town.node.now();
            if now >= end {
                return;
            }
            self.town.node.pass(next.min(end).saturating_sub(now));
        }
        panic!("it never has nothing to do");
    }

    fn thread(&self) -> Thread {
        self.town.us.k.clone()
    }

    /// With the first code, or with the passphrase if the code is used.
    fn log_in(&mut self) -> Result<u64, Refused> {
        let code = first_code().text().as_str().to_owned();
        let provider = &mut self.provider;
        let opened = match provider.first_passphrase(&PAD, "ada", &code, ADAS) {
            Err(Refused::CodeUsed) => provider.log_in(&PAD, "ada", ADAS)?,
            done => done?,
        };
        Ok(opened.login)
    }

    fn renew(&mut self, login: u64) -> Result<(), Refused> {
        let key = public(PROGRAM_KEY).to_bytes();
        self.provider.renew(&PAD, login, &key[..], DISCOVER)?;
        self.provider.renew_program(&PAD, login, &key[..])?;
        Ok(())
    }

    /// The date is a day less from now on.
    fn goes_back(&mut self, login: u64) -> Result<(), Refused> {
        let clock = self.provider.outside_mut().clock();
        let at = clock.map_or(self.town.node.now(), |clock| clock.at);
        let time = Date {
            seconds: self.town.date() - 86_400,
            nanos: 0,
        };
        self.provider.confirm_time(&PAD, login, time, at, true)
    }

    /// All that a run does. Whatever fails, it goes on with the next.
    fn runs(&mut self) {
        let Ok(login) = self.log_in() else {
            return self.idle(30);
        };
        may_be(self.renew(login));
        may_be(self.goes_back(login));
        self.idle(3);
        // The login is as good as before, and the next token is of another key.
        may_be(self.renew(login));
    }

    /// The provider's process ends, and another run begins.
    fn restart(&mut self) {
        self.town.next_process();
        self.provider = provider(&self.town);
    }

    /// Once nothing goes wrong any more.
    #[track_caller]
    fn is_whole(&mut self, at: &str) {
        self.idle(200);
        let login = self.log_in().unwrap_or_else(|why| panic!("{at}: {why:?}"));
        self.renew(login)
            .unwrap_or_else(|why| panic!("{at}: {why:?}"));
        let c = &self.town.desk().c;
        let token = Key::TokenKey(TokenSlot::new(1).unwrap()).path();
        assert_eq!(
            key_in(&c.records.borrow()[&token]),
            self.town.keys.c.public(),
            "{at}"
        );
        assert!(c.changed.borrow().iter().all(|path| *path == token), "{at}");
        // One step back costs one key, or a second one if the provider ended
        // before it knew that the first was in the tree.
        assert!(self.town.keys.c.key.get() <= 2, "{at}");
    }
}

/// Of these a person hears while a server is away.
fn may_be(done: Result<(), Refused>) {
    match done {
        Ok(())
        | Err(
            Refused::NotNow(_)
            | Refused::Unfinished
            | Refused::NoDate
            | Refused::Ended(Ending::UNKNOWN | Ending::REPLACED),
        ) => {}
        Err(why) => panic!("{why:?}"),
    }
}

#[test]
fn the_token_key_is_replaced_in_the_realms_own_tree() {
    let mut life = Life::new();
    let login = life.log_in().unwrap();
    life.renew(login).unwrap();
    let before = life.town.keys.c.public();
    life.goes_back(login).unwrap();
    // Nothing is signed before there is another.
    assert!(matches!(life.renew(login), Err(Refused::NotNow(_))));
    life.idle(10);
    assert_ne!(life.town.keys.c.public(), before);
    life.renew(login).unwrap();
    assert_eq!(life.town.keys.c.key.get(), 1);
    assert_eq!(life.town.desk().c.changed.borrow().len(), 1);
    life.is_whole("");
    assert_eq!(life.town.keys.c.key.get(), 1);
    let signed = life.town.keys.c.signed.borrow();
    let by: Vec<_> = signed.iter().map(|(key, _)| *key).collect();
    assert_eq!(by, [0, 0, 1, 1, 1, 1]);
}

/// One place in so many has each fault. Together they have every place, and
/// with `KSCHED_RUNS_SCALE` of more than 1 every fault is at every place.
fn share() -> usize {
    match std::env::var("KSCHED_RUNS_SCALE") {
        Ok(scale) if scale.trim() != "1" => 1,
        _ => 4,
    }
}

/// Every server at once, so also the one that the call goes to.
#[test]
fn every_answer_gets_lost_and_every_server_starts_again() {
    each_part(40, share(), |wrong| {
        let mut life = Life::new();
        let town = &life.town;
        let servers = (
            town.store.clone(),
            town.keys.clone(),
            town.clock.clone(),
            town.desk().clone(),
            town.entropy.clone(),
        );
        wrong.arm(&life.thread(), move || {
            let (store, keys, clock, desk, entropy) = servers;
            store.restart();
            keys.restart();
            clock.restart();
            desk.restart();
            entropy.starts_again();
        });
        life.runs();
        let sent = sent(&life.thread());
        life.is_whole(&format!("{wrong:?}"));
        sent
    });
}

struct Crash;

/// The provider's process ends before each call, which is also after the one
/// before it: nobody hears what became of that.
#[test]
fn the_provider_ends_at_every_call() {
    let mut n = 0;
    loop {
        let mut life = Life::new();
        let k = life.thread();
        before(n, k.clone(), || resume_unwind(Box::new(Crash)));
        let run = catch_unwind(AssertUnwindSafe(|| life.runs()));
        sent(&k);
        let is_over = match run {
            Ok(()) => true,
            Err(payload) if payload.is::<Crash>() => false,
            Err(payload) => resume_unwind(payload),
        };
        life.restart();
        life.is_whole(&format!("{n}"));
        if is_over {
            break;
        }
        n += 1;
        assert!(n < 300);
    }
    assert!(n > 40, "only {n} calls");
}

/// A server that stays away for a while ends no login and costs nobody's key.
#[test]
fn a_server_that_is_away_for_a_while() {
    type Does = fn(&Town);
    let away: [(&str, Does, Does); 4] = [
        ("keys", |t| t.keys.stop(), |t| t.keys.starts()),
        ("clock", |t| t.clock.stop(), |t| t.clock.starts()),
        ("store", |t| t.store.stop(), |t| t.store.starts()),
        ("tree", |t| t.desk().stop(), |t| t.desk().starts()),
    ];
    for (name, stops, starts) in away {
        let mut life = Life::new();
        let login = life.log_in().unwrap();
        stops(&life.town);
        life.idle(100);
        if name == "store" {
            // Nobody logs in without the count of wrong tries on the disk.
            assert!(life.log_in().is_err());
        }
        starts(&life.town);
        life.idle(60);
        assert!(life.renew(login).is_ok(), "{name}");
        life.is_whole(name);
        assert_eq!(life.town.keys.c.key.get(), 0, "{name}");
    }
}
