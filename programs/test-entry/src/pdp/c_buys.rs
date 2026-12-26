// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that shows tokens to `c_shop`, for Ann and for Bob, in a realm of
//! the real authorization service. Whoever founded that changes it when this
//! client says so ([`crate::chain`]).
//!
//! 1. Before the grants nobody gets in, by the real tree.
//! 2. Ann and Bob each get a right on a box two levels above the thing, and
//!    then they get in. **The time from the change to the answer goes to the
//!    log for people,** as does that from the boot's start to the first answer.
//! 3. Ann's right is taken away while her session is open. It ends as revoked,
//!    and Bob's goes on.
//! 4. The decision point, the authorization service, the key service and the
//!    storage server each start again, by the runner's hand. After each, the
//!    tree is changed once more, which takes all four, and then the decision
//!    point answers from the new tree: Bob gets in, and Ann doesn't.
//! 5. **While the authorization service is stopped** the decision point still
//!    answers, since its copy of the tree isn't old. What it does with an old one
//!    is a test of the host's (`std-programs/pdp-check/tests/stops.rs`).
//!
//! With `part=short` it ends after the third. In the second boot of a disk it
//! finds everything as the first one left it.
//!
//! **It never looks for an exact epoch,** but for one at least as new as the
//! change that it waits for. Each wait has a bound, and none of them is a
//! measurement.

use aspis_interfaces::aspis::pdp::v1::methods as m;
use aspis_test_tree::{MARKER, tokens::Program};
use idl_rt::{channel::CallOptions, rpc::v1::types::SessionEnd};

use super::{
    Asker, By, WAIT_MS, now,
    p_buys::{Buyer, Open, options, places, since, u},
};
use crate::{
    Process,
    chain::{Cast, Founder, GIVE, TAKE, Wait},
    interfaces::org::example::founder::v1::types::Server,
    sleep_ms, stay, until_ms,
};

/// The new people of a disk's second boot begin here.
const SECOND_BOOT: u32 = 100;
/// How long a call to a decision point may take that may have ended.
const ENDED_MS: u64 = 2_000;
/// What nobody hears more about than that there is no such object.
const NO: &str = "no_such_object";

/// This client, with all that it keeps.
struct Chain<'p> {
    cast: Cast,
    founder: Founder<'p>,
    names: Asker<'p>,
    buyer: Buyer<'p>,
    ann: Program,
    bob: Program,
    /// The number of the next new person.
    next: u32,
}

impl<'p> Chain<'p> {
    /// Waits until the decision point has a tree as new as this, and says
    /// again which box is in which: a new run of it knows of none.
    fn has(&mut self, p: &Process<'p, '_>, epoch: u64) {
        let by = By::ms(WAIT_MS);
        while !by.is_over() {
            if self.names.bind(p).is_ok()
                && let Some(session) = &mut self.names.session
            {
                match session.newest(&options(), m::newest::Request { unknown_: u() }) {
                    Ok(newest) if newest.epoch >= epoch => {
                        return places(&mut self.names, self.cast.near, self.cast.far);
                    }
                    Ok(_) => {}
                    // The next look makes a new one, if this one is over.
                    Err(e) if e.rpc().is_some_and(is_over) => self.names.forget(),
                    Err(_) => {}
                }
            }
            sleep_ms(100);
        }
        panic!("the decision point never has epoch {epoch}");
    }

    /// Waits for another run of this server, and does something meanwhile.
    fn while_it_starts(&mut self, which: Server, mut meanwhile: impl FnMut(&mut Self)) {
        let mut wait = Wait::new(which);
        while !self.founder.sees_a_new_run_of(&mut wait) {
            meanwhile(self);
        }
    }

    /// Bob gets in, and Ann doesn't. Returns Bob's session.
    fn only_bob(&mut self) -> Open<'p> {
        let bob = match self.buyer.binds(&mut self.bob) {
            Ok((mut session, ..)) => {
                assert!(session.looks().is_ok(), "bob's new session is no good");
                session
            }
            Err(e) => panic!("bob: {e}"),
        };
        assert_eq!(self.buyer.binds(&mut self.ann).err(), Some(NO));
        bob
    }

    /// The tree changes, which takes the authorization service, the key service
    /// and the storage server. Then the decision point answers from the new one.
    fn goes_on(&mut self, p: &Process<'p, '_>) {
        let epoch = self.founder.change(self.next);
        self.next += 1;
        self.has(p, epoch);
        self.only_bob();
    }

    /// Waits for the end of the decision point's run.
    fn sees_the_decision_points_end(&mut self, p: &Process<'p, '_>) {
        let call_ms = core::mem::replace(&mut self.names.call_ms, ENDED_MS);
        let by = By::ms(WAIT_MS);
        while self.names.bind(p).is_ok() {
            assert!(!by.is_over(), "the decision point doesn't end");
            let options = CallOptions::new(until_ms(ENDED_MS).deadline());
            let newest = m::newest::Request { unknown_: u() };
            let session = self.names.session.as_mut();
            let is_gone = |e: &idl_rt::error::RpcError<'_>| is_over(e);
            if session.is_some_and(|s| {
                s.newest(&options, newest)
                    .is_err_and(|e| e.rpc().is_some_and(is_gone))
            }) {
                break;
            }
            sleep_ms(200);
        }
        self.names.forget();
        self.names.call_ms = call_ms;
    }
}

/// Whether an error says that the session's server has ended.
fn is_over(e: &idl_rt::error::RpcError<'_>) -> bool {
    use idl_rt::error::RpcError as E;
    matches!(
        e,
        E::SessionEnded(_) | E::Indeterminate(_) | E::DeadlinePassed(_) | E::NoSuchObject(_)
    )
}

/// The node's count in milliseconds, which began with the boot.
fn uptime(p: &Process<'_, '_>) -> u64 {
    p.caller.timing.nanoseconds(now()) / 1_000_000
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let mut founder = Founder::new(p);
    let realm = founder.realm();
    let cast = Cast::of(&realm.id);
    let names = Asker::new(p, ("names", &["follow", "place"]));
    let mut buyer = Buyer::new(p, cast.thing, cast.program);
    p.ready();
    let ann = buyer.who(Some(cast.ann), 1);
    let bob = buyer.who(Some(cast.bob), 2);
    let next = if realm.again { SECOND_BOOT } else { TAKE + 1 };
    let mut all = Chain {
        cast,
        founder,
        names,
        buyer,
        ann,
        bob,
        next,
    };
    all.has(p, realm.epoch);
    if realm.again {
        second(p, &mut all, realm.epoch);
    } else {
        first(p, &mut all);
        if p.text("part") != "short" {
            each_starts_again(p, &mut all);
        }
    }
    let epoch = all.founder.realm().epoch;
    if p.text("part") == "short" {
        // The machine ends at this line.
        say!(p, "{LAST_EPOCH}{epoch}");
        stay();
    }
    say!(p, "all of it was as it should be");
    stay()
}

/// Both boots of a disk say this of the same epoch.
const LAST_EPOCH: &str = "the first boot's last epoch is ";

/// The realm is the one of the first boot, and what was taken away stays away.
fn second<'p>(p: &Process<'p, '_>, all: &mut Chain<'p>, epoch: u64) {
    say!(p, "{LAST_EPOCH}{epoch}");
    all.only_bob();
    let ms = uptime(p);
    say!(
        p,
        "the first answers came by {ms} ms after the boot's start"
    );
    say!(p, "bob's right is still there, and ann's is still gone");
    all.goes_on(p);
    say!(p, "the realm took another change, and the answers go on");
}

fn first<'p>(p: &Process<'p, '_>, all: &mut Chain<'p>) {
    assert_eq!(all.buyer.binds(&mut all.ann).err(), Some(NO));
    let ms = uptime(p);
    say!(p, "the first answer came {ms} ms after the boot's start");
    assert_eq!(all.buyer.binds(&mut all.bob).err(), Some(NO));
    say!(p, "before the grants nobody gets in");

    let began = now();
    let epoch = all.founder.change(GIVE);
    let made = since(began);
    all.has(p, epoch);
    let there = since(began);
    let Ok((mut ann, ..)) = all.buyer.binds(&mut all.ann) else {
        panic!("ann has a right and gets no session");
    };
    let ms = since(began);
    say!(
        p,
        "a grant counts after {ms} ms: the set {made}, the tree {there}"
    );
    let Ok((mut bob, ..)) = all.buyer.binds(&mut all.bob) else {
        panic!("bob has a right and gets no session");
    };
    assert!(ann.looks().is_ok() && bob.looks().is_ok());
    say!(p, "ann and bob have a session each, by the real tree");

    let began = now();
    let epoch = all.founder.change(TAKE);
    let made = since(began);
    let by = By::ms(WAIT_MS);
    let why = loop {
        match ann.looks() {
            Ok(_) => assert!(!by.is_over(), "ann's session doesn't end"),
            Err(why) => break why,
        }
        sleep_ms(50);
    };
    let ms = since(began);
    assert_eq!(why, SessionEnd::REVOKED);
    say!(
        p,
        "ann's right is taken away, and her session ends after {ms} ms: the set {made}"
    );
    assert!(bob.looks().is_ok(), "bob's session ended with ann's");
    all.has(p, epoch);
    all.only_bob();
    say!(p, "bob's session goes on, and ann gets no other");
}

/// Each of the servers that an answer needs, one after the other. **The runner
/// starts them again** when it sees the lines.
fn each_starts_again<'p>(p: &Process<'p, '_>, all: &mut Chain<'p>) {
    // The manager has to ask about this one again, since the decision point ends.
    let mut old = all.only_bob();
    say!(p, "the decision point may start again");
    all.sees_the_decision_points_end(p);
    all.goes_on(p);
    say!(p, "a new run of the decision point answers from the tree");
    // The old one has ended by now if the manager asked before the new run had
    // heard where the boxes are, so it can't say what a session outlives.
    let mut bob = all.only_bob();

    // The runner starts it once this was said twice since its end. The first
    // may be about a bind from before that.
    say!(p, "the authorization service may stop");
    let mut times = 0;
    all.while_it_starts(Server::AUTHZ, |all| {
        all.only_bob();
        times += 1;
        say!(p, "nobody misses the authorization service yet ({times})");
    });
    all.goes_on(p);
    say!(p, "a new run of the authorization service has the tree");

    say!(p, "the key service may start again");
    all.while_it_starts(Server::KEYS, |_| {});
    all.goes_on(p);
    say!(p, "a new run of the key service signs the tree");

    say!(p, "the storage server may start again");
    all.while_it_starts(Server::KEYS, |_| {});
    all.while_it_starts(Server::AUTHZ, |_| {});
    all.goes_on(p);
    say!(p, "a new run of the storage server has the tree");

    assert!(bob.looks().is_ok(), "bob's session is over");
    say!(p, "bob's session outlived all three");
    // It isn't used before this: a use would ask in the manager's place.
    match old.looks() {
        Ok(_) => say!(p, "his session from before all of them goes on"),
        Err(SessionEnd::REVOKED) => say!(p, "his session from before all of them ended"),
        Err(why) => panic!("bob's old session: {why:?}"),
    }
}
