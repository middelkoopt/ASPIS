// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of one manager against a second, plain reading of the rules
//! ([`Reader`]). It follows no calls and keeps no tags. It knows the town, and
//! what the policy decision point said yes to, and says for each session
//! whether it must live, must be over, or may be either while nobody answers.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, and `ENFORCE_SEED` is the first
//! one's seed.

mod common;

use std::{cell::RefCell, collections::BTreeSet, rc::Rc};

use aspis_authzen::TreeKey;
use aspis_call::{authorize::GoesOn, session::Object};
use aspis_enforce::{
    Away,
    limits::{AGAIN, FOR_OTHERS, LONGEST_PAUSE, SECOND},
    principal,
};
use aspis_object_id::{Class, ObjectId};
use common::{
    ANN, Ask, BOB, CARL, Desk, EDITOR, FRIENDS, Got, HZ, Mood, NEXT_TOKEN_KEY, OWNERS_ONLY, SHELL,
    STAFF, THIS_NODE, TOKEN_KEY, Thing, Town, directory, file, id, path, person,
};
use idl_rt::rpc::v1::types::SessionEnd;

/// A small generator (xorshift64*).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// A file's owner, mostly one who does nothing else.
fn owner(r: &mut Random) -> u64 {
    match r.below(10) {
        0..=2 => r.one(&PEOPLE),
        3 => THIS_NODE,
        _ => r.one(&OWNERS_ONLY),
    }
}

/// How many seconds a call takes at most, and how long the manager then waits.
const SLOWEST: u64 = 3;
const PAUSE: u64 = FOR_OTHERS * SLOWEST * HZ;

const FILES: u64 = 6;
const DIRECTORIES: u64 = 4;
const PEOPLE: [u64; 3] = [ANN, BOB, CARL];
const PROGRAMS: [u64; 2] = [SHELL, EDITOR];

/// How often each kind of thing was seen, so that no rule goes untested.
#[derive(Debug, Default)]
struct Seen {
    bound: u32,
    refused: u32,
    hidden: u32,
    not_now: u32,
    renewed: u32,
    not_renewed: u32,
    /// Calls that went on, on a session for which nothing had changed, and on
    /// one that was asked about again meanwhile.
    calls: u32,
    kept: u32,
    waits: u32,
    /// Sessions that ended, by the reason that the reader has for it.
    own_revoked: u32,
    program_gone: u32,
    /// Such records that came back.
    came_back: u32,
    /// Answers that somebody got to a bind and that were nothing to the
    /// others: too much to do, with a wait that a manager would choose too.
    busy_once: u32,
    path_revoked: u32,
    branch_revoked: u32,
    denied: u32,
    named_kept: u32,
    named_denied: u32,
    key_gone: u32,
    tokens_ended: u32,
    unconfirmed: u32,
    unanswered: u32,
    moved: u32,
    expired: u32,
    made: u32,
    restarts: u32,
    /// Sessions that ended because nobody could read an answer, and managers
    /// that began anew.
    wronged: u32,
    managers: u32,
}

/// A session, as the reader knows it.
#[derive(Clone)]
struct Held {
    got: Got,
    ask: Ask,
    who: ObjectId,
    writes: bool,
    /// Which sessions have the same tokens.
    login: u64,
    ends: u64,
    /// The epoch of the last yes, and what it rested on. A session that a
    /// method made has none until it was used.
    yes: Option<(u64, BTreeSet<TreeKey>)>,
    /// Whom an attribute named in that question.
    owner: Option<ObjectId>,
    /// The epoch at which it was made.
    made: u64,
    /// Since when nobody has answered for it, though something changed.
    open_since: Option<u64>,
    /// It was to end at a tree that the manager has heard of. A later tree
    /// doesn't save it, though the server may not have been told yet.
    doomed: Option<Why>,
    /// A question may have been about it to which nobody can read the answer.
    /// That is no.
    wronged: bool,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { ask, yes, .. } = self;
        write!(
            f,
            "session {} of {:?} with {} on {:?}, login {}, writes {}, made {}, ends {}, yes {:?}, open {:?}",
            self.got.number,
            ask.person,
            ask.program,
            &ask.object.octets()[22..24],
            self.login,
            self.writes,
            self.made,
            self.ends / HZ,
            yes.as_ref().map(|(e, p)| (
                e,
                p.iter()
                    .map(|p| (p.0[0], p.0[7], p.0[8], p.0[24]))
                    .collect::<Vec<_>>()
            )),
            self.open_since.map(|t| t / HZ),
        )
    }
}

/// Why a session must be over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Own,
    /// The program's record is gone, without a marker.
    Gone,
    Path,
    Branch,
    No,
    Key,
    Tokens,
}

struct Reader {
    town: Rc<RefCell<Town>>,
    desk: Desk,
    held: Vec<Held>,
    logins: u64,
    /// How many of the answers in the town's log were read.
    read: usize,
    /// The time from which the policy decision point has been well.
    well_since: u64,
    seen: Seen,
    /// Since when there is a tree that the manager heard of, and to which
    /// nobody has answered anything, with the number of answers.
    unheard: Option<(u64, u64)>,
    /// The date has stepped, so that nobody knows when a right ends.
    stepped: bool,
    paths: u64,
    /// How many answers were garbled when it last looked.
    garbled: u64,
}

impl Reader {
    fn now(&self) -> u64 {
        self.town.borrow().now
    }

    /// What the rules say of a session, whatever the manager did.
    fn must_end(&self, held: &Held) -> Option<Why> {
        let town = self.town.borrow();
        if held.ends <= town.now {
            return Some(Why::Tokens);
        }
        if !town.keys.contains(&held.ask.token_key) {
            return Some(Why::Key);
        }
        let node = principal(&person(THIS_NODE));
        let own = [held.who, person(held.ask.program)].map(|id| principal(&id));
        let named = held.owner.map(|id| principal(&id));
        let (since, paths) = match &held.yes {
            Some((epoch, paths)) => (*epoch, paths.clone()),
            None => (held.made, BTreeSet::new()),
        };
        // The policy decision point isn't told of the program.
        if town.records[&own[1]].is_gone {
            return Some(Why::Gone);
        }
        for (epoch, path, above) in &town.events {
            if *epoch <= since {
                continue;
            }
            if own.contains(path) {
                return Some(Why::Own);
            }
            if !paths.contains(path) {
                continue;
            }
            if *above {
                return Some(Why::Branch);
            }
            if named != Some(*path) || *path == node {
                return Some(Why::Path);
            }
        }
        drop(town);
        (held.yes.is_some() && !self.may(held)).then_some(Why::No)
    }

    fn may(&self, held: &Held) -> bool {
        let town = self.town.borrow();
        town.may(&held.who, &held.ask.object, held.writes).is_some()
    }

    /// Whether a right may have ended already, or not yet: the date stepped,
    /// or it ends in this very second, since a date has no smaller part.
    fn is_unsure_when(&self) -> bool {
        let town = self.town.borrow();
        let now = town.seconds();
        let mut ends = town.rights.iter().filter_map(|r| r.until);
        self.stepped || ends.any(|end| (now..now + 2).contains(&(end + 1)))
    }

    /// Whether the manager can know the newest tree.
    fn is_linked(&self) -> bool {
        let town = self.town.borrow();
        town.link.is_some() && town.link == town.asked_on
    }

    /// Reads what the policy decision point answered since the last time. A
    /// question about a session that was to end is wrong whatever the answer.
    fn read_log(&mut self) {
        let told: Vec<_> = {
            let town = self.town.borrow();
            town.told[self.read..].to_vec()
        };
        self.read += told.len();
        for told in told {
            let found = self.held.iter().position(|h| {
                h.who == told.subject && h.ask.object == told.object && h.writes == told.writes
            });
            let Some(i) = found else { continue };
            let why = self.must_end(&self.held[i]);
            assert!(
                !matches!(
                    why,
                    Some(Why::Own | Why::Gone | Why::Path | Why::Branch | Why::Key)
                ),
                "it asked about a session that was to end: {why:?}"
            );
            let held = &mut self.held[i];
            if let Some((since, _)) = &held.yes {
                self.seen.kept += 1;
                let town = self.town.borrow();
                let is_owner = |path| held.owner.is_some_and(|o| principal(&o) == path);
                let mut events = town.events.iter();
                let gone = events.any(|e| e.0 > *since && e.0 <= told.epoch && is_owner(e.1));
                self.seen.named_kept += u32::from(gone);
            }
            held.yes = Some((told.epoch, told.paths));
            held.owner = told.owner;
            held.open_since = None;
        }
    }

    /// Looks at every session that has ended since the last time, and at each
    /// that should have.
    fn check(&mut self) {
        self.read_log();
        let now = self.now();
        let garbled = self.town.borrow().garbled;
        if std::mem::replace(&mut self.garbled, garbled) != garbled {
            for held in &mut self.held {
                held.wronged = true;
            }
        }
        let answered = self.town.borrow().answered;
        self.unheard = self.unheard.filter(|(_, was)| answered == *was);
        for i in (0..self.held.len()).rev() {
            let held = self.held[i].clone();
            if self.desk.is_open(&held.got) {
                if let Some((since, _)) = self.unheard {
                    assert!(now < since + 62 * HZ, "it waits for ever: {held:?}");
                }
                let town = self.town.borrow();
                if town.known == town.epoch {
                    drop(town);
                    let why = self.must_end(&held);
                    self.held[i].doomed = held.doomed.or(why);
                }
                continue;
            }
            let reason = self.desk.why(&held.got).unwrap();
            let why = self.must_end(&held).or(held.doomed).or_else(|| {
                // One that a method made, whose first question got a no.
                let is_first = held.yes.is_none() && reason == SessionEnd::REVOKED;
                (is_first && !self.may(&held)).then_some(Why::No)
            });
            let town = self.town.borrow();
            let named_gone = town
                .things
                .get(&held.ask.object)
                .and_then(|t| t.owner)
                .is_some_and(|o| town.records[&principal(&o)].revoked.is_some());
            let until = town
                .rights
                .iter()
                .any(|r| r.until.is_some_and(|u| u <= town.seconds()));
            let is_moved = town
                .things
                .get(&held.ask.object)
                .is_some_and(|t| t.parent.is_some());
            match why {
                Some(Why::Own) => self.seen.own_revoked += 1,
                Some(Why::Gone) => self.seen.program_gone += 1,
                Some(Why::Path) => self.seen.path_revoked += 1,
                Some(Why::Branch) => self.seen.branch_revoked += 1,
                Some(Why::Key) => self.seen.key_gone += 1,
                Some(Why::Tokens) => self.seen.tokens_ended += 1,
                Some(Why::No) => {
                    self.seen.denied += 1;
                    self.seen.named_denied += u32::from(named_gone);
                    self.seen.expired += u32::from(until);
                    self.seen.moved += u32::from(is_moved);
                }
                None if held.wronged && reason == SessionEnd::REVOKED => self.seen.wronged += 1,
                None => {
                    drop(town);
                    let is_late = held.open_since.is_some_and(|t| now >= t + 60 * HZ);
                    let is_stale = now >= self.confirmed() + self.staleness();
                    let expired = {
                        let town = self.town.borrow();
                        held.yes.is_some() && town.rights.iter().any(|r| r.until.is_some())
                    };
                    assert!(
                        is_late || is_stale || expired,
                        "it ended for no reason at {}, {reason:?}, {held:?}, {:?}, confirmed {}",
                        now / HZ,
                        self.town.borrow().mood,
                        self.confirmed() / HZ
                    );
                    assert_eq!(reason, SessionEnd::EXPIRED, "{held:?}");
                    if is_stale {
                        self.seen.unconfirmed += 1;
                    } else if is_late {
                        self.seen.unanswered += 1;
                    }
                }
            }
            self.held.remove(i);
        }
    }

    fn confirmed(&self) -> u64 {
        self.town.borrow().confirmed
    }

    /// How long a tree stands without that, in counts.
    fn staleness(&self) -> u64 {
        self.town.borrow().staleness * HZ
    }

    /// Whether everybody has had the time to answer.
    fn is_calm(&self) -> bool {
        let now = self.now();
        let town = self.town.borrow();
        town.mood == Mood::Well
            && town.slow == 0
            && !town.garbles
            && self.well_since.saturating_add(PAUSE + HZ) <= now
            && now + 10 * HZ < town.confirmed + town.staleness * HZ
    }

    /// A request on session `i`.
    fn call(&mut self, i: usize) {
        self.check();
        let Some(held) = self.held.get(i).cloned() else {
            return;
        };
        let before = self.town.borrow().told.len();
        let must_end = self.must_end(&held);
        let began = self.now();
        let answer = self.desk.call(&held.got);
        let now = self.now();
        match answer {
            GoesOn::Yes => {
                assert!(held.ends > now);
                assert!(
                    now < self.confirmed() + self.staleness() + HZ,
                    "nobody confirms it"
                );
                // The tree may have been read in this very call.
                self.read_log();
                let held = self.held[i].clone();
                if self.is_linked() {
                    let why = self.must_end(&held);
                    let by_date = self.is_unsure_when() && why == Some(Why::No);
                    assert!(why.is_none() || by_date, "{why:?} {held:?}");
                    assert!(must_end.is_none() || by_date, "{must_end:?} {held:?}");
                }
                assert!(held.yes.is_some(), "it was never asked about");
                let asked = self.town.borrow().told.len() > before;
                self.seen.calls += u32::from(!asked);
                if self.is_linked() {
                    self.held[i].open_since = None;
                }
            }
            GoesOn::NotNow(wait) => {
                assert!(wait > 0 && wait <= LONGEST_PAUSE);
                assert!(!self.is_calm(), "nobody was in the way: {held:?}");
                // Whatever others hear is nothing to a session for which
                // nothing changed.
                let may_wait = held.yes.is_none()
                    || held.open_since.is_some()
                    || self.town.borrow().rights.iter().any(|r| r.until.is_some());
                assert!(may_wait, "nothing changed: {held:?}");
                self.seen.waits += 1;
                if held.yes.is_none() {
                    // Its first use is what has to be answered.
                    self.held[i].open_since.get_or_insert(began);
                }
            }
            GoesOn::Over(_) => {
                let was_made = held.yes.is_none();
                if self.is_calm() && must_end.is_none() && was_made {
                    assert!(!self.may(&held), "{held:?}");
                    self.held.remove(i);
                    return;
                }
                if was_made && must_end.is_none() {
                    self.held.remove(i);
                    return;
                }
                self.check();
            }
        }
        if self.is_calm() && self.is_linked() {
            // Nobody is in doubt.
            let is_over = !self.held.iter().any(|h| h.got == held.got);
            assert_eq!(is_over, answer != GoesOn::Yes);
        }
    }

    fn bind(&mut self, r: &mut Random) {
        let who = r.one(&PEOPLE);
        let writes = r.chance(30);
        let object = file(r.below(FILES + 1));
        let token_key = {
            let town = self.town.borrow();
            let known = town.keys.first().copied();
            if r.chance(5) {
                NEXT_TOKEN_KEY
            } else {
                known.unwrap_or(TOKEN_KEY)
            }
        };
        let ask = Ask {
            grant: 1 + who as u32 % 2,
            program: r.one(&PROGRAMS),
            groups: if writes { None } else { Some(&["read"]) },
            token_key,
            ..Ask::new(who, object)
        };
        // One at a time for each person, file and group, so that the reader
        // knows whose question it was.
        if let Some(i) = self
            .held
            .iter()
            .position(|h| h.who == person(who) && h.ask.object == object && h.writes == writes)
        {
            if self.held[i].got.ends.is_some() && r.chance(50) {
                return self.renew(i, r);
            }
            let held = self.held.remove(i);
            self.desk.close(&held.got);
        }
        let may = |writes| {
            let town = self.town.borrow();
            let good = |id| town.records[&principal(&id)].is_good();
            let known = town.keys.contains(&token_key);
            (
                town.may(&person(who), &object, writes).is_some(),
                good(person(ask.program)),
                known,
            )
        };
        let ((all, program, known), (reads, ..)) = (may(writes), may(false));
        let is_busy = r.chance(5);
        if is_busy {
            let wait = r.one(&[SECOND / 5, AGAIN, 2 * SECOND]);
            self.town.borrow_mut().undecided = Some(Away::Overloaded(wait));
        }
        let got = self.desk.bind(&ask);
        self.town.borrow_mut().undecided = None;
        if is_busy && got.is_err() {
            self.seen.busy_once += 1;
            self.seen.not_now += 1;
            // Whoever has to ask waits as long. Nobody else does.
            let now = self.now();
            self.well_since = match self.well_since {
                u64::MAX => u64::MAX,
                _ => now,
            };
            return self.read_log();
        }
        let calm = self.is_calm();
        match got {
            Ok(got) => {
                assert!(all && program && known, "{ask:?}");
                let town = self.town.borrow();
                assert!(town.mood == Mood::Well && town.has_date && !town.garbles);
                let told = town.told.last().unwrap().clone();
                drop(town);
                self.read = self.town.borrow().told.len();
                self.logins += 1;
                self.held.push(Held {
                    got,
                    ask,
                    who: person(who),
                    writes,
                    login: self.logins,
                    ends: got.ends.unwrap(),
                    yes: Some((told.epoch, told.paths)),
                    owner: told.owner,
                    made: told.epoch,
                    open_since: None,
                    doomed: None,
                    wronged: false,
                });
                self.seen.bound += 1;
            }
            Err(e) if calm && self.town.borrow().has_date => {
                let expected = match (known, program, reads, all) {
                    (false, ..) => "token_rejected 4",
                    (_, false, ..) => "bind_refused",
                    (_, _, false, _) => "no_such_object",
                    (_, _, _, false) => "bind_refused",
                    // Too many of one client's.
                    _ => "resource_limit",
                };
                assert_eq!(e, expected, "{ask:?}");
                self.seen.refused += u32::from(e == "bind_refused");
                self.seen.hidden += u32::from(e == "no_such_object");
            }
            Err(_) => self.seen.not_now += 1,
        }
        self.read_log();
    }

    fn renew(&mut self, i: usize, r: &mut Random) {
        self.check();
        let Some(held) = self.held.get(i).cloned() else {
            return;
        };
        let mut ask = held.ask;
        let is_other = r.chance(20);
        if is_other {
            ask.program = if ask.program == SHELL { EDITOR } else { SHELL };
        }
        let must_end = self.must_end(&held);
        let by_date = self.is_unsure_when() && must_end == Some(Why::No);
        match self.desk.renew(&ask, &held.got) {
            Ok(ends) => {
                assert!(
                    must_end.is_none() || by_date || !self.is_linked(),
                    "{must_end:?}"
                );
                assert!(!is_other);
                self.read_log();
                let now = self.now();
                for h in self.held.iter_mut().filter(|h| h.login == held.login) {
                    h.ends = ends;
                    if h.got != held.got {
                        // It is asked about with the new token.
                        h.open_since.get_or_insert(now);
                    }
                }
                self.seen.renewed += 1;
            }
            Err(e) => {
                let good = self.town.borrow().has_date && !is_other && must_end.is_none();
                assert!(!(self.is_calm() && good), "{e}: {held:?}");
                self.seen.not_renewed += 1;
            }
        }
        self.check();
    }

    /// A method on a session gives one for reading another file.
    fn make(&mut self, r: &mut Random) {
        self.check();
        if self.held.is_empty() {
            return;
        }
        let i = r.below(self.held.len() as u64) as usize;
        let through = self.held[i].clone();
        let object = file(r.below(FILES));
        let taken = |h: &Held| h.who == through.who && h.ask.object == object && !h.writes;
        if self.held.iter().any(taken) || self.held.len() > 40 {
            return;
        }
        if through.yes.is_none() {
            // This is its first use, and what has to be answered.
            self.held[i]
                .open_since
                .get_or_insert(self.town.borrow().now);
        }
        if self.desk.call(&through.got) != GoesOn::Yes {
            return self.check();
        }
        self.read_log();
        let Some(through) = self.held.iter().find(|h| h.got == through.got).cloned() else {
            return;
        };
        // Which may not be the newest one.
        let made = self.town.borrow().known;
        let object_id = Object::Id(object.octets());
        let Some(got) = self.desk.issue(&through.got, object_id) else {
            return;
        };
        self.held.push(Held {
            got,
            ask: Ask {
                object,
                ..through.ask
            },
            writes: false,
            yes: None,
            owner: None,
            made,
            open_since: None,
            doomed: None,
            wronged: false,
            ..through
        });
        self.seen.made += 1;
        if r.chance(70) {
            self.call(self.held.len() - 1);
        }
    }

    /// Something changed for every session.
    fn stir(&mut self) {
        let now = self.now();
        for held in &mut self.held {
            held.open_since.get_or_insert(now);
        }
    }

    fn tree(&mut self, r: &mut Random) {
        self.stir();
        if self.is_linked() {
            let town = self.town.borrow();
            self.unheard.get_or_insert((town.now, town.answered));
        }
        let mut town = self.town.borrow_mut();
        let (paths, back) = (&mut self.paths, &mut self.seen.came_back);
        let is_new_rule = r.chance(5);
        let new_keys = r.chance(8);
        town.tree(|t| {
            for _ in 0..r.below(3) {
                let who = r.one(&PEOPLE);
                let above = r.chance(20);
                match r.below(14) {
                    0 if r.chance(40) => t.revoke(principal(&person(who)), above),
                    1 if r.chance(20) => {
                        t.revoke(principal(&person(r.one(&PROGRAMS))), above);
                    }
                    12 if r.chance(50) => {
                        let id = r.one(&[SHELL, EDITOR, who]);
                        let path = principal(&person(id));
                        if t.records[&path].is_good() {
                            t.remove(path);
                        }
                    }
                    12 => {
                        for id in PROGRAMS.map(|n| principal(&person(n))) {
                            if t.records[&id].is_gone {
                                t.put(id);
                                *back += 1;
                            }
                        }
                    }
                    0 | 1 | 11 => t.revoke(principal(&person(r.one(&OWNERS_ONLY))), above),
                    2 if r.chance(30) => t.revoke(principal(&person(THIS_NODE)), false),
                    2 => t.put(principal(&person(who))),
                    3 | 4 => {
                        let some = t.rights.len() as u64;
                        let right = t.rights[r.below(some) as usize].path;
                        if r.chance(50) {
                            t.revoke(right, above);
                        } else if t.records[&right].is_good() {
                            t.remove(right);
                        }
                    }
                    5 | 6 => {
                        let some = t.members.len() as u64;
                        let member = t.members[r.below(some) as usize].path;
                        if r.chance(50) {
                            t.revoke(member, above);
                        } else if t.records[&member].is_good() {
                            t.remove(member);
                        }
                    }
                    7 => {
                        *paths += 1;
                        t.member(*paths, r.one(&[STAFF, FRIENDS]), who);
                    }
                    _ => {
                        *paths += 1;
                        let to = if r.chance(50) {
                            person(who)
                        } else {
                            id(Class::PRINCIPAL, r.one(&[STAFF, FRIENDS]))
                        };
                        let on = if r.chance(60) {
                            file(r.below(FILES))
                        } else {
                            directory(r.below(DIRECTORIES))
                        };
                        t.right(*paths, to, on, r.chance(50));
                        if r.chance(10) {
                            let until = t.seconds() + 20 + r.below(200);
                            t.rights.last_mut().unwrap().until = Some(until);
                        }
                    }
                }
            }
            if is_new_rule {
                t.rules = t.epoch;
                t.wants_owner = !t.wants_owner;
            }
            if new_keys {
                t.keys = match r.below(3) {
                    0 if t.keys[0] == TOKEN_KEY => vec![NEXT_TOKEN_KEY],
                    0 => vec![TOKEN_KEY],
                    1 => vec![NEXT_TOKEN_KEY, TOKEN_KEY],
                    _ => vec![TOKEN_KEY, NEXT_TOKEN_KEY],
                };
            }
        });
    }

    /// Long enough for tokens to end, or for the tree to become too old.
    fn age(&mut self, r: &mut Random) {
        self.is(Mood::Well);
        self.town.borrow_mut().has_date = true;
        self.town.borrow_mut().confirms = true;
        self.idle(70);
        self.town.borrow_mut().confirms = r.chance(50);
        self.idle(200 + r.below(150));
        for _ in 0..6 {
            self.bind(r);
        }
        self.idle(400);
        self.town.borrow_mut().confirms = true;
    }

    /// Directory `n` goes somewhere, never into one with a higher number.
    fn place(&self, r: &mut Random, n: u64) {
        let parent = r.below(n + 1).checked_sub(1).map(directory);
        self.town.borrow_mut().place(directory(n), parent);
    }

    fn step(&mut self, r: &mut Random) {
        match r.below(100) {
            0..=24 => self.bind(r),
            25..=54 if !self.held.is_empty() => self.call(r.below(self.held.len() as u64) as usize),
            55..=61 => self.make(r),
            62..=73 => {
                if self.town.borrow().mood != Mood::Dead {
                    self.tree(r);
                }
            }
            74..=77 => {
                self.stir();
                self.place(r, r.0 % DIRECTORIES);
            }
            78..=80 => {
                // The server itself gives a file to somebody else.
                self.stir();
                let object = file(r.below(FILES));
                let owner = r.chance(80).then(|| person(owner(r)));
                let mut town = self.town.borrow_mut();
                town.things.get_mut(&object).unwrap().owner = owner;
                town.changed.push_back(object);
            }
            81..=84 => {
                let mood = match r.below(6) {
                    0 => Mood::Says(Away::Overloaded(SECOND / 5)),
                    1 => Mood::Says(Away::Stale(SECOND)),
                    2 => Mood::Says(Away::Gone),
                    3 => Mood::Dead,
                    _ => Mood::Well,
                };
                self.is(mood);
                self.town.borrow_mut().slow = if r.chance(20) {
                    HZ * r.below(SLOWEST + 1)
                } else {
                    0
                };
                if self.town.borrow().slow > 0 {
                    self.well_since = u64::MAX;
                }
            }
            85 => {
                self.town.borrow_mut().restart();
                self.unheard = None;
                self.seen.restarts += 1;
                self.stir();
                for n in 0..DIRECTORIES {
                    if r.chance(95) {
                        self.place(r, n);
                    }
                }
            }
            86 => {
                self.stepped = true;
                let mut town = self.town.borrow_mut();
                town.shift += r.below(100) as i64 - 50;
                town.has_date = r.chance(80);
            }
            87 => {
                let mut town = self.town.borrow_mut();
                town.confirms = r.chance(60);
            }
            88..=90 => {
                self.is(Mood::Well);
                self.town.borrow_mut().has_date = true;
                self.town.borrow_mut().confirms = true;
                self.idle(PAUSE / HZ + 2);
            }
            91 => self.idle(60 + r.below(200)),
            92 => self.age(r),
            93 => {
                self.stir();
                self.town.borrow_mut().garbles = true;
                self.well_since = u64::MAX;
            }
            94 if r.chance(50) => self.begin_anew(),
            _ => self.idle(1 + r.below(20)),
        }
        self.check();
    }

    /// The manager's process ends, and another takes its place. Its clients
    /// have nothing any more, and a proof for the old one is worth nothing.
    fn begin_anew(&mut self) {
        self.check();
        let ask = Ask::new(ANN, file(0));
        let old = self.desk.texts(&ask, None);
        self.held.clear();
        self.town.borrow_mut().link = None;
        self.unheard = None;
        self.desk = Desk::new(&self.town);
        assert!(
            self.desk.bind_with(&ask, Some(&old)).is_err(),
            "a proof came along"
        );
        self.read = self.town.borrow().told.len();
        self.seen.managers += 1;
    }

    fn is(&mut self, mood: Mood) {
        let now = self.now();
        let mut town = self.town.borrow_mut();
        town.garbles = false;
        if mood == Mood::Well && town.mood == Mood::Dead {
            town.link = None;
            self.unheard = None;
        }
        if mood == Mood::Well {
            town.slow = 0;
        }
        self.well_since = match mood {
            Mood::Well if self.well_since == u64::MAX => now,
            Mood::Well => self.well_since,
            _ => u64::MAX,
        };
        town.mood = mood;
    }

    /// Time passes, in short pieces, so that each end is seen when it comes.
    fn idle(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.desk.idle(1);
            self.check();
            if self.is_calm() && self.is_linked() && self.well_since + PAUSE + 4 * HZ <= self.now()
            {
                for i in 0..self.held.len() {
                    let held = &self.held[i];
                    if held.yes.is_some() && !self.is_unsure_when() {
                        assert_eq!(self.must_end(held), None, "an idle manager missed it");
                    }
                    self.held[i].open_since = None;
                }
            }
        }
    }
}

fn run(seed: u64, steps: u32) -> Seen {
    let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let town = Town::new();
    {
        let mut t = town.borrow_mut();
        t.staleness = r.one(&[120, 600, 600, 600, 1_500]);
        for n in 0..DIRECTORIES {
            let parent = r.below(n + 1).checked_sub(1).map(directory);
            t.place(directory(n), parent);
        }
        for n in 0..FILES {
            let thing = Thing {
                owner: r.chance(80).then(|| person(owner(&mut r))),
                parent: r.chance(50).then(|| directory(r.below(DIRECTORIES))),
            };
            t.things.insert(file(n), thing);
        }
        for n in 0..6 {
            let who = r.one(&PEOPLE);
            t.right(1_000 + n, person(who), file(n), r.chance(50));
            t.member(1_100 + n, r.one(&[STAFF, FRIENDS]), who);
        }
        let staff = id(Class::PRINCIPAL, STAFF);
        t.right(1_200, staff, directory(0), true);
        assert!(!t.records.contains_key(&path(1_201)));
    }
    let desk = Desk::new(&town);
    let mut reader = Reader {
        town,
        desk,
        held: Vec::new(),
        logins: 0,
        read: 0,
        well_since: 0,
        seen: Seen::default(),
        unheard: None,
        garbled: 0,
        stepped: false,
        paths: 2_000,
    };
    for _ in 0..steps {
        reader.step(&mut r);
    }
    // All go, and nothing stays behind.
    for held in std::mem::take(&mut reader.held) {
        reader.desk.close(&held.got);
    }
    assert_eq!(reader.desk.guard.sizes()[..3], [0; 3]);
    reader.seen
}

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

#[test]
fn a_manager_keeps_the_rules() {
    let runs = 60 * number("KSCHED_RUNS_SCALE", 1);
    let first = number("ENFORCE_SEED", 1);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    // Each thread takes the next seed that none has. A failure ends the test.
    let next = AtomicU64::new(first);
    let work = || {
        let mut seen = Vec::new();
        loop {
            let seed = next.fetch_add(1, Relaxed);
            if seed >= first + runs {
                return seen;
            }
            let one = std::panic::catch_unwind(|| run(seed, 150));
            seen.push(one.unwrap_or_else(|_| panic!("ENFORCE_SEED={seed}")));
        }
    };
    let seen: Vec<Seen> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        let done = threads.into_iter().flat_map(|t| t.join().unwrap());
        done.collect()
    });
    assert_eq!(seen.len() as u64, runs);
    let mut all = Seen::default();
    for seen in seen {
        macro_rules! add {
            ($($f:ident)*) => { $(all.$f += seen.$f;)* };
        }
        add!(bound refused hidden not_now renewed not_renewed calls kept waits own_revoked
            program_gone came_back busy_once
            path_revoked branch_revoked denied named_kept named_denied key_gone tokens_ended
            unconfirmed unanswered moved expired made restarts wronged managers);
    }
    println!("{all:#?}");
    macro_rules! at_least {
        ($($f:ident $n:literal)*) => { $(assert!(all.$f >= $n, "{} {}", stringify!($f), all.$f);)* };
    }
    // About half of what the runs from seed 1 do.
    at_least!(bound 180 refused 90 hidden 300 not_now 300 renewed 10 not_renewed 10 calls 400
        kept 100 waits 100 own_revoked 11 path_revoked 5 branch_revoked 1 denied 15 named_kept 1
        named_denied 3 key_gone 14 tokens_ended 60 unconfirmed 20 unanswered 8 moved 10 expired 1
        made 70 restarts 24 wronged 5 managers 16 program_gone 7 came_back 3 busy_once 70);
}
