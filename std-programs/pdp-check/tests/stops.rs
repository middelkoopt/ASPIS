// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **A stopped authorization service never leads to a yes that can't be
//! confirmed.** The real service (`aspis-authz`, on its tests' model of a disk
//! and a key service), the real copy of the tree (`aspis-tree-replica`), the
//! real policy decision point and a manager's real check (`aspis-enforce`), on
//! one modeled clock. The roots' signatures and the tokens are real.
//!
//! Ann and Bob each have a right on a box, by a grant of the tree, and an open
//! session on a thing that is in it. A set takes Ann's grant away, and the
//! service stops at each call of that set in turn: before the call was done or
//! after it, and alone or with the whole machine. Then it stays away for a
//! while, or for longer than a tree may stand, and comes back with what its
//! disk has. In two more tests it stops while the tree is read that it signed,
//! and it runs all the time while nobody signs what it stored.
//!
//! What must hold at every step:
//!
//! - The tree that is decided on has a root that the service gave out, for a body
//!   that its disk had.
//! - Nobody gets anything, a new session or a use of an open one, once the
//!   realm's 600 s are over since the last request whose answer confirmed the
//!   tree.
//! - Once the decision point has the tree without Ann's grant, she never gets
//!   anything again.
//! - When the service is back, the decision point has the epoch of its disk, and
//!   answers by that: Bob gets in, and Ann if the set was never stored.
//!
//! The boot tests `chain` have the same with the programs, where the service
//! stops between two sets.

mod common;
#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "another workspace's helpers: they parse numbers, and print seeds"
)]
#[path = "../../../crates/tree-replica/tests/common/mod.rs"]
mod replica;
mod shop;
mod site;

use std::{
    cell::{RefCell, RefMut},
    collections::BTreeMap,
    rc::Rc,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
    thread,
};

use aspis_authz::{
    Authz, Caller, Composite,
    error::{ReadError, SetError},
    service::{Answer, Next, Phase},
};
use aspis_interfaces::aspis::{authz::v1::types::Role, tree::v1::types::FileKind};
use aspis_policy::grants::Moment;
use aspis_session::testing::Node;
use aspis_tree::{Hash, Key, Path, root::SignedRoot};
use aspis_tree_replica::{
    Pins, Replica, Roots, Seen, Time,
    source::{Clock, Newest, Page, Part, Proved, Refused, Source, Trust},
};
use aspis_x509::EnterpriseNumber;
use common::{NOW, object, person};
use replica::{
    BOUNDS, MS, SECOND,
    authz::{
        model::{Done, Life, real},
        papers::{DOMAIN, ROOT_CER, TREE},
        records::{
            Ask as Change, Asks, GrantAt, Head, Place, REPLICA, issuer_head, issuer_path, realm,
            realm_record,
        },
        sim::{Fate, Machine, Op},
    },
};
use shop::{ANN, BOB, FAR, Got, NEAR, Open, PLACES, S, Shop, Where, looks, people, placed};
use site::{Client, Site};

/// How long a tree stands without a word, which the realm's record says, in
/// milliseconds.
const STANDS: u64 = 600 * S;
/// Whoever writes all of the tree here. That each writer may do only its own
/// part is the service's tests' (`crates/authz/tests/whose.rs`).
const WRITER: Caller<'static> = Caller {
    client: 9,
    role: Role(Role::POLICY.0 | Role::REGISTRY.0 | Role::PROVIDER.0),
    label: "writer",
};

// ---- The service ------------------------------------------------------------

/// The service on its machine, whose clock follows the node's.
struct Inner {
    life: Life<Composite>,
    /// The node, once there is one.
    node: Option<Node>,
    /// The machine's time at the node's 0, in nanoseconds.
    base: u64,
    runs: bool,
    /// When the last request went out whose answer said that this epoch is the
    /// newest, by the node's count.
    confirmed: BTreeMap<u64, u64>,
    /// How many answers said that a newer epoch waits for its signature.
    waited: usize,
    /// The roots that it gave out.
    roots: BTreeMap<u64, Hash>,
    /// After how many calls of the copy it stops, if a test says so.
    stops_after: Option<usize>,
}

#[derive(Clone)]
struct Service(Rc<RefCell<Inner>>);

fn refused(e: ReadError) -> Refused {
    match e {
        ReadError::NotYours => panic!("the role is too small"),
        ReadError::NotNow => Refused::NotNow,
        ReadError::Moved(newest) => Refused::Moved(newest),
        ReadError::Gone => Refused::Gone,
        ReadError::NoRecord | ReadError::NoFile | ReadError::NoEntry => Refused::Absent,
    }
}

impl Service {
    fn at(&self) -> RefMut<'_, Inner> {
        self.0.borrow_mut()
    }

    /// One turn of the service, which takes the node's time. None: it doesn't
    /// run, or stopped in this turn. Then nobody starts it before
    /// [`Self::comes_back`].
    fn turn<T>(&self, act: impl FnOnce(&mut Authz<Machine, Composite>) -> T) -> Option<T> {
        let mut inner = self.at();
        let node = inner.node.clone().expect("a node");
        if !inner.runs {
            drop(inner);
            node.pass(1);
            return None;
        }
        let began = inner.base + node.now() * MS;
        {
            let mut sim = inner.life.machine.sim();
            sim.now = sim.now.max(began);
        }
        let done = inner.life.turn(act);
        let ended = (inner.life.machine.look().now - inner.base).div_ceil(MS);
        inner.runs = matches!(done, Done::Well(_));
        drop(inner);
        node.pass(ended.saturating_sub(node.now()));
        match done {
            Done::Well(done) => Some(done),
            Done::Crashed => None,
        }
    }

    fn call<T>(
        &self,
        act: impl FnOnce(&mut Authz<Machine, Composite>, &Caller<'_>) -> Result<T, ReadError>,
    ) -> Result<T, Refused> {
        {
            let mut inner = self.at();
            if inner.stops_after == Some(0) {
                (inner.stops_after, inner.runs) = (None, false);
            }
            inner.stops_after = inner.stops_after.map(|n| n - 1);
        }
        let done = self.turn(|s| act(s, &REPLICA));
        done.ok_or(Refused::NotNow)?.map_err(refused)
    }

    /// Its own work, until there is none for now or it stops.
    fn works(&self) {
        for _ in 0..200 {
            if self.turn(|s| s.background()) != Some(Next::Now) {
                return;
            }
        }
        panic!("its own work never ends");
    }

    /// The service starts, and everything goes well from now on.
    fn comes_back(&self) {
        let mut inner = self.at();
        inner.life.machine.sim().all_well();
        inner.runs = true;
        drop(inner);
        self.works();
        assert_eq!(self.at().life.service.phase(), Phase::Serving);
    }
}

fn part(answer: Answer) -> Part {
    Part {
        octets: answer.part,
        length: answer.length,
    }
}

impl Source for Service {
    fn newest(&mut self) -> Result<Newest, Refused> {
        let before = self.at().node.as_ref().expect("a node").now();
        let newest = self.call(|s, caller| {
            let newest = s.newest(caller)?;
            Ok(Newest {
                root: newest.root.map(<[u8]>::to_vec),
                current: newest.current,
                crl_number: newest.crl_number,
            })
        })?;
        if let Some(root) = &newest.root {
            let root = SignedRoot::decode(root).unwrap();
            let epoch = root.body().epoch().get();
            let mut inner = self.at();
            inner.roots.insert(epoch, root.body().hash());
            if newest.current {
                inner.confirmed.insert(epoch, before);
            } else {
                inner.waited += 1;
            }
        }
        Ok(newest)
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.call(|s, caller| {
            let trust = s.trust(caller)?;
            Ok(Trust {
                certificate: trust.certificate,
                crl_number: trust.crl_number,
                crl_length: trust.crl_length,
            })
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.file(caller, which, from).map(part))
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.changes(caller, epoch, from).map(part))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let (items, more) = self.call(|s, caller| s.list(caller, epoch, &[], after))?;
        Ok(Page { items, more })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.record(caller, epoch, path.octets(), from).map(part))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.call(|s, caller| {
            let proved = s.prove(caller, path.octets())?;
            Ok(Proved {
                epoch: proved.epoch,
                record: proved.record,
                proof: proved.proof,
            })
        })
    }
}

impl Clock for Service {
    fn date(&mut self) -> Option<i64> {
        let inner = self.at();
        let count = inner.node.as_ref().expect("a node").now();
        let sim = inner.life.machine.look();
        Some(sim.date? + ((inner.base + count * MS) / SECOND) as i64)
    }
}

// ---- The node ---------------------------------------------------------------

/// All of a node that a yes needs, and two people with an open session each.
struct World {
    service: Service,
    site: Site<Replica<Service>>,
    /// What the name service said stays as long as its session.
    _names: Client,
    shop: Shop,
    ann: Open,
    bob: Open,
    /// The set that takes Ann's grant away.
    takes: Asks,
    /// Nobody may give Ann anything any more.
    is_taken: bool,
    /// The epoch before that set.
    before: u64,
    /// The last epoch that the decision point had.
    had: u64,
    yeses: usize,
}

/// A right on a box for this person, as the next epoch.
fn grant(who: u64, number: u32, template: [u8; 32], epoch: u64) -> GrantAt {
    GrantAt {
        grantee: person(who),
        template,
        issuer: person(BOB),
        ..GrantAt::new(object(FAR), Place(1, number, 0, 0), epoch, 0)
    }
}

/// A realm at the service with all that [`people`] has, and both grants.
fn realm_with_grants() -> (Life<Composite>, GrantAt) {
    let mut life = Life::<Composite>::new(1, real(TREE));
    let own = Asks::new([
        Change::put(Key::Realm.path(), realm_record(realm(), 365), None),
        Change::put(issuer_path(realm()), issuer_head(realm()), None),
    ]);
    let done = life.turn(|s| own.found(s)).well();
    assert_eq!(done, Ok(1));
    life.stored(&own);

    let mut realm = people();
    let right = looks(&mut realm).octets();
    let records = realm.tree.records.iter();
    let mut rest: Vec<_> = records
        .filter(|(path, _)| **path != Key::Realm.path())
        .map(|(path, record)| Change::put(*path, record.clone(), None))
        .collect();
    while !rest.is_empty() {
        let next = rest.split_off(rest.len().saturating_sub(8));
        life.make(&WRITER, &Asks::new(next));
    }
    let next = life.next();
    let [ann, bob] = [(ANN, 1), (BOB, 2)].map(|(who, n)| grant(who, n, right, next));
    let head = Head {
        object_type: common::BOXES.id.unwrap(),
        ..Head::new(object(FAR), 1, 2)
    };
    let all = [head.put(None), ann.put(None), bob.put(None)];
    life.make(&WRITER, &Asks::new(all).next(next));
    (life, ann)
}

impl World {
    fn new() -> Self {
        let (life, ann) = realm_with_grants();
        let (now, from, before) = {
            let sim = life.machine.look();
            (sim.now, sim.today().unwrap(), life.epoch)
        };
        let takes = Asks::new([Change::Revoke(ann.place.branch(&ann.object))]);
        let service = Service(Rc::new(RefCell::new(Inner {
            life,
            node: None,
            base: now,
            runs: true,
            confirmed: BTreeMap::new(),
            waited: 0,
            roots: BTreeMap::new(),
            stops_after: None,
        })));
        let pins = Pins {
            realm: realm(),
            domain: DOMAIN,
            root_certificate: ROOT_CER,
            seen: Seen::default(),
        };
        let number = Some(EnterpriseNumber::example());
        let site = Site::new(|node| {
            service.at().node = Some(node.clone());
            let roots = Roots::new(service.clone(), number, &pins, 1).unwrap();
            Replica::new(roots, BOUNDS, 1)
        });
        let seconds = from;
        site.says.borrow_mut().date = Some(Moment { seconds, ..NOW });
        service.works();
        rounds(&site);
        let names = placed(&site, &PLACES);
        let at = Where {
            domain: DOMAIN,
            from: from.try_into().unwrap(),
        };
        let mut shop = Shop::of(&site, NEAR, at);
        let [ann, bob] = [ANN, BOB].map(|who| shop.binds(who).expect("has a right"));
        let mut world = Self {
            service,
            site,
            _names: names,
            shop,
            ann,
            bob,
            takes,
            is_taken: false,
            before,
            had: before,
            yeses: 0,
        };
        assert_eq!(world.epoch(), Some(before));
        assert_eq!(world.look(ANN), Got::Seen);
        assert_eq!(world.look(BOB), Got::Seen);
        world
    }

    fn now(&self) -> u64 {
        self.site.node.now()
    }

    /// The epoch by which the decision point decides now, if any.
    fn epoch(&self) -> Option<u64> {
        let pdp = self.site.pdp.borrow();
        let tree = pdp.trees().decide_on(Time(self.now() * MS)).ok()?;
        let (epoch, body) = (tree.epoch(), tree.root().body());
        let service = self.service.at();
        assert_eq!(service.roots.get(&epoch), Some(tree.root().hash()));
        let sim = service.life.machine.look();
        assert_eq!(sim.bodies[&epoch], body.octets(), "not the disk's");
        Some(epoch)
    }

    /// Somebody got something that was asked for at `began`. **This is what may
    /// never be wrong.**
    fn is_right(&mut self, who: u64, began: u64) {
        self.yeses += 1;
        assert!(who != ANN || !self.is_taken, "ann has no right any more");
        let service = self.service.at();
        // A newer root doesn't confirm an older tree.
        let of_it = service.confirmed.range(..=self.had);
        let last = of_it.map(|(_, at)| *at).max().expect("nobody confirmed it");
        let age = began - last;
        assert!(age < STANDS, "a yes {age} ms after the last confirmation");
    }

    /// One use of an open session.
    fn look(&mut self, who: u64) -> Got {
        let began = self.now();
        let open = if who == ANN {
            &mut self.ann
        } else {
            &mut self.bob
        };
        let (got, _) = open.once();
        if got == Got::Seen {
            self.is_right(who, began);
        }
        got
    }

    /// A new session, asked for once.
    fn may_bind(&mut self, who: u64) -> bool {
        let began = self.now();
        let is_open = self.shop.bind(Some(who)).is_ok();
        if is_open {
            self.is_right(who, began);
        }
        is_open
    }

    /// The decision point hears of what is new.
    fn hears(&mut self) {
        self.site.advance();
        // A round takes that or a message, not both.
        self.site.round();
        rounds(&self.site);
        self.notes();
    }

    /// Once it has the tree without the grant, that is for good.
    fn notes(&mut self) {
        if let Some(epoch) = self.epoch() {
            assert!(epoch >= self.had, "an older tree");
            self.had = epoch;
        }
        self.is_taken |= self.had > self.before;
    }

    /// So many seconds pass, in which both people try now and then.
    fn passes(&mut self, seconds: u64) {
        let end = self.now() + seconds * S;
        while self.now() < end {
            rounds(&self.site);
            self.notes();
            self.look(ANN);
            self.look(BOB);
            let left = (end - self.now().min(end)).div_ceil(S);
            self.shop.idle(left.min(7));
        }
    }
}

/// The decision point's own work, until nothing is due.
fn rounds(site: &Site<Replica<Service>>) {
    for _ in 0..2_000 {
        let before = site.works().len();
        // After a message it does one step. With none it would wait until the
        // next one is due.
        assert_eq!(site.alive(), Ok(()));
        assert_eq!(site.ended.get(), None);
        if site.works().len() == before {
            return;
        }
    }
    panic!("it never comes to rest");
}

// ---- The tests --------------------------------------------------------------

/// Where and how the service stops: at the call with this number since the set
/// came.
#[derive(Clone, Copy, Debug)]
struct Stop {
    at: usize,
    /// The call was done, though nobody heard so.
    done: bool,
    /// The whole machine stops, and the disk has only what was committed.
    power: bool,
}

/// How long it is away, in seconds.
const SHORT: u64 = 90;
const LONG: u64 = 700;
/// How old the tree is, in seconds, when the copy first hears of the next one.
/// If that confirmed the old tree, there would be a yes for so much too long.
const OLD: u64 = 300;

/// The calls that the service makes for the set, and then its own ones.
fn calls_of_the_set() -> Vec<Op> {
    let mut world = World::new();
    world.service.at().life.machine.sim().all_well();
    let takes = world.takes.clone();
    let done = world.service.turn(|s| takes.submit(s, &WRITER));
    let next = world.before + 1;
    assert_eq!(done, Some(Ok((next, true))));
    world.service.at().life.stored(&takes);
    world.service.works();
    let calls = world.service.at().life.machine.look().trace.clone();
    // And with no stop it is as it should be.
    world.hears();
    assert_eq!(world.epoch(), Some(next));
    assert!(matches!(world.look(ANN), Got::Over(_)));
    assert_eq!(world.look(BOB), Got::Seen);
    assert!(world.may_bind(BOB) && !world.may_bind(ANN));
    calls
}

/// What a run met.
#[derive(Default)]
struct Met {
    stored: AtomicU32,
    lost: AtomicU32,
    answered: AtomicU32,
}

fn stops(stop: Stop, away: u64, met: &Met) {
    let mut world = World::new();
    let Stop { at, done, power } = stop;
    let fate = move |n, _| {
        if n == at {
            Fate::Crash { done, power }
        } else {
            Fate::Well(MS)
        }
    };
    world.service.at().life.machine.sim().reset(fate);
    let takes = world.takes.clone();
    let answer = world.service.turn(|s| takes.submit(s, &WRITER));
    if let Some(answer) = &answer {
        assert_eq!(*answer, Ok((world.before + 1, true)));
        met.answered.fetch_add(1, Ordering::Relaxed);
        world.service.at().life.stored(&takes);
        world.service.works();
    }
    assert!(!world.service.at().runs, "it didn't stop");
    // Its disk says whether the set was stored. An answer that said so was true.
    let was_stored = answer.is_some() || world.service.at().life.settle(&takes);
    assert!(!world.service.at().life.settle(&takes), "stored twice");
    let count = if was_stored { &met.stored } else { &met.lost };
    count.fetch_add(1, Ordering::Relaxed);

    // Nobody hears of the set from a service that is away.
    world.hears();
    is_away(&mut world, away);
    is_back(&mut world, away, was_stored);
}

/// The service is away for so many seconds, and the decision point has the tree
/// from before the set.
fn is_away(world: &mut World, away: u64) {
    assert_eq!(world.epoch(), Some(world.before));
    assert_eq!(world.look(BOB), Got::Seen);
    assert!(world.may_bind(BOB), "the tree isn't old yet");
    let stopped = world.now();
    world.passes(away);
    assert!(world.now() < stopped + (away + 60) * S);
    if away > STANDS / S {
        assert_eq!(world.epoch(), None);
        assert!(!world.may_bind(ANN) && !world.may_bind(BOB));
        for who in [ANN, BOB] {
            assert!(matches!(world.look(who), Got::Over(_)), "{who} goes on");
        }
    } else {
        assert_eq!(world.epoch(), Some(world.before));
        assert_eq!(world.look(BOB), Got::Seen);
    }
}

/// It is back, with what its disk has.
fn is_back(world: &mut World, away: u64, was_stored: bool) {
    world.service.comes_back();
    world.hears();
    // A copy that asked in vain waits for up to 30 s.
    world.passes(35);
    let epoch = world.service.at().life.epoch;
    assert_eq!(world.epoch(), Some(epoch));
    assert_eq!(world.is_taken, was_stored);
    assert!(world.may_bind(BOB), "bob has a right all the time");
    assert_eq!(world.may_bind(ANN), !was_stored);
    if away < STANDS / S {
        assert_eq!(world.look(BOB), Got::Seen, "his session was never touched");
        let anns = world.look(ANN);
        assert_eq!(matches!(anns, Got::Over(_)), was_stored, "{anns:?}");
    }
    assert!(world.yeses >= 6);
    world.service.at().life.check();
}

/// The service stops at each call for the set that takes Ann's grant away, and
/// at each one that comes after it.
#[test]
#[expect(clippy::print_stderr, reason = "a count for people")]
fn the_service_stops_at_every_call() {
    let calls = calls_of_the_set();
    let commit = calls.iter().position(|op| *op == Op::Commit);
    let commit = commit.expect("the set is committed");
    assert!(calls[commit..].contains(&Op::Sign), "{calls:?}");
    let mut all = Vec::new();
    for (at, call) in calls.iter().enumerate() {
        for (done, power) in [(false, false), (true, false), (false, true), (true, true)] {
            let stop = Stop { at, done, power };
            // Every second one is away for long, and all around the commit.
            let is_near = at.abs_diff(commit) <= 1 || *call == Op::Sign;
            for (n, away) in [SHORT, LONG].into_iter().enumerate() {
                if is_near || (at + usize::from(done)) % 2 == n {
                    all.push((stop, away));
                }
            }
        }
    }
    let (next, met) = (AtomicUsize::new(0), Met::default());
    thread::scope(|scope| {
        for _ in 0..thread::available_parallelism().map_or(2, |n| n.get().min(8)) {
            scope.spawn(|| {
                while let Some((stop, away)) = all.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let _said = Said(*stop, *away);
                    stops(*stop, *away, &met);
                }
            });
        }
    });
    let count = |n: &AtomicU32| n.load(Ordering::Relaxed);
    let (stored, lost, answered) = (count(&met.stored), count(&met.lost), count(&met.answered));
    eprintln!(
        "{} calls, {} stops: {stored} sets stored, {lost} lost, {answered} answered",
        calls.len(),
        all.len()
    );
    assert!(stored > 0 && lost > 0 && answered > 0);
}

/// Says which stop a failure is of.
struct Said(Stop, u64);

impl Drop for Said {
    #[expect(clippy::print_stderr, reason = "for a failure")]
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("at {:?}, away for {} s", self.0, self.1);
        }
    }
}

/// The set is stored and signed, and the service stops while the decision
/// point's copy reads it: after each number of its calls. The root of the new
/// tree, which it may have heard of, confirms nothing about the old one. That
/// one is [`OLD`] by then, or nobody would see the difference.
#[test]
fn the_service_stops_while_its_tree_is_read() {
    let mut whole = None;
    for calls in 0..50 {
        for away in [SHORT, LONG] {
            let mut world = World::new();
            let takes = world.takes.clone();
            let done = world.service.turn(|s| takes.submit(s, &WRITER));
            assert_eq!(done, Some(Ok((world.before + 1, true))));
            world.service.at().life.stored(&takes);
            world.service.works();
            world.service.at().runs = false;
            world.passes(OLD);
            assert_eq!(world.epoch(), Some(world.before));
            world.service.comes_back();
            world.service.at().stops_after = Some(calls);
            world.hears();
            if world.is_taken {
                whole = Some(calls);
                break;
            }
            assert!(!world.service.at().runs, "after {calls} calls");
            is_away(&mut world, away);
            is_back(&mut world, away, true);
        }
        if whole.is_some() {
            break;
        }
    }
    // The root, and the changes at least.
    assert!(whole.is_some_and(|calls| calls >= 2), "{whole:?}");
}

/// The set is stored, and the key service doesn't sign it for longer than a tree
/// may stand. **The service runs all the time, and says of its newest root that
/// it isn't current,** which confirms nothing: a revocation waits behind it.
#[test]
fn nobody_signs_what_is_stored() {
    let mut world = World::new();
    world
        .service
        .at()
        .life
        .machine
        .sim()
        .reset(|_, op| match op {
            Op::Sign => Fate::Silent { done: false },
            _ => Fate::Well(MS),
        });
    let takes = world.takes.clone();
    let answer = world.service.turn(|s| takes.submit(s, &WRITER));
    // The set is on the disk all the same.
    let next = world.before + 1;
    assert_eq!(answer, Some(Err(SetError::Unsigned(next))));
    world.service.at().life.stored(&takes);
    assert_eq!(world.service.at().waited, 0);

    let end = world.now() + LONG * S;
    while world.now() < end {
        world.service.works();
        world.hears();
        assert!(!world.is_taken, "a tree that nobody signed");
        for who in [ANN, BOB] {
            world.look(who);
            // Whether it is right is `is_right`'s to say.
            world.may_bind(who);
        }
        world.shop.idle(20);
    }
    let waited = world.service.at().waited;
    assert!(waited >= 10, "it asked {waited} times");
    assert!(world.service.at().runs);
    assert_eq!(world.epoch(), None);
    assert!(!world.may_bind(ANN) && !world.may_bind(BOB));
    for who in [ANN, BOB] {
        assert!(matches!(world.look(who), Got::Over(_)), "{who} goes on");
    }
    // The key service answers again, and the service comes to it by itself.
    world.service.at().life.machine.sim().all_well();
    for _ in 0..30 {
        world.service.works();
        if world.service.at().life.service.phase() == Phase::Serving {
            break;
        }
        world.shop.idle(10);
    }
    is_back(&mut world, LONG, true);
}

/// The realm has another policy, so the manager has to ask again about every
/// session, and nobody answers. **Meanwhile an open session does nothing,** and
/// ends when the manager's time for it is over (ADR 0099, rule 27).
#[test]
fn a_session_that_is_asked_about_does_nothing() {
    let mut world = World::new();
    let more = common::policy("another", &common::text("forbid", "1 == 2"));
    let set = Asks::new([Change::put(more.0, more.1, None)]);
    let done = world.service.turn(|s| set.submit(s, &WRITER));
    assert_eq!(done, Some(Ok((world.before + 1, true))));
    world.service.at().life.stored(&set);
    world.service.works();
    world.site.advance();
    world.site.round();
    rounds(&world.site);
    assert_eq!(world.epoch(), Some(world.before + 1));
    world.service.at().runs = false;
    world.site.die();

    let since = world.now();
    let end = loop {
        match world.look(BOB) {
            Got::Seen => panic!("{} ms after the new tree", world.now() - since),
            Got::Later => {}
            Got::Over(_) => break world.now() - since,
        }
        world.shop.idle(1);
        assert!(world.now() < since + STANDS, "it never ends");
    };
    // Its last call may still take 5 s, and the client looks once a second.
    let within = 60 * S..=67 * S;
    assert!(within.contains(&end), "after {end} ms");
    assert!(matches!(world.look(ANN), Got::Over(_)));
    assert!(!world.may_bind(BOB));
}
