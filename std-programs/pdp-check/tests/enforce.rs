// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager's check (`aspis-enforce`, C39a) joined with the real policy
//! decision point, on the model of the kernel: a server of boxes and what is
//! in them, with a client that shows real tokens. The policy that holds tokens
//! to their scopes is the one that ships.
//!
//! What a session's life looks like in every other way is tested in
//! `crates/enforce`, against a stand-in for the policy decision point.

mod common;
mod site;

use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    time::Instant,
};

use aspis_authzen::{Attributes, Entity as Parent, Resource};
use aspis_call::{
    MAX_INLINE,
    authorize::Objects,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{self, Pulled},
};
use aspis_enforce::{Bounds, Config, Counts, Enforcer, Node as TheNode, Things, client};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    pdp::v1::methods as m,
};
use aspis_object_id::ObjectId;
use aspis_policy::shipped::TOKEN_CEILING;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Buffer, Caller, Kernel as _, Long, LongParts, Parts, Server, Session, Space, TokenBinder, Turn,
    Until, Want,
    shown::{self, BODY_LEN, Lasts, NotShown},
    testing::Thread,
};
use aspis_test_tree::tokens::{Program, Signer, discoverable};
use aspis_token::Now;
use aspis_tree::{
    Hash, Key, Path, Prefix,
    key::TokenSlot,
    record::{Entry, PrincipalKind, PrincipalState, TokenKey, encode},
};
use common::*;
use idl_fixtures::org::example::shelf::v1::{
    self as shelf,
    errors::Error,
    methods::{look, shake},
    types::Place as Shown,
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    error::{ErrorKind, RpcError},
    rpc::v1::types::SessionEnd,
    view::{Bytes, Str, Unknown},
};
use shared::realm::realm_record;
use site::*;

const S: u64 = 1_000;
/// 2026-12-25T12:00:00Z, at the count 0.
const NOON: u64 = 1_798_200_000;
/// The domain that [`realm_record`] has.
const DOMAIN: &str = "example.org";
/// How long a person's token holds, in seconds: as long as one may.
const LIFE: u64 = 600;

const ANN: u64 = 1;
const BOB: u64 = 2;
/// The program that they use.
const SHELL: u64 = 50;

/// The thing that sessions are bound to. It is in [`NEAR`], and that is in
/// [`FAR`].
const THING: u64 = 30;
const NEAR: u64 = 20;
const FAR: u64 = 21;
/// Another box, which nobody has a right on.
const ELSEWHERE: u64 = 22;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn date(count: u64) -> u64 {
    NOON + count / S
}

// ---- The realm --------------------------------------------------------------

fn token_key(octets: &[u8]) -> (Path, Vec<u8>) {
    let record = Entry::TokenKey(TokenKey {
        slot: 1,
        key: Bytes::Borrowed(octets),
        unknown_: u(),
    });
    let path = Key::TokenKey(TokenSlot::new(1).unwrap()).path();
    (path, encode(&record).unwrap())
}

/// Ann and Bob, the program, the schema and the ceiling for tokens. Nobody may
/// do anything yet.
fn people() -> Realm {
    let mut realm = Realm::new(&[]);
    for (n, text) in [shared::committed(), shared::fixtures()]
        .concat()
        .iter()
        .enumerate()
    {
        realm.tree.put(fragment(n, &discoverable(text)));
    }
    let key = Signer::committed(DOMAIN).unwrap().provider_key();
    realm
        .tree
        .put(realm_record(object(1)))
        .put(token_key(&key))
        .put(active(person(SHELL), &[]))
        .put(policy(TOKEN_CEILING.name, &TOKEN_CEILING.text(&group(9))));
    realm
}

/// The right to look at something, and to be told that it is there, on it or
/// on whatever it is in.
fn looks(realm: &mut Realm) -> Hash {
    realm.template(
        &["aspis.catalog/1/discover", LOOK],
        "resource in ?resource",
        "true",
        None,
    )
}

/// A realm in which Ann has that right on this object, and the grant's place.
fn with_a_right_on(on: u64) -> (Flat, Path) {
    let mut realm = people();
    let looks = looks(&mut realm);
    let at = realm.grant_on(object(on), Place(1, 1, 0, 0), person(ANN), looks, 0, None);
    (realm.tree, at)
}

/// The server has this tree next.
fn comes(site: &Site, copied: &Rc<RefCell<Copied>>, tree: &Flat, epoch: u64) {
    copied.borrow_mut().coming = Some((tree.clone(), epoch));
    site.settle();
}

fn revoked(tree: &mut Flat, prefix: Prefix, epoch: u64) {
    tree.revoke(prefix);
    tree.markers.insert(prefix, epoch);
}

// ---- The manager ------------------------------------------------------------

/// What the manager has: each thing, the box that it is in, and whose it is, if
/// it is somebody's.
#[derive(Default)]
struct Store {
    things: BTreeMap<ObjectId, ObjectId>,
    owners: BTreeMap<ObjectId, ObjectId>,
    changed: VecDeque<ObjectId>,
    /// How often somebody looked.
    looked: usize,
}

type Shared = Rc<RefCell<Store>>;

struct Thing(ObjectId, [Parent<'static>; 1], Option<ObjectId>);

impl Resource for Thing {
    fn kind(&self) -> &str {
        ITEM
    }

    fn id(&self) -> ObjectId {
        self.0
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        if let Some(id) = self.2 {
            let kind = "aspis.principal";
            w.entity("owner", Parent { kind, id });
        }
    }

    fn parents(&self) -> &[Parent<'_>] {
        &self.1
    }
}

struct Own(Shared);

impl Things for Own {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        let store = self.0.borrow();
        let Some(id) = store.things.get(object).copied() else {
            return false;
        };
        let owner = store.owners.get(object).copied();
        drop(store);
        see(&Thing(*object, [Parent { kind: BOX, id }], owner));
        true
    }

    fn changed(&mut self) -> Option<ObjectId> {
        self.0.borrow_mut().changed.pop_front()
    }
}

/// The node, whose date goes on with its count.
struct Dated {
    k: Thread,
    drawn: u8,
}

impl TheNode for Dated {
    fn now(&self) -> u64 {
        self.k.now()
    }

    fn date(&mut self) -> Option<Now> {
        Now::new(date(self.k.now()), 1)
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.drawn += 1;
        Some([self.drawn; 16])
    }
}

struct Desk(Shared);

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

impl shelf::Server for Desk {
    type Cap = CSlot;

    fn look<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: look::Request<'a>,
    ) -> Answer<'a, look::Reply<'a>> {
        self.0.borrow_mut().looked += 1;
        Ok(look::Reply {
            result: Shown {
                row: 3,
                note: None,
                unknown_: u(),
            },
            unknown_: u(),
        })
    }

    fn shake<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: shake::Request<'a>,
    ) -> Answer<'a, shake::Reply<'a>> {
        panic!("nobody may");
    }
}

impl Objects for Desk {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let id = object?;
        let store = self.0.borrow();
        store.things.get(&ObjectId::from_octets(*id))?;
        Some(Object::Id(*id))
    }
}

impl streams::Source for Desk {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        panic!("there is no stream");
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Desk {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        shelf::dispatch(self, req, resp);
    }
}

static SERVING: [Served; 1] = [Served {
    meta: &shelf::META,
    highest_minor: shelf::MINOR,
}];

const LIMITS: Limits = Limits {
    slots: 300,
    runtime_slots: 16,
    grants: 1,
    issued: 1,
    badges: Bound { floor: 2, max: 70 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const PAGES: usize = BODY_LEN.div_ceil(4_096);

type Guard = Enforcer<Dated, client::Client<'static, Thread>, Own>;
type Serving = Server<'static, Thread, Guard, 1, 3, 210, 1, 16, 16>;

/// A server with its own check, and one client's process.
struct Shop {
    k: Thread,
    store: Shared,
    server: Rc<RefCell<Serving>>,
    client: Buyer,
}

struct Buyer {
    caller: Caller<'static, Thread>,
    grant: CSlot,
    slots: u64,
}

fn process(node: &aspis_session::testing::Node) -> (Thread, &'static Space) {
    let k = node.process();
    let space = Box::leak(Box::new(Space::new(&mut k.many_slots())));
    (k, space)
}

impl Shop {
    /// The manager is the process with the grant 1 on the policy decision
    /// point, and holds the thing in this box.
    fn new(site: &Site, within: u64) -> Self {
        let manager = site.large_manager(0);
        let to_pdp = client::Client::new(manager.caller(), manager.grant(), manager.long());
        let caller = manager.caller();
        let k = caller.kernel.clone();
        let store = Shared::default();
        let things = BTreeMap::from([(object(THING), object(within))]);
        store.borrow_mut().things = things;
        let config = Config {
            timing: T,
            node: person(60),
            trusted: Vec::new(),
            bounds: Bounds::DEFAULT,
        };
        let node = Dated {
            k: k.clone(),
            drawn: 0,
        };
        let guard = Enforcer::new(config, node, to_pdp, Own(store.clone())).unwrap();

        let (endpoint, reply) = (k.slot(3), k.slot(4));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let long = LongParts {
            copier: k.copier(PAGES as u64 + 1),
            room: Vec::leak(vec![0; BODY_LEN]),
            buffers: &mut [],
            loans: &mut [],
            shares: Table {
                total: 0,
                floor: 0,
                max: 0,
            },
        };
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 1,
            served: &SERVING,
            long: Some(long),
        };
        let server = Serving::start(parts, &caller, guard).unwrap();
        let server = Rc::new(RefCell::new(server));
        let turns = (server.clone(), RefCell::new(Desk(store.clone())));
        site.node.serve(&k, endpoint, move || {
            let mut server = turns.0.borrow_mut();
            let desk = &mut *turns.1.borrow_mut();
            while server.turn(desk, &mut [0; MAX_INLINE]) == Turn::Message {}
        });
        let (of_client, space) = process(&site.node);
        let caller = Caller {
            kernel: of_client,
            space,
            prefix: || Some(*b"client01"),
            timing: T,
        };
        let mut shop = Self {
            client: Buyer {
                grant: caller.kernel.slot(1),
                caller,
                slots: 10,
            },
            k,
            store,
            server,
        };
        shop.mint(site);
        shop
    }

    /// The client's grant, as whoever spawned both has it minted.
    fn mint(&mut self, site: &Site) {
        let caller = &self.client.caller;
        let at = caller.space.alloc().unwrap();
        {
            let mut server = self.server.borrow_mut();
            let (core, port) = server.split();
            let minter = core.issue_minter(port).unwrap().cap;
            site.node
                .give((&self.k, minter), (&caller.kernel, at), Rights(15), 0);
        }
        let mut to = grants::Client {
            channel: Session::<_>::new(caller, at, grants::MINOR),
        };
        let never = CallOptions::new(Until::Never.deadline());
        let mint = minting::mint::Request {
            number: 1,
            object: None,
            role: None,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = to.mint(&never, mint).unwrap();
        let grant = got.caps.take(got.reply.grant).unwrap();
        let allow = minting::allow::Request {
            number: 1,
            allows: grants::types::Allowed {
                interface: shelf::ID,
                major: shelf::MAJOR,
                groups: None,
                unknown_: u(),
            },
            unknown_: u(),
        };
        to.allow(&never, allow).unwrap();
        caller.kernel.move_to(grant, self.client.grant).unwrap();
        caller.space.free(grant);
    }

    /// The thing is in another box.
    fn put_into(&self, within: u64) {
        let mut store = self.store.borrow_mut();
        store.things.insert(object(THING), object(within));
        store.changed.push_back(object(THING));
    }

    /// The manager has nothing to do for so many seconds, but for its check.
    fn idle(&self, seconds: u64) {
        let end = self.k.now() + seconds * S;
        for _ in 0..100_000 {
            let due = self
                .server
                .borrow_mut()
                .tend(&mut Desk(self.store.clone()))
                .unwrap_or(end)
                .min(end);
            let now = self.k.now();
            if now >= end {
                return;
            }
            // At least a millisecond: a call costs nothing here.
            self.k.node().pass(due.saturating_sub(now).max(1));
        }
        panic!("it never has nothing to do");
    }

    fn counts(&self) -> Counts {
        let mut server = self.server.borrow_mut();
        server.split().0.authorizer().counts()
    }

    fn who(&self, person: Option<u64>) -> Program {
        let mut signer = Signer::committed(DOMAIN).unwrap();
        signer.count_from(self.client.slots << 32);
        let person = person.map(common::person);
        let now = date(self.k.now());
        Program::new(signer, common::person(SHELL), person, now, LIFE).unwrap()
    }

    fn binder(&mut self) -> TokenBinder<'static, Thread> {
        let c = &mut self.client;
        c.slots += 1;
        let k = &c.caller.kernel;
        let at = k.slot(c.slots);
        k.memory(at, PAGES);
        let window = k.map(at, 0, PAGES as u64, true).unwrap();
        let long = Long {
            copier: k.copier(PAGES as u64 + 1),
            answer: &mut [],
            out: Some(Buffer::new(k, c.caller.space, at, window).unwrap()),
        };
        TokenBinder::new(&c.caller, c.grant, long)
    }

    /// Binds the thing for this person, once.
    fn bind(&mut self, who: Option<u64>) -> Result<Open, NotShown> {
        let mut binder = self.binder();
        let mut by = self.who(who);
        let groups = [Str::from("read")];
        let until = Until::At(self.k.now() + 20 * S);
        let shown::Bound { session, lasts } = binder.bind(&wanted(&groups), &mut by, until)?;
        Ok(Open {
            to: shelf::Client { channel: session },
            binder,
            lasts: lasts.unwrap(),
        })
    }

    /// Binds it, coming again as long as it is told to.
    fn binds(&mut self, who: u64) -> Result<Open, &'static str> {
        for _ in 0..20 {
            match self.bind(Some(who)) {
                Ok(open) => return Ok(open),
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) => self.k.node().pass(ns.div_ceil(1_000_000)),
                Err(NotShown::Call { error, .. }) => return Err(error),
                Err(other) => panic!("{other:?}"),
            }
        }
        panic!("it is never the time");
    }
}

fn wanted<'a>(groups: &'a [Str<'a>]) -> Want<'a> {
    Want {
        object: Some(object(THING).octets()),
        groups: Some(groups),
        ..Want::all(&shelf::META, "client")
    }
}

/// A session of the client's.
struct Open {
    to: shelf::Client<Session<'static, Thread>>,
    binder: TokenBinder<'static, Thread>,
    lasts: Lasts,
}

/// What a request on a session gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Got {
    Seen,
    /// It may come again.
    Later,
    Over(SessionEnd),
}

impl Open {
    fn once(&mut self) -> (Got, u64) {
        self.to.channel.set_auto_retries(0);
        let options = CallOptions::new(Until::Never.deadline());
        match self.to.look(&options, look::Request { unknown_: u() }) {
            Ok(place) => {
                assert_eq!(place.result.row, 3);
                (Got::Seen, 0)
            }
            Err(e) => {
                let wait = e.raw.as_ref().and_then(|raw| raw.retry_after);
                match &e.kind {
                    ErrorKind::Rpc(RpcError::SessionEnded(d)) => (Got::Over(d.reason), 0),
                    ErrorKind::Rpc(RpcError::Overloaded(_)) => (Got::Later, wait.unwrap()),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// Looks, and comes again as long as it is told to.
    fn looks(&mut self, k: &Thread) -> Got {
        for _ in 0..200 {
            match self.once() {
                (Got::Later, wait) => k.node().pass(wait.div_ceil(1_000_000)),
                (got, _) => return got,
            }
        }
        panic!("it is never the time");
    }
}

/// The name service's part: it says which box is in which.
fn placed(site: &Site, boxes: &[(u64, Option<u64>)]) -> Client {
    let mut names = site.client(0);
    fill(&mut names, boxes);
    names
}

fn fill(names: &mut Client, boxes: &[(u64, Option<u64>)]) {
    let options = CallOptions::new(Until::Never.deadline());
    let begin = m::begin_again::Request { unknown_: u() };
    names.pdp().begin_again(&options, begin).unwrap();
    for (directory, parent) in boxes {
        moves(names, *directory, *parent);
    }
    let done = m::done::Request { unknown_: u() };
    names.pdp().done(&options, done).unwrap();
}

fn moves(names: &mut Client, directory: u64, parent: Option<u64>) {
    let place = m::place::Request {
        directory: object(directory).octets(),
        kind: Str::from(BOX),
        parent: parent.map(|id| object(id).octets()),
        unknown_: u(),
    };
    let options = CallOptions::new(Until::Never.deadline());
    names.pdp().place(&options, place).unwrap();
}

const BOXES: [(u64, Option<u64>); 3] = [(FAR, None), (NEAR, Some(FAR)), (ELSEWHERE, None)];

const REVOKED: Got = Got::Over(SessionEnd::REVOKED);

// ---- The tests --------------------------------------------------------------

/// A right on a box two levels up is enough, for whom it is and for nobody
/// else. A program that shows nobody's token gets nothing, whatever it is
/// given, since the policy that ships holds it to scopes that it has not.
#[test]
fn a_right_on_a_box_above() {
    let (mut tree, _) = with_a_right_on(FAR);
    let everything = text("permit", "principal == aspis::principal::\"SHELL\"");
    let shell = person(SHELL).to_string();
    tree.put(policy("the-shell", &everything.replace("SHELL", &shell)));
    let (site, _) = ready(tree, 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.binds(BOB).err(), Some("no_such_object"));
    assert!(matches!(
        shop.bind(None),
        Err(NotShown::Call {
            error: "no_such_object",
            ..
        })
    ));
    assert_eq!(shop.store.borrow().looked, 1);
}

/// A box moves to where Ann has no right, and back. The session is asked about
/// each time, and nothing is given in between.
#[test]
fn a_box_moves() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree, 7);
    let mut names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    // The same parent under another one: still below.
    moves(&mut names, NEAR, None);
    moves(&mut names, NEAR, Some(FAR));
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().kept, 1);
    moves(&mut names, NEAR, Some(ELSEWHERE));
    let mut late = shop.binds(ANN).err();
    assert_eq!(late.take(), Some("no_such_object"));
    assert_eq!(ann.looks(&shop.k), REVOKED);
    // It is no longer there to come back to.
    moves(&mut names, NEAR, Some(FAR));
    assert_eq!(shop.store.borrow().looked, 2);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    // The thing itself moves, which the manager knows.
    shop.put_into(FAR);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    shop.put_into(ELSEWHERE);
    assert_eq!(ann.looks(&shop.k), REVOKED);
}

/// The policy decision point starts again, and knows no box until the name
/// service has said where they are. Until then nobody gets in. A session that
/// was open goes on if nobody was asked about it before that. Asked sooner, it
/// ends (`the_policy_decision_point_starts_again` in `crates/enforce`).
#[test]
fn a_new_run_knows_no_box() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree.clone(), 7);
    let names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    site.die();
    drop(names);
    let (site, _) = again(&site, tree, 7);
    assert_eq!(shop.binds(ANN).err(), Some("no_such_object"));
    let mut names = site.client(0);
    fill(&mut names, &BOXES);
    let mut again = shop.binds(ANN).unwrap();
    assert_eq!(again.looks(&shop.k), Got::Seen);
    // Nobody used the first one meanwhile.
    assert_eq!(ann.looks(&shop.k), Got::Seen);
}

/// A new tree ends the sessions that rest on what it revokes, and no others.
/// One that only changes something is asked about.
#[test]
fn a_new_tree_ends_the_right_sessions() {
    let mut realm = people();
    let looks = looks(&mut realm);
    let anns = realm.grant_on(object(FAR), Place(1, 1, 0, 0), person(ANN), looks, 0, None);
    realm.grant_on(object(FAR), Place(1, 2, 0, 0), person(BOB), looks, 0, None);
    let mut tree = realm.tree;
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    let mut bob = shop.binds(BOB).unwrap();
    // Somebody else is new. Nobody is asked about.
    let asked = shop.counts().batches;
    tree.put(active(person(70), &[]));
    comes(&site, &copied, &tree, 8);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().batches, asked);
    // Bob is in another group.
    tree.put(active(person(BOB), &[group(1)]));
    comes(&site, &copied, &tree, 9);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!((shop.counts().batches, shop.counts().kept), (asked + 1, 1));
    // Ann's right is revoked, and the idle manager ends her session by itself.
    revoked(&mut tree, Prefix::whole(&anns), 10);
    comes(&site, &copied, &tree, 10);
    shop.idle(2);
    assert_eq!(shop.counts().revoked, 1);
    // The session is gone, so nobody is there to say why.
    assert!(matches!(ann.once().0, Got::Over(_)));
    assert_eq!(bob.looks(&shop.k), Got::Seen);
    assert_eq!(shop.binds(ANN).err(), Some("no_such_object"));
    // The realm has another key for tokens.
    tree.records
        .remove(&Key::TokenKey(TokenSlot::new(1).unwrap()).path());
    comes(&site, &copied, &tree, 11);
    assert_eq!(bob.looks(&shop.k), REVOKED);
    assert_eq!(shop.binds(BOB).err(), Some("token_rejected"));
}

/// The owner of the thing is suspended, and later active again. Nobody else's
/// session ends, whoever else has a right gets in, and the owner has nothing
/// while it lasts (ADR 0085, rules 8 and 13). Removed, he closes nothing to
/// the others either.
#[test]
fn an_owner_is_suspended() {
    let mut realm = people();
    let looks = looks(&mut realm);
    for (n, who) in [(1, ANN), (2, BOB)] {
        realm.grant_on(object(FAR), Place(1, n, 0, 0), person(who), looks, 0, None);
    }
    let bob_is = |state| principal(person(BOB), PrincipalKind::PERSON, state, &[]);
    let mut tree = realm.tree;
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let owner = (object(THING), person(BOB));
    shop.store.borrow_mut().owners = BTreeMap::from([owner]);
    let mut ann = shop.binds(ANN).unwrap();
    let mut bob = shop.binds(BOB).unwrap();
    assert_eq!(bob.looks(&shop.k), Got::Seen);

    tree.put(bob_is(PrincipalState::SUSPENDED));
    comes(&site, &copied, &tree, 8);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(bob.looks(&shop.k), REVOKED);
    let counts = shop.counts();
    assert_eq!((counts.kept, counts.denied, counts.revoked), (1, 1, 0));
    assert_eq!(shop.binds(BOB).err(), Some("no_such_object"));
    let mut late = shop.binds(ANN).unwrap();
    assert_eq!(late.looks(&shop.k), Got::Seen);

    tree.put(bob_is(PrincipalState::ACTIVE));
    comes(&site, &copied, &tree, 9);
    let mut bob = shop.binds(BOB).unwrap();
    for session in [&mut ann, &mut late, &mut bob] {
        assert_eq!(session.looks(&shop.k), Got::Seen);
    }
    assert_eq!((shop.counts().kept, shop.counts().denied), (3, 1));

    revoked(&mut tree, Prefix::whole(&path(person(BOB))), 10);
    comes(&site, &copied, &tree, 10);
    for session in [&mut ann, &mut late] {
        assert_eq!(session.looks(&shop.k), Got::Seen);
    }
    assert_eq!(bob.looks(&shop.k), REVOKED);
    let counts = shop.counts();
    assert_eq!((counts.kept, counts.denied, counts.revoked), (5, 1, 1));
}

/// A policy changes, and all of 64 sessions have to be asked about again. That
/// is one call about all of their paths and one question for each, which the
/// idle manager asks one after another. How long it takes here is for people to
/// read: the model of the kernel is most of it.
#[test]
#[expect(clippy::print_stderr, reason = "a measurement")]
fn many_sessions_are_asked_about_again() {
    const MANY: usize = 64;
    let (mut tree, _) = with_a_right_on(FAR);
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let began = Instant::now();
    let mut all: Vec<_> = (0..MANY).map(|_| shop.binds(ANN).unwrap()).collect();
    let bound = began.elapsed();
    let before = shop.counts();
    tree.put(policy("another", &text("forbid", "1 == 2")));
    comes(&site, &copied, &tree, 8);
    let began = Instant::now();
    shop.idle(5);
    let took = began.elapsed();
    let after = shop.counts();
    assert_eq!(after.kept - before.kept, MANY as u64);
    assert_eq!(after.batches - before.batches, MANY as u64);
    assert_eq!(after.looks - before.looks, 1);
    eprintln!("{MANY} binds took {bound:?}, and asking again about all {took:?}");
    for ann in &mut all {
        assert_eq!(ann.once().0, Got::Seen);
    }
    assert_eq!(shop.counts().batches, after.batches);
}

/// Nobody new gets in without the policy decision point. Who is in goes on
/// until the tree is no longer confirmed.
#[test]
fn a_dead_policy_decision_point() {
    let (tree, _) = with_a_right_on(FAR);
    let (site, _) = ready(tree, 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    site.die();
    let died = shop.k.now();
    let bind = shop.bind(Some(ANN)).err();
    assert!(
        matches!(bind, Some(NotShown::Call { error, .. }) if error == "overloaded"),
        "{bind:?}"
    );
    let mut last = died;
    let end = loop {
        match ann.once() {
            (Got::Seen, _) => last = shop.k.now(),
            (Got::Later, _) => {}
            (Got::Over(why), _) => break why,
        }
        shop.idle(5);
        assert!(shop.k.now() < died + 700 * S, "it never ends");
    };
    // The idle manager may have ended it before she looked again. Then her
    // capability is gone, and nobody is there to say why. The manager knows.
    assert!(
        [SessionEnd::EXPIRED, SessionEnd::UNKNOWN].contains(&end),
        "{end:?}"
    );
    let counts = shop.counts();
    assert_eq!((counts.late, counts.revoked, counts.denied), (1, 0, 0));
    // Its tokens hold for 600 s, and so does a tree without a word.
    let went_on = (last - died) / S;
    assert!((500..=600).contains(&went_on), "{went_on} s");
}

/// A renewal with new tokens, over the real thing.
#[test]
fn a_session_is_renewed() {
    let (mut tree, _) = with_a_right_on(FAR);
    let (site, copied) = ready(tree.clone(), 7);
    let _names = placed(&site, &BOXES);
    let mut shop = Shop::new(&site, NEAR);
    let mut ann = shop.binds(ANN).unwrap();
    let first = ann.lasts;
    // The tree is confirmed by a new epoch now and then.
    for epoch in 8..11 {
        shop.idle(100);
        tree.put(active(person(70 + epoch), &[]));
        comes(&site, &copied, &tree, epoch);
        assert_eq!(ann.looks(&shop.k), Got::Seen);
    }
    let groups = [Str::from("read")];
    let mut by = shop.who(Some(ANN));
    let renewed = ann
        .binder
        .renew(&wanted(&groups), first.number, &mut by, Until::Never)
        .unwrap();
    assert!(renewed.number == first.number && renewed.ends > first.ends + 250 * S);
    for epoch in 11..14 {
        shop.idle(130);
        tree.put(active(person(70 + epoch), &[]));
        comes(&site, &copied, &tree, epoch);
    }
    assert!(shop.k.now() > first.ends);
    assert_eq!(ann.looks(&shop.k), Got::Seen);
    assert_eq!(shop.counts().renewed, 1);
    shop.idle(1_000);
    assert!(matches!(ann.looks(&shop.k), Got::Over(_)));
}
