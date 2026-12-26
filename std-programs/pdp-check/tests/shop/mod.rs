// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager with its check (`aspis-enforce`, C39a) on the model of the kernel,
//! a server of boxes and what is in them, and a client that shows real tokens;
//! and the people of its realm.

#![allow(dead_code)] // Each test file uses its own part of it.

use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    rc::Rc,
};

use crate::common::shared::realm::realm_record;
use crate::common::{self, *};
use crate::site::*;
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
use aspis_pdp::serve::Trees;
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
    Hash, Key, Path,
    key::TokenSlot,
    record::{Entry, TokenKey, encode},
};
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

pub const S: u64 = 1_000;
/// 2026-12-25T12:00:00Z, at the count 0.
pub const NOON: u64 = 1_798_200_000;
/// The domain that [`realm_record`] has.
pub const DOMAIN: &str = "example.org";
/// How long a person's token holds, in seconds: as long as one may.
pub const LIFE: u64 = 600;

pub const ANN: u64 = 1;
pub const BOB: u64 = 2;
/// The program that they use.
pub const SHELL: u64 = 50;

/// The thing that sessions are bound to. It is in [`NEAR`], and that is in
/// [`FAR`].
pub const THING: u64 = 30;
pub const NEAR: u64 = 20;
pub const FAR: u64 = 21;
/// Another box, which nobody has a right on.
pub const ELSEWHERE: u64 = 22;

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Where a manager is: its realm's domain, and the date at the count 0.
#[derive(Clone, Copy)]
pub struct Where {
    pub domain: &'static str,
    pub from: u64,
}

impl Where {
    pub fn date(&self, count: u64) -> u64 {
        self.from + count / S
    }
}

const HERE: Where = Where {
    domain: DOMAIN,
    from: NOON,
};

// ---- The realm --------------------------------------------------------------

pub fn token_key(octets: &[u8]) -> (Path, Vec<u8>) {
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
pub fn people() -> Realm {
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
pub fn looks(realm: &mut Realm) -> Hash {
    realm.template(
        &["aspis.catalog/1/discover", LOOK],
        "resource in ?resource",
        "true",
        None,
    )
}

// ---- The manager ------------------------------------------------------------

/// What the manager has: each thing, the box that it is in, and whose it is, if
/// it is somebody's.
#[derive(Default)]
pub struct Store {
    pub things: BTreeMap<ObjectId, ObjectId>,
    pub owners: BTreeMap<ObjectId, ObjectId>,
    pub changed: VecDeque<ObjectId>,
    /// How often somebody looked.
    pub looked: usize,
}

pub type Shared = Rc<RefCell<Store>>;

pub struct Thing(ObjectId, [Parent<'static>; 1], Option<ObjectId>);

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

pub struct Own(Shared);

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
pub struct Dated {
    pub k: Thread,
    pub drawn: u8,
    pub at: Where,
}

impl TheNode for Dated {
    fn now(&self) -> u64 {
        self.k.now()
    }

    fn date(&mut self) -> Option<Now> {
        Now::new(self.at.date(self.k.now()), 1)
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.drawn += 1;
        Some([self.drawn; 16])
    }
}

pub struct Desk(Shared);

pub type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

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

pub static SERVING: [Served; 1] = [Served {
    meta: &shelf::META,
    highest_minor: shelf::MINOR,
}];

pub const LIMITS: Limits = Limits {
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
pub const PAGES: usize = BODY_LEN.div_ceil(4_096);

pub type Guard = Enforcer<Dated, client::Client<'static, Thread>, Own>;
pub type Serving = Server<'static, Thread, Guard, 1, 3, 210, 1, 16, 16>;

/// A server with its own check, and one client's process.
pub struct Shop {
    pub k: Thread,
    pub store: Shared,
    pub server: Rc<RefCell<Serving>>,
    pub client: Buyer,
    at: Where,
}

pub struct Buyer {
    pub caller: Caller<'static, Thread>,
    pub grant: CSlot,
    pub slots: u64,
}

pub fn process(node: &aspis_session::testing::Node) -> (Thread, &'static Space) {
    let k = node.process();
    let space = Box::leak(Box::new(Space::new(&mut k.many_slots())));
    (k, space)
}

impl Shop {
    /// The manager is the process with the grant 1 on the policy decision
    /// point, and holds the thing in this box.
    pub fn new(site: &Site, within: u64) -> Self {
        Self::of(site, within, HERE)
    }

    /// The same in a realm of another name, whose date is another.
    pub fn of<R: Trees>(site: &Site<R>, within: u64, at: Where) -> Self {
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
            at,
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
            at,
        };
        shop.mint(site);
        shop
    }

    /// The client's grant, as whoever spawned both has it minted.
    fn mint<R: Trees>(&mut self, site: &Site<R>) {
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
    pub fn put_into(&self, within: u64) {
        let mut store = self.store.borrow_mut();
        store.things.insert(object(THING), object(within));
        store.changed.push_back(object(THING));
    }

    /// The manager has nothing to do for so many seconds, but for its check.
    pub fn idle(&self, seconds: u64) {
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

    pub fn counts(&self) -> Counts {
        let mut server = self.server.borrow_mut();
        server.split().0.authorizer().counts()
    }

    pub fn who(&self, person: Option<u64>) -> Program {
        let mut signer = Signer::committed(self.at.domain).unwrap();
        signer.count_from(self.client.slots << 32);
        let person = person.map(common::person);
        let now = self.at.date(self.k.now());
        Program::new(signer, common::person(SHELL), person, now, LIFE).unwrap()
    }

    pub fn binder(&mut self) -> TokenBinder<'static, Thread> {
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
    pub fn bind(&mut self, who: Option<u64>) -> Result<Open, NotShown> {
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
    pub fn binds(&mut self, who: u64) -> Result<Open, &'static str> {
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

pub fn wanted<'a>(groups: &'a [Str<'a>]) -> Want<'a> {
    Want {
        object: Some(object(THING).octets()),
        groups: Some(groups),
        ..Want::all(&shelf::META, "client")
    }
}

/// A session of the client's.
pub struct Open {
    pub to: shelf::Client<Session<'static, Thread>>,
    pub binder: TokenBinder<'static, Thread>,
    pub lasts: Lasts,
}

/// What a request on a session gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Got {
    Seen,
    /// It may come again.
    Later,
    Over(SessionEnd),
}

impl Open {
    pub fn once(&mut self) -> (Got, u64) {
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
    pub fn looks(&mut self, k: &Thread) -> Got {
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
pub fn placed<R: Trees>(site: &Site<R>, boxes: &[(u64, Option<u64>)]) -> Client {
    let mut names = site.client(0);
    fill(&mut names, boxes);
    names
}

pub fn fill(names: &mut Client, boxes: &[(u64, Option<u64>)]) {
    let options = CallOptions::new(Until::Never.deadline());
    let begin = m::begin_again::Request { unknown_: u() };
    names.pdp().begin_again(&options, begin).unwrap();
    for (directory, parent) in boxes {
        moves(names, *directory, *parent);
    }
    let done = m::done::Request { unknown_: u() };
    names.pdp().done(&options, done).unwrap();
}

pub fn moves(names: &mut Client, directory: u64, parent: Option<u64>) {
    let place = m::place::Request {
        directory: object(directory).octets(),
        kind: Str::from(BOX),
        parent: parent.map(|id| object(id).octets()),
        unknown_: u(),
    };
    let options = CallOptions::new(Until::Never.deadline());
    names.pdp().place(&options, place).unwrap();
}

pub const PLACES: [(u64, Option<u64>); 3] = [(FAR, None), (NEAR, Some(FAR)), (ELSEWHERE, None)];

pub const REVOKED: Got = Got::Over(SessionEnd::REVOKED);
