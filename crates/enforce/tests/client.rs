// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point and the date over sessions, against a server on
//! the fake kernel that says what a test tells it. It has both interfaces, so
//! one grant is enough. A count is a millisecond, and it goes on only when
//! something waits. `std-programs/pdp-check/tests/enforce.rs` has the real one.

use std::{
    cell::{RefCell, RefMut},
    collections::VecDeque,
    rc::Rc,
};

use aspis_authzen::TreeKey;
use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table, Timing},
    loans::Loan,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{self, Pulled},
};
use aspis_enforce::{
    Away, Heard, Newest, Node as _, Pdp, Placer,
    client::{BODY, Client, Clock, REQUEST, ROOM},
    limits::{CALL, CONNECT, SECOND},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    pdp::v1::{
        self as pdp,
        errors::{Error, detail},
        methods::{
            begin_again, done, evaluate, evaluations, fates, newest, place, realm, remove,
            search_action, search_subject, wait_points,
        },
        types::{Fate, Fault as Wrong, TokenKey, Unplaced},
    },
    time::v1::{self as time, errors as untimed, methods as timed, types::State},
};
use aspis_object_id::ObjectId;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Buffer, Caller, Kernel, Long, LongParts, Parts, Server, Session, Space, Until,
    testing::{Fault, Node, Op, Thread},
};
use aspis_time::Date;
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Array, Bytes, Seq, Unknown},
};

const T: Timing = Timing::at(1_000);
const PAGES: usize = 17;
const LONG: usize = ROOM + 256;
const S: u64 = 1_000;

static SERVED: [Served; 2] = [
    Served {
        meta: &pdp::META,
        highest_minor: pdp::MINOR,
    },
    Served {
        meta: &time::META,
        highest_minor: time::MINOR,
    },
];

const LIMITS: Limits = Limits {
    slots: 60,
    runtime_slots: 16,
    grants: 1,
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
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
const SHARES: Table = Table {
    total: 5,
    floor: 1,
    max: 2,
};

type Serving = Server<'static, Thread, Bootstrap, 1, 3, 24, 1, 16, 16>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Why the service gives no answer.
#[derive(Clone, Copy)]
enum No {
    Bad(Wrong),
    Stale,
    Busy(Option<u64>),
    Internal,
}

/// What the service says, until told otherwise.
struct Script {
    /// How long each of the next calls takes, in milliseconds.
    takes: VecDeque<u64>,
    refuses: Option<No>,
    /// `wait_points` gives something else.
    no_eventcount: bool,
    /// The date in seconds, at the count 0. It goes on with the count.
    date: Option<i64>,
    /// What it was asked, in short.
    asked: Vec<String>,
}

struct Desk {
    k: Thread,
    script: Rc<RefCell<Script>>,
    paths: Vec<u8>,
}

const CHANGED: u64 = 3;
const OTHER: u64 = 4;

impl Desk {
    fn begin<'a>(&self, what: impl Into<String>) -> Result<(), Fail<'a, Error<'a>>> {
        let mut script = self.script.borrow_mut();
        script.asked.push(what.into());
        let takes = script.takes.pop_front();
        let no = script.refuses;
        drop(script);
        self.k.node().pass(takes.unwrap_or(0));
        Err(match no {
            None => return Ok(()),
            Some(No::Bad(fault)) => Fail::app(Error::BadRequest(detail::BadRequest {
                fault,
                unknown_: u(),
            })),
            Some(No::Stale) => Fail {
                retry_after: Some(70_000_000),
                ..Fail::rpc(RpcError::TreeTooStale(rpc::TreeTooStale { unknown_: u() }))
            },
            Some(No::Busy(retry_after)) => Fail {
                retry_after,
                ..Fail::rpc(RpcError::Overloaded(rpc::Overloaded { unknown_: u() }))
            },
            Some(No::Internal) => Fail::rpc(RpcError::Internal(rpc::Internal { unknown_: u() })),
        })
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

impl pdp::Server for Desk {
    type Cap = CSlot;

    fn evaluate<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: evaluate::Request<'a>,
    ) -> Answer<'a, evaluate::Reply<'a>> {
        panic!("one question alone");
    }

    /// The text again, and as much more as it says.
    fn evaluations<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: evaluations::Request<'a>,
    ) -> Answer<'a, evaluations::Reply<'a>> {
        self.begin(format!("evaluations {}", req.request.len()))?;
        let more = req.request.trim().parse().unwrap_or(0);
        let answer = format!("{}{}", &*req.request, "x".repeat(more));
        Ok(evaluations::Reply {
            answer: (&*String::leak(answer)).into(),
            unknown_: u(),
        })
    }

    fn search_subject<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: search_subject::Request<'a>,
    ) -> Answer<'a, search_subject::Reply<'a>> {
        panic!("a search");
    }

    fn search_action<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: search_action::Request<'a>,
    ) -> Answer<'a, search_action::Reply<'a>> {
        panic!("a search");
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: wait_points::Request<'a>,
    ) -> Answer<'a, wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        self.begin("wait_points")?;
        // Leaked, since a reply borrows it: a few octets for each test.
        let which = if self.script.borrow().no_eventcount {
            OTHER
        } else {
            CHANGED
        };
        let changed = Box::leak(Box::new(self.k.slot(which)));
        Ok(wait_points::Reply {
            changed: CapArg::Share(changed),
            unknown_: u(),
        })
    }

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: newest::Request<'a>,
    ) -> Answer<'a, newest::Reply<'a>> {
        self.begin("newest")?;
        Ok(newest::Reply {
            epoch: 7,
            root: Array(Seq::from(&[9; 32][..])),
            age: 12,
            staleness: 600,
            moves: 3,
            unknown_: u(),
        })
    }

    /// Each path's last octet is its fate.
    fn fates<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: fates::Request<'a>,
    ) -> Answer<'a, fates::Reply<'a>> {
        self.begin(format!("fates {} {}", req.since, req.paths.len()))?;
        self.paths = req
            .paths
            .iter()
            .map(|p| p.0.iter().last().unwrap())
            .collect();
        let fates: Vec<Fate> = self.paths.iter().map(|p| Fate(*p)).collect();
        Ok(fates::Reply {
            epoch: 7,
            rules: true,
            fates: Seq::from(&*Vec::leak(fates)),
            unknown_: u(),
        })
    }

    fn realm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: realm::Request<'a>,
    ) -> Answer<'a, realm::Reply<'a>> {
        self.begin("realm")?;
        let keys = [1, 2, 3, 4].map(|slot| TokenKey {
            slot,
            key: Bytes::from(&*Vec::leak(vec![slot; 2_350])),
            unknown_: u(),
        });
        Ok(realm::Reply {
            epoch: 7,
            domain: "realm.test".into(),
            keys: Seq::from(&Box::leak(Box::new(keys))[..]),
            unknown_: u(),
        })
    }

    fn begin_again<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: begin_again::Request<'a>,
    ) -> Answer<'a, begin_again::Reply<'a>> {
        self.begin("begin_again")?;
        Ok(begin_again::Reply { unknown_: u() })
    }

    fn place<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: place::Request<'a>,
    ) -> Answer<'a, place::Reply<'a>> {
        let [directory, ..] = req.directory;
        let parent = req.parent.map(|[first, ..]| first);
        self.begin(format!("place {directory} {} {parent:?}", &*req.kind))?;
        if parent == Some(directory) {
            return Err(Fail::app(Error::NotPlaced(detail::NotPlaced {
                why: Unplaced::CIRCLE,
                unknown_: u(),
            })));
        }
        Ok(place::Reply { unknown_: u() })
    }

    fn remove<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: remove::Request<'a>,
    ) -> Answer<'a, remove::Reply<'a>> {
        self.begin(format!("remove {}", req.directory[0]))?;
        Ok(remove::Reply { unknown_: u() })
    }

    fn done<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: done::Request<'a>,
    ) -> Answer<'a, done::Reply<'a>> {
        self.begin("done")?;
        Ok(done::Reply { unknown_: u() })
    }
}

impl time::Server for Desk {
    type Cap = CSlot;

    fn now<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: timed::now::Request<'a>,
    ) -> Result<timed::now::Reply<'a>, Fail<'a, untimed::Error<'a>>> {
        let mut script = self.script.borrow_mut();
        script.asked.push("now".into());
        let takes = script.takes.pop_front();
        let date = script.date;
        drop(script);
        self.k.node().pass(takes.unwrap_or(0));
        let Some(date) = date else {
            return Err(Fail::app(untimed::Error::NoTime(untimed::detail::NoTime {
                state: State::UNSET,
                unknown_: u(),
            })));
        };
        let passed = self.k.now() * 1_000_000;
        let time = Date::new(date, 0).unwrap().plus(passed).unwrap();
        Ok(timed::now::Reply {
            time: time.into(),
            uncertainty: 1_200_000_000,
            hops: 0,
            unknown_: u(),
        })
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: timed::status::Request<'a>,
    ) -> Result<timed::status::Reply<'a>, Fail<'a, untimed::Error<'a>>> {
        panic!("its status");
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: timed::wait_points::Request<'a>,
    ) -> Result<timed::wait_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, untimed::Error<'a>>>
    {
        panic!("nobody waits for a date");
    }
}

struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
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
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        which: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if which == 0 {
            pdp::dispatch(self, req, resp);
        } else {
            time::dispatch(self, req, resp);
        }
    }
}

// ---- The processes ----------------------------------------------------------

struct Process {
    k: Thread,
    space: &'static Space,
}

impl Process {
    fn new(node: &Node) -> Self {
        let k = node.process();
        let space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Self { k, space }
    }

    fn caller(&self, prefix: aspis_session::ids::Prefix) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix,
            timing: T,
        }
    }

    fn buffer(&self, slot: u64) -> Buffer<'static, Thread> {
        let at = self.k.slot(slot);
        self.k.memory(at, PAGES);
        let window = self.k.map(at, 0, PAGES as u64, true).unwrap();
        Buffer::new(&self.k, self.space, at, window).unwrap()
    }
}

const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
/// The client's grant, and the memory of its long requests.
const GRANT: u64 = 9;
const BUFFER: u64 = 10;

type New = fn(Caller<'static, Thread>, CSlot, Long<'static, Thread>) -> Client<'static, Thread>;

struct World {
    node: Node,
    root: Process,
    client: Process,
    run: RefCell<Thread>,
    runs: RefCell<u16>,
    script: Rc<RefCell<Script>>,
}

impl World {
    fn new() -> Self {
        let node = Node::new();
        let (root, client) = (Process::new(&node), Process::new(&node));
        root.k.endpoint(root.k.slot(ENDPOINT));
        let world = Self {
            run: RefCell::new(root.k.clone()),
            runs: RefCell::new(0),
            script: Rc::new(RefCell::new(Script {
                takes: VecDeque::new(),
                refuses: None,
                no_eventcount: false,
                date: Some(1_798_200_000),
                asked: Vec::new(),
            })),
            node,
            root,
            client,
        };
        let first = world.start();
        let to = (&world.client.k, world.client.k.slot(GRANT));
        world.node.give((&world.root.k, first), to, Rights(15), 0);
        world
    }

    fn script(&self) -> RefMut<'_, Script> {
        self.script.borrow_mut()
    }

    /// What the service was asked since the last time.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.script().asked)
    }

    fn pdp(&self) -> Client<'static, Thread> {
        self.pdp_by(Client::new)
    }

    fn pdp_by(&self, new: New) -> Client<'static, Thread> {
        let long = Long {
            copier: self.client.k.copier(PAGES as u64 + 1),
            answer: Vec::leak(vec![0; ROOM]),
            out: Some(self.client.buffer(BUFFER)),
        };
        let caller = self.client.caller(|| Some(*b"manager1"));
        new(caller, self.client.k.slot(GRANT), long)
    }

    fn clock(&self) -> Clock<'static, Thread, impl FnMut() -> Option<[u8; 16]> + use<>> {
        let caller = self.client.caller(|| Some(*b"manager1"));
        Clock::new(caller, self.client.k.slot(GRANT), || Some([5; 16]))
    }

    /// The service receives nothing from now on, and its eventcount is gone.
    fn stop(&self) {
        let k = &self.root.k;
        self.node.stop(k, k.slot(ENDPOINT));
        let old = self.run.borrow().clone();
        let changed = old.slot(CHANGED);
        assert!(old.revoke(changed) && old.delete(changed));
    }

    fn restart(&self) {
        self.stop();
        self.start();
    }

    fn advance(&self) {
        let run = self.run.borrow().clone();
        assert!(run.advance(run.slot(CHANGED)));
    }

    /// Starts a run of the service, and gives the grant of its first client.
    fn start(&self) -> CSlot {
        let own = Process::new(&self.node);
        let k = own.k.clone();
        let (endpoint, reply) = (k.slot(ENDPOINT), k.slot(REPLY));
        let from = (&self.root.k, self.root.k.slot(ENDPOINT));
        self.node.give(from, (&k, endpoint), Rights(15), 0);
        k.reply_object(reply);
        k.eventcount(k.slot(CHANGED));
        k.memory(k.slot(OTHER), 1);
        *self.runs.borrow_mut() += 1;
        let buffers: Vec<_> = (0..u64::from(SHARES.total))
            .map(|n| own.buffer(10 + n))
            .collect();
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: *self.runs.borrow(),
            served: &SERVED,
            long: Some(LongParts {
                copier: k.copier(PAGES as u64 + 1),
                room: Vec::leak(vec![0; LONG]),
                loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
                buffers: Vec::leak(buffers),
                shares: SHARES,
            }),
        };
        let caller = own.caller(|| Some(*b"service1"));
        let mut server = Serving::start(parts, &caller, Bootstrap).unwrap();
        let minter = {
            let (core, port) = server.split();
            core.issue_minter(port).unwrap().cap
        };
        let mut desk = Desk {
            k: k.clone(),
            script: self.script.clone(),
            paths: Vec::new(),
        };
        let mut buf = vec![0; LONG];
        self.node.serve(&k, endpoint, move || {
            server.turn(&mut desk, &mut buf);
        });
        *self.run.borrow_mut() = k.clone();
        self.mint((&k, minter))
    }

    fn mint(&self, minter: (&Thread, CSlot)) -> CSlot {
        let root = &self.root;
        let at = root.space.alloc().unwrap();
        self.node.give(minter, (&root.k, at), Rights(15), 0);
        let caller = root.caller(|| Some(*b"root0001"));
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        let never = CallOptions::new(Until::Never.deadline());
        let mint = minting::mint::Request {
            number: 1,
            object: None,
            role: Some(1),
            label: "manager".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = to.mint(&never, mint).unwrap();
        let grant = got.caps.take(got.reply.grant).unwrap();
        for (interface, major) in [(pdp::ID, pdp::MAJOR), (time::ID, time::MAJOR)] {
            let allow = minting::allow::Request {
                number: 1,
                allows: grants::types::Allowed {
                    interface,
                    major,
                    groups: None,
                    unknown_: u(),
                },
                unknown_: u(),
            };
            to.allow(&never, allow).unwrap();
        }
        grant
    }
}

// ---- The policy decision point ----------------------------------------------

/// Only one that was made for it says where directories are, and a refusal is
/// told from a service that is away.
#[test]
fn a_manager_of_directories() {
    let id = |n: u8| ObjectId::from_octets([n; 32]);
    let w = World::new();
    let mut pdp = w.pdp_by(Client::placing);
    assert_eq!(pdp.begin_again(CALL), Err(Away::Gone));
    pdp.connect().unwrap();
    pdp.begin_again(CALL).unwrap();
    pdp.place(&id(1), "aspis.directory", None, CALL).unwrap();
    pdp.place(&id(2), "aspis.directory", Some(&id(1)), CALL)
        .unwrap();
    pdp.remove(&id(2), CALL).unwrap();
    pdp.done(CALL).unwrap();
    // It still decides and follows.
    assert_eq!(pdp.evaluations("0"), Ok("0"));
    pdp.newest().unwrap();
    let asked = [
        "wait_points",
        "begin_again",
        "place 1 aspis.directory None",
        "place 2 aspis.directory Some(1)",
        "remove 2",
        "done",
        "evaluations 1",
        "newest",
    ];
    assert_eq!(w.asked(), asked);
    let refused = pdp.place(&id(3), "aspis.directory", Some(&id(3)), CALL);
    assert_eq!(
        (refused, pdp.trouble()),
        (Err(Away::Refused), Some("not_placed"))
    );
    assert!(pdp.heard().is_some());
    drop(pdp);

    // Any other one has no such group.
    let w = World::new();
    let mut pdp = w.pdp();
    pdp.connect().unwrap();
    w.asked();
    assert_eq!(
        pdp.place(&id(1), "aspis.directory", None, CALL),
        Err(Away::Gone)
    );
    assert_eq!(pdp.trouble(), Some("method_not_granted"));
    assert!(w.asked().is_empty());
}

#[test]
fn one_session_with_its_eventcount() {
    let w = World::new();
    let mut pdp = w.pdp();
    // Only `connect` makes one.
    assert_eq!(pdp.heard(), None);
    assert_eq!(pdp.newest(), Err(Away::Gone));
    assert_eq!(pdp.evaluations("0"), Err(Away::Gone));
    assert!(w.asked().is_empty());
    pdp.connect().unwrap();
    pdp.connect().unwrap();
    assert_eq!(w.asked(), ["wait_points"]);
    let heard = |count| Some(Heard { link: 1, count });
    assert_eq!(pdp.heard(), heard(0));
    w.advance();
    assert_eq!(pdp.heard(), heard(1));
    let newest = Newest {
        epoch: 7,
        root: [9; 32],
        age: 12,
        staleness: 600,
        moves: 3,
    };
    assert_eq!(pdp.newest(), Ok(newest));
    let realm = pdp.realm().unwrap();
    assert_eq!((realm.epoch, &*realm.domain), (7, "realm.test"));
    let keys = [1, 2, 3, 4].map(|slot| vec![slot; 2_350]);
    assert_eq!(realm.keys, keys);
    assert_eq!(pdp.trouble(), None);
}

/// As many paths as one question may have, and questions and answers of every
/// length.
#[test]
fn long_messages() {
    let w = World::new();
    let mut pdp = w.pdp();
    pdp.connect().unwrap();
    for n in [0, 1, 20, 512] {
        let paths: Vec<_> = (0..n)
            .map(|i| {
                let mut path = [0xAB; 33];
                path[32] = 1 + (i % 6) as u8;
                TreeKey(path)
            })
            .collect();
        let got = pdp.fates(5, &paths).unwrap();
        assert_eq!((got.epoch, got.rules), (7, true));
        let fates: Vec<_> = paths.iter().map(|p| Fate(p.0[32])).collect();
        assert_eq!(got.fates, fates);
    }
    for more in [0, 10, 2_000, 60_000] {
        let text = more.to_string();
        let got = pdp.evaluations(&text).unwrap();
        assert_eq!(got.len(), text.len() + more);
    }
    let longest = BODY - 64;
    for len in [900, 1_100, longest] {
        let text = format!("{:>len$}", 3);
        assert_eq!(pdp.evaluations(&text), Ok(&*format!("{text}xxx")));
    }
    // Nobody is asked about a longer one.
    w.asked();
    let text = " ".repeat(longest + 1);
    assert_eq!(pdp.evaluations(&text), Err(Away::Limit));
    assert!(w.asked().is_empty());
    const { assert!(REQUEST > BODY) };
}

#[test]
fn what_each_refusal_means() {
    let w = World::new();
    let mut pdp = w.pdp();
    pdp.connect().unwrap();
    let ms = 1_000_000;
    for (no, away, name) in [
        (No::Bad(Wrong::LIMIT), Away::Limit, "bad_request"),
        (No::Bad(Wrong::SHAPE), Away::Refused, "bad_request"),
        (No::Bad(Wrong(99)), Away::Refused, "bad_request"),
        (No::Stale, Away::Stale(70 * ms), "tree_too_stale"),
        (
            No::Busy(Some(5 * ms)),
            Away::Overloaded(5 * ms),
            "overloaded",
        ),
        (No::Busy(None), Away::Overloaded(SECOND), "overloaded"),
    ] {
        w.script().refuses = Some(no);
        assert_eq!(pdp.evaluations("0"), Err(away));
        assert_eq!(pdp.trouble(), Some(name));
        assert_eq!(pdp.newest(), Err(away));
        w.script().refuses = None;
        assert_eq!(pdp.evaluations("0"), Ok("0"));
        assert_eq!(pdp.heard().unwrap().link, 1);
    }
    // Each was asked once.
    assert_eq!(w.asked().len(), 1 + 6 * 3);
    // This one can't go on.
    w.script().refuses = Some(No::Internal);
    assert_eq!(pdp.newest(), Err(Away::Gone));
    assert_eq!(pdp.trouble(), Some("internal"));
    assert_eq!(pdp.heard(), None);
}

#[test]
fn another_run_is_another_session() {
    let w = World::new();
    let mut pdp = w.pdp();
    pdp.connect().unwrap();
    w.restart();
    // Before any call.
    assert_eq!(pdp.heard(), None);
    assert_eq!(pdp.newest(), Err(Away::Gone));
    pdp.connect().unwrap();
    assert_eq!(pdp.heard(), Some(Heard { link: 2, count: 0 }));
    pdp.newest().unwrap();
    // The same without a call in between.
    w.restart();
    pdp.connect().unwrap();
    assert_eq!(pdp.heard().unwrap().link, 3);
    // Nobody is there at all, and then somebody is.
    w.stop();
    let before = w.node.now();
    assert_eq!(pdp.connect(), Err(Away::Gone));
    assert_eq!(pdp.connect(), Err(Away::Gone));
    let took = w.node.now() - before;
    assert!(took <= 2 * CONNECT / 1_000_000 + S, "{took}");
    w.start();
    pdp.connect().unwrap();
    pdp.newest().unwrap();
}

/// A call ends after a time of its own, whatever time the request has that the
/// manager serves.
#[test]
fn the_time_of_a_call() {
    let w = World::new();
    let mut pdp = w.pdp();
    pdp.connect().unwrap();
    let k = w.client.k.clone();
    let serving = k.serve(Some(w.node.now() + 1));
    w.script().takes = [4 * S].into();
    pdp.newest().unwrap();
    drop(serving);
    let before = w.node.now();
    w.script().takes = [6 * S].into();
    assert_eq!(pdp.newest(), Err(Away::Gone));
    assert_eq!(pdp.trouble(), Some("deadline_passed"));
    assert!(w.node.now() - before <= 6 * S);
    // Its session is as good as before.
    assert_eq!(pdp.heard().unwrap().link, 1);
    pdp.newest().unwrap();
}

/// A new session and its eventcount have one second together, since somebody
/// else's hard question may be in the way.
#[test]
fn the_time_of_a_new_session() {
    let w = World::new();
    let mut pdp = w.pdp();
    w.script().takes = [4 * S].into();
    let before = w.node.now();
    assert_eq!(pdp.connect(), Err(Away::Gone));
    let took = w.node.now() - before;
    assert_eq!(pdp.trouble(), Some("deadline_passed"));
    // The model's service holds its thread until it is done.
    assert!(took <= 4 * S + S / 10, "{took}");
    assert_eq!(pdp.heard(), None);
    pdp.connect().unwrap();
    // 900 ms are fine.
    let w = World::new();
    let mut pdp = w.pdp();
    w.script().takes = [900].into();
    pdp.connect().unwrap();
}

#[test]
fn a_session_without_its_eventcount() {
    let w = World::new();
    let mut pdp = w.pdp();
    w.script().no_eventcount = true;
    assert_eq!(pdp.connect(), Err(Away::Gone));
    assert_eq!(pdp.heard(), None);
    w.script().no_eventcount = false;
    w.script().refuses = Some(No::Stale);
    assert_eq!(pdp.connect(), Err(Away::Stale(70_000_000)));
    assert_eq!(pdp.heard(), None);
    w.script().refuses = None;
    pdp.connect().unwrap();
    pdp.newest().unwrap();
}

/// Whatever fails, no slot is lost, and the client works afterwards.
#[test]
fn a_failure_anywhere_leaves_no_slot() {
    let run = |fault: Option<(usize, Fault)>| {
        let w = World::new();
        let mut pdp = w.pdp();
        let (free, full) = (w.client.space.available(), w.client.k.full().len());
        w.client.k.take_ops();
        if let Some((n, fault)) = fault {
            w.client.k.fault_at(n, fault);
        }
        let _ = pdp.connect();
        let _ = pdp.newest();
        let _ = pdp.fates(1, &[TreeKey([1; 33]); 100]);
        let _ = pdp.evaluations("5000").map(str::len);
        let ops = w.client.k.take_ops();
        for _ in 0..3 {
            let _ = pdp.connect();
        }
        pdp.newest().unwrap();
        let long = pdp.evaluations("5000").map(str::len);
        let of = fault.and_then(|(n, _)| ops.get(n));
        if of == Some(&Op::Unmap) {
            // The copier can't be used any more, so no long answer arrives.
            assert!(long.is_err());
        } else {
            assert_eq!(long, Ok(5_004), "{fault:?} of {of:?}");
        }
        drop(pdp);
        // The buffer went with it.
        assert!(w.client.k.full().len() < full, "{fault:?}");
        assert!(w.client.space.available() >= free, "{fault:?}");
        assert_eq!(w.node.lost(), 0, "a capability was dropped");
        ops
    };
    let mut tried = 0;
    for (n, op) in run(None).iter().enumerate() {
        let faults = match op {
            // One that fails loses its slot (aspis-session, tests/space.rs).
            Op::Delete(_) => continue,
            Op::Call(_) => &Fault::ALL[..],
            _ => &[Fault::Refuse],
        };
        for fault in faults {
            run(Some((n, *fault)));
            tried += 1;
        }
    }
    assert!(tried > 40, "{tried}");
}

// ---- The date -----------------------------------------------------------------

#[test]
fn the_date_goes_on_with_the_count() {
    let w = World::new();
    let mut clock = w.clock();
    assert_eq!(clock.random(), Some([5; 16]));
    let first = clock.now();
    for _ in 0..50 {
        let date = clock.date().unwrap().seconds();
        assert_eq!(date, 1_798_200_000 + clock.now() / S);
        w.node.pass(99);
    }
    assert!(clock.now() - first < 5 * S);
    assert_eq!(w.asked(), ["now"]);
    // The date is set, and the manager hears of it 5 seconds after it asked.
    w.script().date = Some(1_798_300_000);
    assert!(clock.date().unwrap().seconds() < 1_798_200_010);
    w.node.pass(100);
    let date = clock.date().unwrap().seconds();
    assert_eq!(date, 1_798_300_000 + clock.now() / S);
    assert_eq!(w.asked(), ["now"]);
}

/// A manager that sets the clock itself needn't wait to hear of it.
#[test]
fn a_date_that_is_forgotten() {
    let w = World::new();
    let mut clock = w.clock();
    assert!(clock.date().is_some());
    assert_eq!(w.asked(), ["now"]);
    w.script().date = Some(1_798_100_000);
    clock.forget();
    let date = clock.date().unwrap().seconds();
    assert_eq!(date, 1_798_100_000 + clock.now() / S);
    clock.date();
    assert_eq!(w.asked(), ["now"]);
}

#[test]
fn no_date() {
    let w = World::new();
    let mut clock = w.clock();
    w.script().date = None;
    for _ in 0..9 {
        assert_eq!(clock.date(), None);
        w.node.pass(100);
    }
    assert_eq!(w.asked(), ["now"]);
    w.node.pass(100);
    w.script().date = Some(1_798_200_000);
    assert!(clock.date().is_some());
    assert_eq!(w.asked(), ["now"]);
    // The service is slow, while the manager serves somebody who can't wait.
    w.node.pass(5 * S);
    w.script().takes = [400].into();
    let k = w.client.k.clone();
    let _serving = k.serve(Some(w.node.now() + 1));
    assert!(clock.date().is_some());
    // Too slow.
    w.node.pass(5 * S);
    w.script().takes = [3 * S; 9].into();
    let before = w.node.now();
    assert_eq!(clock.date(), None);
    assert!(w.node.now() - before <= 4 * S);
    assert_eq!(clock.date(), None);
    assert_eq!(w.asked().len(), 2);
}
