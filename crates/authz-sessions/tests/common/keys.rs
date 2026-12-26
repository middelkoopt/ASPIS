// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false key service on the fake kernel, behind the real server's loop. It
//! says what the test tells it to.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_authz::world::{Identity, Time};
use aspis_authz_sessions::{KeyGrants, Keys, ROOM, ROOM_PAGES, now};
use aspis_call::{
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
    session::Object,
};
use aspis_interfaces::aspis::keys::{
    manage::v1::{self as manage, errors as me, methods as mm, types as mt},
    v1::{self as keys, errors as ke, methods as km},
};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Bytes, Str, Unknown},
};

use super::site::{self, Process, Site};

static SERVED: [Served; 2] = [
    Served {
        meta: &keys::META,
        highest_minor: 0,
    },
    Served {
        meta: &manage::META,
        highest_minor: 0,
    },
];

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// What the program's grant for the management allows.
static WATCH: [Str<'static>; 1] = [Str::Borrowed("watch")];

/// What the service says.
#[derive(Default)]
pub struct Control {
    pub identity: Cell<Option<Identity>>,
    /// The key's number: its octets are all this one. None: there is no key.
    pub key: Cell<Option<u8>>,
    /// How many octets are missing at the end of each answer.
    pub short: Cell<usize>,
    /// Each request takes this many counts.
    pub takes: Cell<u64>,
    /// The deadlines of the requests, as the service sees them.
    pub deadlines: RefCell<Vec<Option<u64>>>,
    pub asked: RefCell<Vec<&'static str>>,
}

struct False {
    k: Thread,
    c: Rc<Control>,
    /// The key that the last session was one of. A test has one client.
    of: Rc<Cell<Option<u8>>>,
    answer: Vec<u8>,
}

impl Objects for False {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.k.node().pass(self.c.takes.get());
        match served {
            0 => keys::dispatch(self, req, resp),
            _ => manage::dispatch(self, req, resp),
        }
    }
}

type Told<'a, R> = Result<R, Fail<'a, ke::Error<'a>>>;

impl False {
    /// The key that signs, unless it was destroyed since the last answer.
    fn key<'a>(&mut self, what: &'static str) -> Told<'a, u8> {
        self.c.asked.borrow_mut().push(what);
        let last = self.of.get();
        let now = self.c.key.get();
        self.of.set(now);
        match now {
            Some(key) if last.is_none_or(|last| last == key) => Ok(key),
            _ => Err(Fail::app(ke::Error::NoKey(ke::detail::NoKey {
                unknown_: u(),
            }))),
        }
    }

    fn octets(&mut self, octet: u8, len: usize) {
        self.answer = vec![octet; len - self.c.short.get()];
    }
}

impl keys::Server for False {
    type Cap = CSlot;

    fn sign<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: km::sign::Request<'a>,
    ) -> Told<'a, km::sign::Reply<'a>> {
        self.c.deadlines.borrow_mut().push(cx.deadline);
        let key = self.key("sign")?;
        let first = req.digest.0.iter().next().unwrap();
        self.octets(key ^ first, 3693);
        Ok(km::sign::Reply {
            signature: Bytes::Borrowed(&self.answer),
            unknown_: u(),
        })
    }

    fn public_key<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: km::public_key::Request<'a>,
    ) -> Told<'a, km::public_key::Reply<'a>> {
        self.c.deadlines.borrow_mut().push(cx.deadline);
        let key = self.key("public_key")?;
        self.octets(key, 2350);
        Ok(km::public_key::Reply {
            key: Bytes::Borrowed(&self.answer),
            unknown_: u(),
        })
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: km::info::Request<'a>,
    ) -> Told<'a, km::info::Reply<'a>> {
        panic!("never asked")
    }
}

/// Methods that the authorization service has no right to.
macro_rules! never {
    ($($method:ident)*) => {
        $(fn $method<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: mm::$method::Request<'a>,
        ) -> Result<mm::$method::Reply<'a>, Fail<'a, me::Error<'a>>> {
            panic!("never asked")
        })*
    };
}

impl manage::Server for False {
    type Cap = CSlot;

    fn status<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: mm::status::Request<'a>,
    ) -> Result<mm::status::Reply<'a>, Fail<'a, me::Error<'a>>> {
        self.c.deadlines.borrow_mut().push(cx.deadline);
        self.c.asked.borrow_mut().push("status");
        let identity = self.c.identity.get();
        Ok(mm::status::Reply {
            phase: identity.map_or(mt::Phase::DECIDING, |_| mt::Phase::SERVING),
            sealing: Default::default(),
            detects: mt::Signs(0),
            spare: false,
            locked: 0,
            incarnation: identity.map_or(0, |i| i.incarnation),
            boots: 1,
            counted: true,
            waits_for: None,
            problem: None,
            node: identity.map(|i| i.node.octets()),
            former: identity.and_then(|i| i.former).map(|f| f.octets()),
            realm: None,
            root_key: false,
            emergency: None,
            lost_slot: identity.is_some_and(|i| i.lost_slot),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: mm::wait_points::Request<'a>,
    ) -> Result<mm::wait_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, me::Error<'a>>> {
        panic!("never asked")
    }

    never! {
        list create destroy confirm certify_node destroy_row public_key make_next request
        succession switch_key take_emergency renounce
    }
}

/// A node with the key service, and the service's process.
pub struct World {
    pub node: Node,
    pub site: Rc<Site>,
    pub c: Rc<Control>,
    pub client: Process,
    grants: KeyGrants,
}

impl World {
    pub fn new() -> World {
        let node = Node::new();
        let site = Rc::new(Site::new(&node, &SERVED).buffers(3).groups(&WATCH));
        let c = Rc::<Control>::default();
        let client = Process::new(&node);
        let slot = |n| client.k.slot(n);
        let grants = KeyGrants {
            tree: slot(1),
            watch: slot(2),
        };
        let w = World {
            node: node.clone(),
            site,
            c,
            client,
            grants,
        };
        w.start();
        for to in [grants.tree, grants.watch] {
            w.site.grant((&w.client.k, to));
        }
        w
    }

    fn start(&self) {
        let c = self.c.clone();
        self.site.start(move |k| False {
            k: k.clone(),
            c,
            of: Rc::default(),
            answer: Vec::new(),
        });
    }

    pub fn restart(&self) {
        self.site.stop();
        self.start();
    }

    pub fn keys(&self) -> Keys<'static, Thread> {
        let copier = self.client.k.copier(ROOM_PAGES);
        let room = vec![0; ROOM].leak();
        Keys::new(&self.client.caller(), self.grants, copier, room)
    }

    /// The limit that the service gives a call to the key service.
    pub fn until(&self) -> Time {
        now(&self.client.caller()).after(aspis_authz::limits::KEY_LIMIT)
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }

    pub fn check(&self) {
        assert_eq!(self.client.space.unclosed(), 0);
        assert_eq!(self.client.space.available(), self.client.all);
    }
}
