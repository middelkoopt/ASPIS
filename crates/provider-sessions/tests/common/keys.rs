// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false key service on the fake kernel, behind the real server's loop. Its
//! signatures are real, by aspis-x509's committed test keys.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_call::{
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
    session::Object,
};
use aspis_crypto::composite::PREHASH_LEN;
use aspis_interfaces::aspis::keys::{
    manage::v1::{self as manage, errors as me, methods as mm, types as mt},
    v1::{self as keys, errors as ke, methods as km, types as kt},
};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Bytes, Str, Unknown},
};

use super::{
    outside::{NEXT_TOKEN_KEY, TOKEN_KEY, public, signed},
    site::{self, Site},
};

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

/// What the provider's grant for the management allows.
static GROUPS: [Str<'static>; 2] = [Str::Borrowed("watch"), Str::Borrowed("replace")];

/// The keys that come one after another in the token slot.
const TOKEN_KEYS: [&str; 5] = [TOKEN_KEY, NEXT_TOKEN_KEY, "peer", "server", "node"];

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// What the service says, and what it was asked.
pub struct Control {
    /// None: it doesn't know yet.
    pub node: Cell<Option<Uuid>>,
    pub former: Cell<Option<Uuid>>,
    /// The realm's keys are locked.
    pub locked: Cell<bool>,
    /// Which key of [`TOKEN_KEYS`] is in the slot.
    pub key: Cell<usize>,
    pub has_spare: Cell<bool>,
    /// The next answer to `replace` is `unfinished`: made or not.
    pub breaks: Cell<Option<bool>>,
    pub takes: Cell<u64>,
    pub asked: RefCell<Vec<&'static str>>,
    /// What was signed, with the key that did it.
    pub signed: RefCell<Vec<(usize, Vec<u8>)>>,
    /// Looks at each key that is to sign, by its public half.
    pub looks: RefCell<Option<Looks>>,
}

type Looks = Box<dyn Fn(&[u8])>;

impl Control {
    pub fn key_name(&self) -> &'static str {
        TOKEN_KEYS[self.key.get()]
    }

    pub fn public(&self) -> Vec<u8> {
        public(self.key_name()).to_bytes().to_vec()
    }
}

fn id_of(key: usize) -> [u8; 32] {
    [key as u8 + 1; 32]
}

struct False {
    k: Thread,
    c: Rc<Control>,
    /// The key that the request's session is one of.
    of: Object,
    answer: Vec<u8>,
}

/// A session is one of the key that was there when it was bound.
impl Objects for False {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let key = self.c.key.get() as u64;
        object.is_none().then_some(Object::Local(key))
    }
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.k.node().pass(self.c.takes.get());
        self.of = host.session().object;
        match served {
            0 => keys::dispatch(self, req, resp),
            _ => manage::dispatch(self, req, resp),
        }
    }
}

type Told<'a, R> = Result<R, Fail<'a, ke::Error<'a>>>;
type Done<'a, R> = Result<R, Fail<'a, me::Error<'a>>>;

impl False {
    fn key<'a>(&self, what: &'static str) -> Told<'a, usize> {
        self.c.asked.borrow_mut().push(what);
        let key = self.c.key.get();
        if self.of == Object::Local(key as u64) {
            return Ok(key);
        }
        Err(Fail::app(ke::Error::NoKey(ke::detail::NoKey {
            unknown_: u(),
        })))
    }
}

impl keys::Server for False {
    type Cap = CSlot;

    fn sign<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: km::sign::Request<'a>,
    ) -> Told<'a, km::sign::Reply<'a>> {
        let key = self.key("sign")?;
        if self.c.locked.get() {
            return Err(Fail::app(ke::Error::Locked(ke::detail::Locked {
                unknown_: u(),
            })));
        }
        if let Some(looks) = &*self.c.looks.borrow() {
            looks(&self.c.public());
        }
        let digest: Vec<u8> = req.digest.0.iter().collect();
        let digest: [u8; PREHASH_LEN] = digest.try_into().unwrap();
        self.answer = signed(TOKEN_KEYS[key], &digest);
        self.c.signed.borrow_mut().push((key, self.answer.clone()));
        Ok(km::sign::Reply {
            signature: Bytes::Borrowed(&self.answer),
            unknown_: u(),
        })
    }

    fn public_key<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: km::public_key::Request<'a>,
    ) -> Told<'a, km::public_key::Reply<'a>> {
        self.key("public_key")?;
        self.answer = self.c.public();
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
        let key = self.key("info")?;
        Ok(km::info::Reply {
            key: id_of(key),
            purpose: kt::u1::Purpose::TOKEN,
            algorithm: kt::u1::Algorithm(1),
            state: kt::KeyState::LIVE,
            unknown_: u(),
        })
    }
}

/// Methods that the provider has no right to.
macro_rules! never {
    ($($method:ident)*) => {
        $(fn $method<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: mm::$method::Request<'a>,
        ) -> Done<'a, mm::$method::Reply<'a>> {
            panic!("never asked")
        })*
    };
}

impl manage::Server for False {
    type Cap = CSlot;

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: mm::status::Request<'a>,
    ) -> Done<'a, mm::status::Reply<'a>> {
        self.c.asked.borrow_mut().push("status");
        let node = self.c.node.get();
        Ok(mm::status::Reply {
            phase: node.map_or(mt::Phase::DECIDING, |_| mt::Phase::SERVING),
            detects: mt::Signs(0),
            spare: self.c.has_spare.get(),
            locked: u8::from(self.c.locked.get()),
            incarnation: 1,
            boots: 1,
            counted: true,
            waits_for: None,
            problem: None,
            node: node.map(|node| node.octets()),
            former: self.c.former.get().map(|former| former.octets()),
            realm: None,
            root_key: false,
            emergency: None,
            lost_slot: false,
            unknown_: u(),
        })
    }

    fn replace<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: mm::replace::Request<'a>,
    ) -> Done<'a, mm::replace::Reply<'a>> {
        self.c.asked.borrow_mut().push("replace");
        let key = self.c.key.get();
        // A locked key isn't one that this method knows.
        if req.old != id_of(key) || self.c.locked.get() {
            let d = me::detail::NoSuchKey { unknown_: u() };
            return Err(Fail::app(me::Error::NoSuchKey(d)));
        }
        if !self.c.has_spare.get() {
            let d = me::detail::NoSpare { unknown_: u() };
            return Err(Fail::app(me::Error::NoSpare(d)));
        }
        let breaks = self.c.breaks.take();
        if breaks != Some(false) {
            self.c.key.set((key + 1) % TOKEN_KEYS.len());
        }
        if breaks.is_some() {
            let d = me::detail::Unfinished { unknown_: u() };
            return Err(Fail::app(me::Error::Unfinished(d)));
        }
        Ok(mm::replace::Reply {
            key: id_of(self.c.key.get()),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: mm::wait_points::Request<'a>,
    ) -> Done<'a, mm::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("never asked")
    }

    never! {
        list create destroy confirm certify_node destroy_row public_key make_next request
        succession switch_key take_emergency renounce
    }
}

#[derive(Clone)]
pub struct Keys {
    site: Rc<Site>,
    pub c: Rc<Control>,
}

impl Keys {
    pub fn on(node: &Node, authority: Uuid) -> Keys {
        let site = Rc::new(Site::new(node, &SERVED).buffers(3).groups(&GROUPS));
        let keys = Keys {
            site,
            c: Rc::new(Control {
                node: Cell::new(Some(authority)),
                former: Cell::new(None),
                locked: Cell::new(false),
                key: Cell::new(0),
                has_spare: Cell::new(true),
                breaks: Cell::new(None),
                takes: Cell::new(0),
                asked: RefCell::default(),
                signed: RefCell::default(),
                looks: RefCell::default(),
            }),
        };
        keys.start();
        keys
    }

    fn start(&self) {
        let c = self.c.clone();
        self.site.start(move |k| False {
            k: k.clone(),
            c,
            of: Object::Unnamed,
            answer: Vec::new(),
        });
    }

    pub fn grant(&self, to: (&Thread, CSlot)) {
        self.site.grant(to);
    }

    pub fn restart(&self) {
        self.site.stop();
        self.start();
    }

    /// It ends, and nobody starts it. Whoever calls it waits.
    pub fn stop(&self) {
        self.site.stop();
    }

    pub fn starts(&self) {
        self.start();
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }
}
