// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false storage server on the fake kernel, behind the real server's loop.
//! It has the provider's object, and keeps to what `aspis.store` says of what
//! is open, changed and committed. What is on its disk outlives a run of it,
//! and what isn't committed outlives a run of the provider alone.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use aspis_call::{
    authorize::Objects,
    grants::Groups,
    limits::Served,
    server::{Host, Issue, Service},
    session::Object,
};
use aspis_interfaces::aspis::{
    page_error::v1::{self as page_error, errors as pe},
    sequence::v1::{self as sequence, errors as se},
    store::v1::{self as store, errors as oe, methods as m},
};
use aspis_object_id::Uuid;
use aspis_provider_sessions::{PAGE, Page};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Node, Thread},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::Unknown,
};

use super::site::{self, Itself, Site};

const STORE: u8 = 0;
const SEQUENCE: u8 = 1;
const PAGE_ERROR: u8 = 2;

static SERVED: [Served; 3] = [
    Served {
        meta: &store::META,
        highest_minor: 0,
    },
    Served {
        meta: &sequence::META,
        highest_minor: 0,
    },
    Served {
        meta: &page_error::META,
        highest_minor: 0,
    },
];

fn u() -> Unknown<'static> {
    Unknown::default()
}

type Id = [u8; 32];

/// What the test tells the server, and what the server was asked.
#[derive(Default)]
pub struct Control {
    /// As it was last committed.
    pub disk: RefCell<BTreeMap<Id, Vec<u8>>>,
    /// The last number that was given, of each authority.
    pub counters: RefCell<BTreeMap<[u8; 16], u64>>,
    /// The memory of what is open. What is in it and isn't on the disk isn't
    /// committed.
    open: RefCell<BTreeMap<Id, CSlot>>,
    run: RefCell<Option<Thread>>,
    /// The volume takes no changes.
    pub offline: Cell<bool>,
    /// The next commit fails in the middle: made or not.
    pub breaks: Cell<Option<bool>>,
    /// The next commits can't write everything back.
    pub unfinished: Cell<u32>,
    /// A page that can't be read.
    pub damaged: Cell<Option<u64>>,
    /// Each request takes this many counts.
    pub takes: Cell<u64>,
    pub asked: RefCell<Vec<&'static str>>,
    pub commits: Cell<u32>,
}

/// One run of the server.
struct False {
    k: Thread,
    c: Rc<Control>,
    next: u64,
    /// The object that the session is one of, if it is one for page errors.
    of: Object,
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        &Itself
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
            STORE => {
                let mut on = On {
                    s: self,
                    host,
                    errors: None,
                    memory: None,
                };
                store::dispatch(&mut on, req, resp);
            }
            SEQUENCE => sequence::dispatch(self, req, resp),
            _ => page_error::dispatch(self, req, resp),
        }
    }
}

struct On<'v> {
    s: &'v mut False,
    host: &'v mut dyn Host<CSlot>,
    errors: Option<CSlot>,
    memory: Option<CSlot>,
}

macro_rules! own {
    ($of:ident, $e:ident $(, $f:ident: $v:expr)*) => {
        Fail::app($of::Error::$e($of::detail::$e {
            $($f: $v,)*
            unknown_: u(),
        }))
    };
}

type Answer<'a, R> = Result<R, Fail<'a, oe::Error<'a>>>;

impl False {
    fn ask(&self, what: &'static str) {
        self.c.asked.borrow_mut().push(what);
    }

    /// What clients wrote into the memory of an object.
    fn written(&self, id: &Id) -> Vec<u8> {
        let mut octets = self.c.disk.borrow()[id].clone();
        if let Some(at) = self.c.open.borrow().get(id) {
            let pages = (octets.len().div_ceil(PAGE)) as u64;
            let w = self.k.map(*at, 0, pages, false).unwrap();
            for (n, page) in octets.chunks_mut(PAGE).enumerate() {
                assert!(w.read((n * PAGE) as u64, page));
            }
            self.k.unmap(&w);
        }
        octets
    }
}

/// Methods that the provider has no use for.
macro_rules! never {
    ($($method:ident)*) => {
        $(fn $method<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: m::$method::Request<'a>,
        ) -> Answer<'a, m::$method::Reply<'a>> {
            panic!("never asked")
        })*
    };
}

impl store::Server for On<'_> {
    type Cap = CSlot;

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::open::Request<'a>,
    ) -> Answer<'a, m::open::Reply<'a, CapArg<'a, CSlot>>> {
        self.s.ask("open");
        let Some(octets) = self.s.c.disk.borrow().get(&req.object).cloned() else {
            return Err(own!(oe, NoSuchObject));
        };
        assert!(req.maximum >= octets.len() as u64);
        let issue = Issue {
            served: PAGE_ERROR,
            groups: Groups::All,
            object: Object::Id(req.object),
            label: "page errors",
        };
        self.errors = Some(self.host.issue(issue).expect("a session"));
        let open = self.s.c.open.borrow().get(&req.object).copied();
        let at = open.unwrap_or_else(|| {
            let k = &self.s.k;
            let at = loop {
                self.s.next += 1;
                // The slots of a fake process end at 127.
                let at = k.slot(100 + self.s.next % 28);
                if k.holds(at).is_none() {
                    break at;
                }
            };
            let pages = octets.len().div_ceil(PAGE);
            k.memory(at, pages);
            let w = k.map(at, 0, pages as u64, true).unwrap();
            for (n, page) in octets.chunks(PAGE).enumerate() {
                assert!(k.write(&w, (n * PAGE) as u64, page));
            }
            k.unmap(&w);
            self.s.c.open.borrow_mut().insert(req.object, at);
            at
        });
        self.memory = Some(at);
        Ok(m::open::Reply {
            memory: CapArg::Share(self.memory.as_ref().unwrap()),
            errors: CapArg::Move(self.errors.take().unwrap()),
            size: octets.len() as u64,
            unknown_: u(),
        })
    }

    fn commit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::commit::Request<'a>,
    ) -> Answer<'a, m::commit::Reply<'a>> {
        self.s.ask("commit");
        let c = &self.s.c;
        if c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        if c.unfinished.get() > 0 {
            c.unfinished.set(c.unfinished.get() - 1);
            return Err(own!(oe, WriteBackUnfinished));
        }
        let ids: BTreeSet<Id> = req.objects.iter().collect();
        assert_eq!(ids.len(), 1);
        let how = c.breaks.take();
        if how != Some(false) {
            for id in ids {
                let octets = self.s.written(&id);
                c.disk.borrow_mut().insert(id, octets);
            }
            c.commits.set(c.commits.get() + 1);
        }
        if how.is_some() {
            return Err(own!(oe, MediaError));
        }
        Ok(m::commit::Reply { unknown_: u() })
    }

    fn revert<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::revert::Request<'a>,
    ) -> Answer<'a, m::revert::Reply<'a>> {
        self.s.ask("revert");
        let c = &self.s.c;
        if c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        if !c.disk.borrow().contains_key(&req.object) {
            return Err(own!(oe, NoSuchObject));
        }
        if let Some(at) = c.open.borrow_mut().remove(&req.object) {
            self.s.k.destroy(at);
        }
        Ok(m::revert::Reply { unknown_: u() })
    }

    fn create<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::create::Request<'a>,
    ) -> Answer<'a, m::create::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("nobody makes a second one")
    }

    fn open_read_only<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::open_read_only::Request<'a>,
    ) -> Answer<'a, m::open_read_only::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("never asked")
    }

    never! {
        resize delete close objects attribute set_attribute remove_attribute info
        read_page write_page
    }
}

impl sequence::Server for False {
    type Cap = CSlot;

    fn reserve<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: sequence::methods::reserve::Request<'a>,
    ) -> Result<sequence::methods::reserve::Reply<'a>, Fail<'a, se::Error<'a>>> {
        self.ask("reserve");
        if self.c.offline.get() {
            return Err(own!(se, VolumeOffline));
        }
        let mut counters = self.c.counters.borrow_mut();
        let Some(mark) = counters.get_mut(&req.authority) else {
            return Err(own!(se, NoSuchAuthority));
        };
        let first = *mark + 1;
        *mark += u64::from(req.count);
        Ok(sequence::methods::reserve::Reply {
            first,
            last: *mark,
            unknown_: u(),
        })
    }
}

impl page_error::Server for False {
    type Cap = CSlot;

    fn page_error<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: page_error::methods::page_error::Request<'a>,
    ) -> Result<page_error::methods::page_error::Reply<'a>, Fail<'a, pe::Error<'a>>> {
        self.ask("page_error");
        assert!(matches!(self.of, Object::Id(id) if self.c.disk.borrow().contains_key(&id)));
        let (page, length) = (PAGE as u64, PAGE as u64);
        let offset = req.offset / page * page;
        if self.c.damaged.get() == Some(req.offset / page) {
            return Err(own!(pe, ChecksumMismatch, offset: offset, length: length));
        }
        Ok(page_error::methods::page_error::Reply {
            offset,
            length,
            unknown_: u(),
        })
    }
}

/// The provider's own addresses. An access that would fault is a panic.
pub struct Hands {
    pub k: Thread,
    pub refuses: Rc<Cell<bool>>,
}

impl Page for Hands {
    fn load(&mut self, object: CSlot, page: u64, fetch: u64, to: &mut [u8; PAGE]) -> bool {
        assert!(fetch > 0, "a page that has no time");
        if self.refuses.get() {
            return false;
        }
        let Some(w) = self.k.map(object, page, 1, false) else {
            return false;
        };
        assert!(w.read(0, to), "the provider's process ends");
        self.k.unmap(&w);
        true
    }

    fn save(&mut self, object: CSlot, page: u64, fetch: u64, from: &[u8; PAGE]) -> bool {
        assert!(fetch > 0, "a page that has no time");
        if self.refuses.get() {
            return false;
        }
        let Some(w) = self.k.map(object, page, 1, true) else {
            return false;
        };
        assert!(self.k.write(&w, 0, from));
        self.k.unmap(&w);
        true
    }
}

/// The server, and the root server's part of it.
#[derive(Clone)]
pub struct Store {
    site: Rc<Site>,
    pub c: Rc<Control>,
}

impl Store {
    /// The disk has this object, and a counter for this authority.
    pub fn on(node: &Node, object: &Id, octets: Vec<u8>, authority: Uuid, last: u64) -> Store {
        let site = Rc::new(Site::new(node, &SERVED).offers(SEQUENCE));
        let c = Rc::<Control>::default();
        c.disk.borrow_mut().insert(*object, octets);
        c.counters.borrow_mut().insert(authority.octets(), last);
        let store = Store { site, c };
        store.start();
        store
    }

    fn start(&self) {
        let c = self.c.clone();
        self.site.start(move |k| {
            *c.run.borrow_mut() = Some(k.clone());
            False {
                k: k.clone(),
                c,
                next: 0,
                of: Object::Unnamed,
            }
        });
    }

    pub fn grant(&self, to: (&Thread, CSlot)) {
        self.site.grant(to);
    }

    pub fn offered(&self, to: (&Thread, CSlot)) {
        self.site.offered(to);
    }

    /// The server starts again. What it hadn't committed is gone.
    pub fn restart(&self) {
        self.stop();
        self.start();
    }

    /// It ends, and nobody starts it. Whoever calls it waits.
    pub fn stop(&self) {
        let open = std::mem::take(&mut *self.c.open.borrow_mut());
        let run = self.c.run.borrow_mut().take().expect("a run");
        open.values().for_each(|open| run.destroy(*open));
        self.site.stop();
    }

    /// The one object, as it was last committed.
    pub fn object(&self) -> Vec<u8> {
        let disk = self.c.disk.borrow();
        assert_eq!(disk.len(), 1);
        disk.values().next().unwrap().clone()
    }

    pub fn starts(&self) {
        self.start();
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }
}
