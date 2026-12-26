// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false storage server on the fake kernel, behind the real server's loop,
//! and the service's process. It keeps to what `aspis.store` says of what is
//! open, changed and committed. What is on its disk outlives a run of it, and
//! what isn't committed outlives a run of the service alone.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use aspis_authz::{
    limits::{PAGE, PAGE_LIMIT, STORAGE_LIMIT},
    world::Time,
};
use aspis_authz_sessions::{Grants, Maps, PAGES, Stored, now};
use aspis_call::{
    authorize::Objects,
    grants::Groups,
    limits::Served,
    server::{Host, Issue, Service},
    session::{NotMade, Object},
};
use aspis_interfaces::aspis::{
    page_error::v1::{self as page_error, errors as pe},
    sequence::v1::{self as sequence, errors as se},
    store::v1::{self as store, errors as oe, methods as m},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Fault, Node, Op, Thread, Window},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Seq, Unknown},
};

use super::site::{self, Process, Site};

/// The node's authority, which has a counter from the start.
pub fn node() -> Uuid {
    Uuid::v8_from_hash(&[9; 16])
}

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

/// An object: its size, and its pages that aren't all zeros.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Octets {
    pub size: u64,
    pub pages: BTreeMap<u64, Vec<u8>>,
}

impl Octets {
    pub fn get(&self, at: u64, len: usize) -> Vec<u8> {
        let octet = |at: u64| {
            assert!(at < self.size, "past the end");
            let page = self.pages.get(&(at / PAGE as u64));
            page.map_or(0, |page| page[at as usize % PAGE])
        };
        (at..at + len as u64).map(octet).collect()
    }
}

pub type Disk = BTreeMap<Id, Octets>;

/// The memory of an open object.
#[derive(Clone, Copy)]
struct Open {
    at: CSlot,
    pages: u64,
}

/// What the test tells the server, and what the server was asked.
#[derive(Default)]
pub struct Control {
    /// As it was last committed.
    pub disk: RefCell<Disk>,
    pub counters: RefCell<BTreeMap<[u8; 16], u64>>,
    /// What isn't committed: an object, or its deletion.
    pub changed: RefCell<BTreeMap<Id, Option<Octets>>>,
    open: RefCell<BTreeMap<Id, Open>>,
    run: RefCell<Option<Thread>>,
    /// The volume takes no changes.
    pub offline: Cell<bool>,
    /// It has no room.
    pub full: Cell<bool>,
    /// The next commit fails in the middle: made or not.
    pub breaks: Cell<Option<bool>>,
    /// Each request takes this many counts.
    pub takes: Cell<u64>,
    /// The next changes can't write everything back.
    pub unfinished: Cell<u32>,
    /// These objects are left out of the list, which says that something is
    /// missing.
    pub unlisted: RefCell<BTreeSet<Id>>,
    /// The memory of what is open stays when a run ends, as pages that a
    /// client has touched may.
    pub lingers: Cell<bool>,
    /// The names of the methods that were asked for, in order.
    pub asked: RefCell<Vec<&'static str>>,
    /// The deadlines of the requests, as the server sees them.
    pub deadlines: RefCell<Vec<Option<u64>>>,
    /// How many commits there were.
    pub commits: Cell<u32>,
}

impl Control {
    /// An object as it is now: changed or not.
    pub fn now(&self, id: &Id) -> Option<Octets> {
        match self.changed.borrow().get(id) {
            Some(changed) => changed.clone(),
            None => self.disk.borrow().get(id).cloned(),
        }
    }

    fn ids(&self) -> BTreeSet<Id> {
        let (disk, changed) = (self.disk.borrow(), self.changed.borrow());
        disk.keys().chain(changed.keys()).copied().collect()
    }
}

/// One run of the server.
struct False {
    k: Thread,
    c: Rc<Control>,
    next: u64,
    /// The search for objects: what it still finds.
    search: Option<Vec<Id>>,
    session: Option<Object>,
}

struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&Id>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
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
        self.session = Some(host.session().object);
        let mut on = On {
            errors: None,
            memory: None,
            found: Vec::new(),
            s: self,
            host,
        };
        match served {
            STORE => store::dispatch(&mut on, req, resp),
            SEQUENCE => sequence::dispatch(on.s, req, resp),
            _ => page_error::dispatch(on.s, req, resp),
        }
    }
}

struct On<'v> {
    s: &'v mut False,
    host: &'v mut dyn Host<CSlot>,
    errors: Option<CSlot>,
    memory: Option<CSlot>,
    found: Vec<Id>,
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
    fn ask(&self, what: &'static str, deadline: Option<u64>) {
        self.c.asked.borrow_mut().push(what);
        self.c.deadlines.borrow_mut().push(deadline);
    }

    /// The beginning of each change.
    fn change<'a>(&self) -> Answer<'a, ()> {
        if self.c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        let unfinished = self.c.unfinished.get();
        if unfinished > 0 {
            self.c.unfinished.set(unfinished - 1);
            return Err(own!(oe, WriteBackUnfinished));
        }
        Ok(())
    }

    /// Takes over what a client wrote into the memory of an object.
    fn write_back(&self, id: &Id) {
        let Some(open) = self.c.open.borrow().get(id).copied() else {
            return;
        };
        let before = self.c.now(id).expect("an open object is there");
        let mut octets = Octets {
            size: before.size,
            pages: BTreeMap::new(),
        };
        let w = self.k.map(open.at, 0, open.pages, false).unwrap();
        for n in 0..before.size.div_ceil(PAGE as u64) {
            let mut page = vec![0; PAGE];
            assert!(w.read(n * PAGE as u64, &mut page));
            if page.iter().any(|b| *b != 0) {
                octets.pages.insert(n, page);
            }
        }
        self.k.unmap(&w);
        if octets != before {
            self.c.changed.borrow_mut().insert(*id, Some(octets));
        }
    }

    fn drop_memory(&self, id: &Id) {
        if let Some(open) = self.c.open.borrow_mut().remove(id) {
            self.k.destroy(open.at);
        }
    }
}

impl On<'_> {
    fn hand_out<'a>(&mut self, id: Id, octets: &Octets, maximum: u64) -> Answer<'a, ()> {
        // First, as the real server does: a refusal changes nothing.
        let issue = Issue {
            served: PAGE_ERROR,
            groups: Groups::All,
            object: Object::Id(id),
            label: "page errors",
        };
        self.errors = Some(self.host.issue(issue).map_err(|e| match e {
            NotMade::Limit(l) => Fail::rpc(l.error()),
            e => panic!("no session: {e:?}"),
        })?);
        let pages = maximum.max(octets.size).div_ceil(PAGE as u64);
        let open = self.s.c.open.borrow().get(&id).copied();
        let open = match open {
            Some(open) if pages > open.pages => {
                let maximum = open.pages * PAGE as u64;
                return Err(own!(oe, OverMaximum, maximum: maximum));
            }
            Some(open) => open,
            None => {
                let k = &self.s.k;
                let at = loop {
                    self.s.next += 1;
                    // The slots of a fake process end at 127.
                    let at = k.slot(100 + self.s.next % 28);
                    if k.holds(at).is_none() {
                        break at;
                    }
                };
                k.memory(at, pages as usize);
                let w = k.map(at, 0, pages, true).unwrap();
                for (n, page) in &octets.pages {
                    assert!(k.write(&w, n * PAGE as u64, page));
                }
                k.unmap(&w);
                let open = Open { at, pages };
                self.s.c.open.borrow_mut().insert(id, open);
                open
            }
        };
        self.memory = Some(open.at);
        Ok(())
    }

    /// An object that the call names, with what clients wrote.
    fn object<'a>(&self, id: &Id) -> Answer<'a, Octets> {
        self.s.write_back(id);
        self.s.c.now(id).ok_or(own!(oe, NoSuchObject))
    }
}

impl store::Server for On<'_> {
    type Cap = CSlot;

    fn create<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::create::Request<'a>,
    ) -> Answer<'a, m::create::Reply<'a, CapArg<'a, CSlot>>> {
        self.s.ask("create", cx.deadline);
        self.s.change()?;
        if self.s.c.full.get() {
            return Err(own!(oe, NoSpace, available: 0));
        }
        if self.s.c.ids().contains(&req.object) {
            return Err(own!(oe, ObjectExists));
        }
        let new = Octets {
            size: req.size,
            pages: BTreeMap::new(),
        };
        self.hand_out(req.object, &new, req.maximum)?;
        let mut changed = self.s.c.changed.borrow_mut();
        changed.insert(req.object, Some(new));
        drop(changed);
        Ok(m::create::Reply {
            memory: CapArg::Share(self.memory.as_ref().unwrap()),
            errors: CapArg::Move(self.errors.take().unwrap()),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::open::Request<'a>,
    ) -> Answer<'a, m::open::Reply<'a, CapArg<'a, CSlot>>> {
        self.s.ask("open", cx.deadline);
        let octets = self.object(&req.object)?;
        self.hand_out(req.object, &octets, req.maximum)?;
        Ok(m::open::Reply {
            memory: CapArg::Share(self.memory.as_ref().unwrap()),
            errors: CapArg::Move(self.errors.take().unwrap()),
            size: octets.size,
            unknown_: u(),
        })
    }

    fn resize<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::resize::Request<'a>,
    ) -> Answer<'a, m::resize::Reply<'a>> {
        self.s.ask("resize", cx.deadline);
        self.s.change()?;
        let mut octets = self.object(&req.object)?;
        assert!(req.size >= octets.size, "a file gets shorter");
        if self.s.c.full.get() {
            return Err(own!(oe, NoSpace, available: 0));
        }
        let open = self.s.c.open.borrow().get(&req.object).copied();
        if let Some(open) = open
            && req.size > open.pages * PAGE as u64
        {
            let maximum = open.pages * PAGE as u64;
            return Err(own!(oe, OverMaximum, maximum: maximum));
        }
        octets.size = req.size;
        let mut changed = self.s.c.changed.borrow_mut();
        changed.insert(req.object, Some(octets));
        Ok(m::resize::Reply { unknown_: u() })
    }

    fn commit<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::commit::Request<'a>,
    ) -> Answer<'a, m::commit::Reply<'a>> {
        self.s.ask("commit", cx.deadline);
        self.s.change()?;
        let ids: BTreeSet<Id> = req.objects.iter().collect();
        if ids.is_empty() || ids.len() != req.objects.iter().count() {
            return Err(own!(oe, InvalidSet));
        }
        if !ids.is_subset(&self.s.c.ids()) {
            return Err(own!(oe, NoSuchObject));
        }
        let how = self.s.c.breaks.take();
        if how != Some(false) {
            for id in ids {
                self.s.write_back(&id);
                match self.s.c.changed.borrow_mut().remove(&id) {
                    Some(Some(octets)) => drop(self.s.c.disk.borrow_mut().insert(id, octets)),
                    Some(None) => drop(self.s.c.disk.borrow_mut().remove(&id)),
                    None => {}
                }
            }
            self.s.c.commits.set(self.s.c.commits.get() + 1);
        }
        if how.is_some() {
            self.s.c.offline.set(true);
            return Err(own!(oe, MediaError));
        }
        Ok(m::commit::Reply { unknown_: u() })
    }

    fn delete<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::delete::Request<'a>,
    ) -> Answer<'a, m::delete::Reply<'a>> {
        self.s.ask("delete", cx.deadline);
        self.s.change()?;
        self.object(&req.object)?;
        self.s.drop_memory(&req.object);
        self.s.c.changed.borrow_mut().insert(req.object, None);
        Ok(m::delete::Reply { unknown_: u() })
    }

    fn close<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::close::Request<'a>,
    ) -> Answer<'a, m::close::Reply<'a>> {
        self.s.ask("close", cx.deadline);
        self.s.change()?;
        self.object(&req.object)?;
        self.s.drop_memory(&req.object);
        Ok(m::close::Reply { unknown_: u() })
    }

    fn revert<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::revert::Request<'a>,
    ) -> Answer<'a, m::revert::Reply<'a>> {
        self.s.ask("revert", cx.deadline);
        if self.s.c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        if !self.s.c.ids().contains(&req.object) {
            return Err(own!(oe, NoSuchObject));
        }
        self.s.drop_memory(&req.object);
        self.s.c.changed.borrow_mut().remove(&req.object);
        Ok(m::revert::Reply { unknown_: u() })
    }

    /// Two at a time. Without a search that has begun, it begins one.
    fn objects<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::objects::Request<'a>,
    ) -> Answer<'a, m::objects::Reply<'a>> {
        self.s.ask("objects", cx.deadline);
        let unlisted = self.s.c.unlisted.borrow();
        if req.from_start {
            let all = self.s.c.ids();
            self.s.search = Some(all.difference(&unlisted).copied().collect());
        }
        let left = self.s.search.as_mut().expect("a search from the start");
        self.found = left.split_off(left.len().saturating_sub(2));
        Ok(m::objects::Reply {
            objects: Seq::Slice(&self.found),
            done: left.is_empty(),
            missing: !unlisted.is_empty(),
            unknown_: u(),
        })
    }

    fn open_read_only<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::open_read_only::Request<'a>,
    ) -> Answer<'a, m::open_read_only::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("never asked")
    }

    fn attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::attribute::Request<'a>,
    ) -> Answer<'a, m::attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn set_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::set_attribute::Request<'a>,
    ) -> Answer<'a, m::set_attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn remove_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::remove_attribute::Request<'a>,
    ) -> Answer<'a, m::remove_attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::info::Request<'a>,
    ) -> Answer<'a, m::info::Reply<'a>> {
        panic!("never asked")
    }

    fn read_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::read_page::Request<'a>,
    ) -> Answer<'a, m::read_page::Reply<'a>> {
        panic!("never asked")
    }

    fn write_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::write_page::Request<'a>,
    ) -> Answer<'a, m::write_page::Reply<'a>> {
        panic!("never asked")
    }
}

impl sequence::Server for False {
    type Cap = CSlot;

    fn reserve<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: sequence::methods::reserve::Request<'a>,
    ) -> Result<sequence::methods::reserve::Reply<'a>, Fail<'a, se::Error<'a>>> {
        self.ask("reserve", cx.deadline);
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
        _: page_error::methods::page_error::Request<'a>,
    ) -> Result<page_error::methods::page_error::Reply<'a>, Fail<'a, pe::Error<'a>>> {
        panic!("never asked")
    }
}

/// The service's addresses. An access that would fault says that nothing is
/// there.
pub struct Hands {
    k: Thread,
    taken: [bool; PAGES.len()],
    /// Pages that never come, by the place and the number.
    pub never: Rc<RefCell<BTreeSet<(usize, u64)>>>,
    pub refuses: Rc<Cell<bool>>,
}

/// A window, and the place that it is at.
pub struct At(usize, Window);

impl Hands {
    fn comes(&self, w: &At, at: u64) -> bool {
        !self.never.borrow().contains(&(w.0, at / PAGE as u64))
    }
}

impl Maps for Hands {
    type Window = At;

    fn map(&mut self, place: usize, memory: CSlot, fetch: u64) -> Option<At> {
        assert_eq!(fetch, PAGE_LIMIT / 1_000_000, "a page's time, in ms");
        assert!(!self.taken[place], "two files at one place");
        if self.refuses.get() {
            return None;
        }
        let window = self.k.map(memory, 0, PAGES[place], true)?;
        self.taken[place] = true;
        Some(At(place, window))
    }

    fn unmap(&mut self, place: usize, window: At) {
        assert_eq!(place, window.0);
        self.taken[place] = false;
        self.k.unmap(&window.1);
    }

    fn read(&self, window: &At, at: u64, out: &mut [u8]) -> bool {
        self.comes(window, at) && window.1.read(at, out)
    }

    fn write(&self, window: &At, at: u64, octets: &[u8]) -> bool {
        // `Kernel::write` panics if the mapping is gone.
        let mut there = [0];
        self.read(window, at, &mut there) && self.k.write(&window.1, at, octets)
    }
}

pub type Files = Stored<'static, Thread, Hands>;

/// A node with the storage server, which can start again, and the service's
/// process.
pub struct World {
    pub node: Node,
    pub site: Rc<Site>,
    pub c: Rc<Control>,
    pub client: Process,
    pub grants: Grants,
    pub never: Rc<RefCell<BTreeSet<(usize, u64)>>>,
    pub refuses: Rc<Cell<bool>>,
}

impl World {
    /// The disk has a counter and nothing else.
    pub fn new() -> World {
        World::on(&Node::new())
    }

    pub fn on(node_: &Node) -> World {
        let site = Rc::new(Site::new(node_, &SERVED).offers(SEQUENCE));
        let c = Rc::<Control>::default();
        c.counters
            .borrow_mut()
            .insert(node().octets(), ObjectId::FIRST_MINTED - 1);
        start(&site, &c);
        let client = Process::new(node_);
        let slot = |n| client.k.slot(n);
        let grants = Grants {
            objects: slot(1),
            numbers: slot(2),
        };
        site.grant((&client.k, grants.objects));
        site.offered((&client.k, grants.numbers));
        World {
            node: node_.clone(),
            site,
            c,
            client,
            grants,
            never: Rc::default(),
            refuses: Rc::default(),
        }
    }

    pub fn hands(&self) -> Hands {
        Hands {
            k: self.client.k.clone(),
            taken: [false; PAGES.len()],
            never: self.never.clone(),
            refuses: self.refuses.clone(),
        }
    }

    /// The seam that is tested, in a new run of the service.
    pub fn stored(&self) -> Files {
        let mut stored = Stored::new(&self.client.caller(), self.grants, self.hands());
        stored.set_node(node());
        stored
    }

    /// The storage server starts again. What it hadn't committed is gone.
    pub fn restart(&self) {
        restart(&self.site, &self.c, &self.client.k);
    }

    /// Has it start again just before the `n`th next operation that `which`
    /// picks, which may go wrong besides.
    pub fn restart_before(&self, n: usize, which: fn(&Op) -> bool, fault: Option<Fault>) {
        let (site, c) = (self.site.clone(), self.c.clone());
        let k = self.client.k.clone();
        at_the(n, k.clone(), which, move || {
            restart(&site, &c, &k);
            fault
        });
    }

    /// The limit that the service gives a call to the storage server.
    pub fn until(&self) -> Time {
        now(&self.client.caller()).after(STORAGE_LIMIT)
    }

    pub fn disk(&self) -> Disk {
        self.c.disk.borrow().clone()
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }

    /// The object as it was last committed.
    pub fn stored_as(&self, id: &ObjectId) -> Option<Octets> {
        self.c.disk.borrow().get(&id.octets()).cloned()
    }

    /// Nothing is left of what the calls used, once the seam is gone.
    pub fn check(&self) {
        assert_eq!(self.client.space.unclosed(), 0);
        self.check_after_faults();
    }

    /// The same where a close may have failed, whose slot the process keeps.
    pub fn check_after_faults(&self) {
        assert_eq!(self.client.k.mappings(), 0);
        let lost = self.client.all - self.client.space.available();
        assert_eq!(lost, self.client.space.unclosed() as u64);
    }
}

type Hook = Box<dyn FnOnce() -> Option<Fault>>;

/// Runs `f` before the `n`th next operation that `which` picks, from 0.
pub fn at_the(
    n: usize,
    k: Thread,
    which: fn(&Op) -> bool,
    f: impl FnOnce() -> Option<Fault> + 'static,
) {
    fn hook(n: usize, k: Thread, which: fn(&Op) -> bool, f: Hook) {
        let again = k.clone();
        k.before(which, move || {
            if n == 0 {
                return f();
            }
            hook(n - 1, again, which, f);
            None
        });
    }
    hook(n, k, which, Box::new(f));
}

fn start(site: &Site, c: &Rc<Control>) {
    let c = c.clone();
    site.start(move |k| {
        *c.run.borrow_mut() = Some(k.clone());
        False {
            k: k.clone(),
            c,
            next: 0,
            search: None,
            session: None,
        }
    });
}

/// A new run, whose session for numbers the service's process gets in the old
/// one's place. In a node the root server starts the service again for that.
fn restart(site: &Site, c: &Rc<Control>, client: &Thread) {
    let open = std::mem::take(&mut *c.open.borrow_mut());
    let run = c.run.borrow_mut().take().expect("a run");
    if !c.lingers.get() {
        open.values().for_each(|open| run.destroy(open.at));
    }
    c.changed.borrow_mut().clear();
    c.offline.set(false);
    site.stop();
    start(site, c);
    assert!(client.delete(client.slot(2)));
    site.offered((client, client.slot(2)));
}
