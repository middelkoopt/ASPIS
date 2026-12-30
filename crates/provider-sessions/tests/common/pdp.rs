// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false policy decision point on the fake kernel. What it says is decided by
//! the town of aspis-enforce's tests.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_authzen::TreeKey;
use aspis_call::{
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
};
use aspis_enforce::Pdp as _;
use aspis_interfaces::aspis::pdp::v1::{
    self as pdp,
    errors::{Error, detail},
    methods::{
        begin_again, done, evaluate, evaluations, fates, newest, place, realm, remove,
        search_action, search_subject, wait_points,
    },
    types::{Fate, Fault as Wrong, TokenKey},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Node, Thread},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Array, Bytes, Seq, Unknown},
};

use super::{
    manager::{Eyes, HZ, NOON, Town},
    site::{self, Itself, Site},
};

static SERVED: [Served; 1] = [Served {
    meta: &pdp::META,
    highest_minor: pdp::MINOR,
}];

/// The pages of a long message.
pub const PAGES: usize = 17;

fn u() -> Unknown<'static> {
    Unknown::default()
}

pub struct Control {
    pub town: Rc<RefCell<Town>>,
    /// It has no time for anybody.
    pub busy: Cell<bool>,
    pub takes: Cell<u64>,
    pub asked: RefCell<Vec<&'static str>>,
    /// The run's eventcount, and whose it is.
    changed: RefCell<Option<(Thread, CSlot)>>,
}

struct False {
    k: Thread,
    c: Rc<Control>,
    eyes: Eyes,
    changed: CSlot,
    paths: Vec<Fate>,
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

impl False {
    /// The town's clock is the node's.
    fn begin<'a>(&self, what: &'static str) -> Answer<'a, ()> {
        self.c.asked.borrow_mut().push(what);
        self.c.town.borrow_mut().now = self.k.now() * (HZ / 1_000);
        if self.c.busy.get() {
            let e = RpcError::Overloaded(rpc::Overloaded { unknown_: u() });
            return Err(Fail::rpc(e));
        }
        Ok(())
    }
}

/// The town never fails by itself here.
fn no<'a>(_: aspis_enforce::Away) -> Fail<'a, Error<'a>> {
    let fault = Wrong(1);
    Fail::app(Error::BadRequest(detail::BadRequest {
        fault,
        unknown_: u(),
    }))
}

/// Methods that no manager without directories calls.
macro_rules! never {
    ($($method:ident)*) => {
        $(fn $method<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: $method::Request<'a>,
        ) -> Answer<'a, $method::Reply<'a>> {
            panic!("never asked")
        })*
    };
}

impl pdp::Server for False {
    type Cap = CSlot;

    fn evaluations<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: evaluations::Request<'a>,
    ) -> Answer<'a, evaluations::Reply<'a>> {
        self.begin("evaluations")?;
        let answer = self.eyes.evaluations(&req.request).map_err(no)?;
        Ok(evaluations::Reply {
            answer: answer.into(),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: wait_points::Request<'a>,
    ) -> Answer<'a, wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        self.begin("wait_points")?;
        self.eyes.connect().map_err(no)?;
        Ok(wait_points::Reply {
            changed: CapArg::Share(&self.changed),
            unknown_: u(),
        })
    }

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: newest::Request<'a>,
    ) -> Answer<'a, newest::Reply<'a>> {
        self.begin("newest")?;
        let newest = self.eyes.newest().map_err(no)?;
        Ok(newest::Reply {
            epoch: newest.epoch,
            root: Array(Seq::from(&*Vec::leak(newest.root.to_vec()))),
            age: newest.age,
            staleness: newest.staleness,
            moves: newest.moves,
            unknown_: u(),
        })
    }

    fn fates<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: fates::Request<'a>,
    ) -> Answer<'a, fates::Reply<'a>> {
        self.begin("fates")?;
        let path = |p: Array<'_, u8, 33>| {
            let octets: Vec<u8> = p.0.iter().collect();
            TreeKey(octets.try_into().unwrap())
        };
        let paths: Vec<_> = req.paths.iter().map(path).collect();
        let said = self.eyes.fates(req.since, &paths).map_err(no)?;
        self.paths = said.fates;
        Ok(fates::Reply {
            epoch: said.epoch,
            rules: said.rules,
            fates: Seq::from(&self.paths[..]),
            unknown_: u(),
        })
    }

    fn realm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: realm::Request<'a>,
    ) -> Answer<'a, realm::Reply<'a>> {
        self.begin("realm")?;
        let said = self.eyes.realm().map_err(no)?;
        let keys = said.keys.into_iter().enumerate().map(|(i, key)| TokenKey {
            slot: i as u8 + 1,
            key: Bytes::from(&*Vec::leak(key)),
            unknown_: u(),
        });
        Ok(realm::Reply {
            epoch: said.epoch,
            domain: (&*String::leak(said.domain)).into(),
            keys: Seq::from(&*Vec::leak(keys.collect())),
            unknown_: u(),
        })
    }

    never! { evaluate search_subject search_action begin_again place remove done }
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.k.node().pass(self.c.takes.get());
        pdp::dispatch(self, req, resp);
    }
}

#[derive(Clone)]
pub struct Pdp {
    site: Rc<Site>,
    pub c: Rc<Control>,
}

impl Pdp {
    /// Over the town, in which it was this date at the count 0.
    pub fn on(node: &Node, date: i64) -> Pdp {
        let town = Town::new();
        town.borrow_mut().shift = date - NOON as i64;
        let pdp = Pdp {
            site: Rc::new(Site::new(node, &SERVED).buffers(PAGES)),
            c: Rc::new(Control {
                town,
                busy: Cell::new(false),
                takes: Cell::new(0),
                asked: RefCell::default(),
                changed: RefCell::default(),
            }),
        };
        pdp.start();
        pdp
    }

    fn start(&self) {
        let c = self.c.clone();
        self.site.start(move |k| {
            let changed = k.slot(3);
            k.eventcount(changed);
            *c.changed.borrow_mut() = Some((k.clone(), changed));
            False {
                k: k.clone(),
                eyes: Eyes(c.town.clone(), String::new()),
                c,
                changed,
                paths: Vec::new(),
            }
        });
    }

    pub fn grant(&self, to: (&Thread, CSlot)) {
        self.site.grant(to);
    }

    pub fn restart(&self) {
        self.stop();
        self.c.town.borrow_mut().restart();
        self.start();
    }

    /// It ends, and nobody starts it. Whoever calls it waits.
    pub fn stop(&self) {
        // The kernel takes a process's objects with it, whoever has a capability
        // to one. That is how a client sees that the run is over.
        let (k, changed) = self.c.changed.take().expect("a run");
        assert!(k.revoke(changed));
        self.site.stop();
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }
}
