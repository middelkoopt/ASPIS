// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false time service on the fake kernel: the date, and what sets it.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_call::{
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
};
use aspis_interfaces::aspis::time::{
    control::v1::{self as control, errors as ce, methods as cm, types as ct},
    v1::{self as time, errors as te, methods as tm, types::State},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Node, Thread},
};
use aspis_time::Date;
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Str, Unknown},
};

use super::site::{self, Itself, Site};

static SERVED: [Served; 2] = [
    Served {
        meta: &time::META,
        highest_minor: 0,
    },
    Served {
        meta: &control::META,
        highest_minor: 0,
    },
];

/// All that the provider's grant for the clock allows.
static GROUPS: [Str<'static>; 1] = [Str::Borrowed("confirm")];

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// How the service refuses what a person says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    BeforeBuild(i64),
    BeforeFloor(i64),
    BadMoment,
    Loading,
    ClockMoved,
}

#[derive(Default)]
pub struct Control {
    /// The date in seconds, at the count 0. None: nobody has set it.
    pub date: Cell<Option<i64>>,
    /// What the hardware clock says at the count 0, if there is one.
    pub hardware: Cell<Option<i64>>,
    pub refuses: Cell<Option<No>>,
    /// Each date that was confirmed, with its moment.
    pub confirms: RefCell<Vec<(i64, u32, u64, bool)>>,
    pub takes: Cell<u64>,
    pub asked: RefCell<Vec<&'static str>>,
}

struct False {
    k: Thread,
    c: Rc<Control>,
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        &Itself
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
            0 => time::dispatch(self, req, resp),
            _ => control::dispatch(self, req, resp),
        }
    }
}

impl time::Server for False {
    type Cap = CSlot;

    fn now<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tm::now::Request<'a>,
    ) -> Result<tm::now::Reply<'a>, Fail<'a, te::Error<'a>>> {
        self.c.asked.borrow_mut().push("now");
        let Some(date) = self.c.date.get() else {
            return Err(Fail::app(te::Error::NoTime(te::detail::NoTime {
                state: State::UNSET,
                unknown_: u(),
            })));
        };
        let passed = self.k.now() * 1_000_000;
        Ok(tm::now::Reply {
            time: Date::new(date, 0).unwrap().plus(passed).unwrap().into(),
            uncertainty: 1_000_000_000,
            hops: 0,
            unknown_: u(),
        })
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tm::status::Request<'a>,
    ) -> Result<tm::status::Reply<'a>, Fail<'a, te::Error<'a>>> {
        panic!("never asked")
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: tm::wait_points::Request<'a>,
    ) -> Result<tm::wait_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, te::Error<'a>>> {
        panic!("never asked")
    }
}

type Said<'a, R> = Result<R, Fail<'a, ce::Error<'a>>>;

/// Methods that the provider has no right to.
macro_rules! never {
    ($($method:ident)*) => {
        $(fn $method<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: cm::$method::Request<'a>,
        ) -> Said<'a, cm::$method::Reply<'a>> {
            panic!("never asked")
        })*
    };
}

fn on_the_wire(seconds: i64) -> ct::u1::Date {
    ct::u1::Date { seconds, nanos: 0 }
}

impl control::Server for False {
    type Cap = CSlot;

    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: cm::clock::Request<'a>,
    ) -> Said<'a, cm::clock::Reply<'a>> {
        self.c.asked.borrow_mut().push("clock");
        let now = self.k.now();
        let time = self.c.hardware.get();
        Ok(cm::clock::Reply {
            time: time.map(|at_zero| on_the_wire(at_zero + (now / 1_000) as i64)),
            at: now,
            trusted: false,
            problem: None,
            store: ct::StoreState::LOADING,
            confirmed: 0,
            durable: 0,
            trust_stored: false,
            by_person: 0,
            network: ct::NetworkState::ABSENT,
            hops: 0,
            unknown_: u(),
        })
    }

    fn confirm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: cm::confirm::Request<'a>,
    ) -> Said<'a, cm::confirm::Reply<'a>> {
        self.c.asked.borrow_mut().push("confirm");
        if let Some(no) = self.c.refuses.get() {
            use ce::{Error, detail as d};
            return Err(Fail::app(match no {
                No::BeforeBuild(build) => Error::BeforeBuild(d::BeforeBuild {
                    build: on_the_wire(build),
                    unknown_: u(),
                }),
                No::BeforeFloor(floor) => Error::BeforeFloor(d::BeforeFloor {
                    floor: on_the_wire(floor),
                    unknown_: u(),
                }),
                No::BadMoment => Error::BadMoment(d::BadMoment { unknown_: u() }),
                No::Loading => Error::Loading(d::Loading { unknown_: u() }),
                No::ClockMoved => Error::ClockMoved(d::ClockMoved { unknown_: u() }),
            }));
        }
        let said = (req.time.seconds, req.time.nanos, req.at, req.go_back);
        self.c.confirms.borrow_mut().push(said);
        self.c
            .date
            .set(Some(req.time.seconds - (req.at / 1_000) as i64));
        Ok(cm::confirm::Reply {
            number: 1,
            unknown_: u(),
        })
    }

    never! { submit agreed trying realm_says }
}

#[derive(Clone)]
pub struct Clock {
    site: Rc<Site>,
    pub c: Rc<Control>,
}

impl Clock {
    /// It was this date at the count 0, and the hardware clock says so too.
    pub fn on(node: &Node, date: i64) -> Clock {
        let clock = Clock {
            site: Rc::new(Site::new(node, &SERVED).groups(&GROUPS)),
            c: Rc::default(),
        };
        clock.c.date.set(Some(date));
        clock.c.hardware.set(Some(date));
        clock.start();
        clock
    }

    fn start(&self) {
        let c = self.c.clone();
        self.site.start(move |k| False { k: k.clone(), c });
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
