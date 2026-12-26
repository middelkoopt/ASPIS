// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real authorization service on the fake kernel, over the machine of its
//! own tests, with the realm that the provider's tests have. Its signatures
//! are real, since a replica believes no others.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use aspis_authz::{Authz, Composite, service::Next};
use aspis_authz_sessions::wire::{
    ANSWER, BUFFER, Binds, Clients, LIFECYCLE, LIMITS, REQUEST, SERVED, SHARES, Serve,
};
use aspis_call::{
    authorize::Objects,
    server::{Host, Service},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    authz::v1::{self as authz, methods::submit, types::Role},
    tree::v1 as tree,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Turn,
    testing::{EVENTCOUNT, Node, Thread},
};
use aspis_tree::{Hash, Key, Path, hash};
use idl_rt::{
    cap::Rights,
    channel::{Request, Responder},
    wire::{DecodeCx, Mode, decode_all},
};

use super::{
    authz_model::{
        Bound,
        model::{real, started},
        papers,
        records::{Ask, Asks, issuer_head, issuer_path, realm, realm_record},
        sim::Machine,
    },
    site::Process,
    stage::{Grant, Sizes, Stage},
};

/// A count of the node's, in the machine's nanoseconds.
const COUNT: u64 = 1_000_000;

/// The provider's grant is one for both interfaces.
static GRANTS: [Grant; 2] = [
    Grant {
        role: Some(Role::PROVIDER.0 | Role::REPLICA.0),
        label: "provider",
        allows: &[(&authz::META, None), (&tree::META, None)],
    },
    // Another program that writes people, and whose sets come in between.
    Grant {
        role: Some(Role::REGISTRY.0),
        label: "registry",
        allows: &[(&authz::META, None), (&tree::META, None)],
    },
];

/// What the test tells the service.
#[derive(Default)]
pub struct Control {
    /// Each request takes this many counts.
    pub takes: Cell<u64>,
    /// How often each method was asked for, by its interface's place.
    pub asked: RefCell<BTreeMap<(u8, u16), u32>>,
    /// The tree's records, as the sets that were made left them.
    pub records: RefCell<BTreeMap<Path, Vec<u8>>>,
    /// Which of them the provider changed.
    pub changed: RefCell<Vec<Path>>,
}

impl Control {
    /// Remembers what a set changed.
    fn made(&self, body: &[u8]) {
        let mut cx = DecodeCx::new(authz::MINOR, Mode::Strict, 0);
        let set = decode_all(body, &mut cx, submit::Request::decode).unwrap();
        let octets: Vec<u8> = set.records.to_vec();
        let mut octets = &octets[..];
        let is_providers = set.next.is_some();
        for change in set.changes.iter() {
            let authz::types::Change::Put(put) = change else {
                panic!("nobody here takes anything away")
            };
            let path: Vec<u8> = put.path.0.iter().collect();
            let path = Path::new(path[0], path[1..].try_into().unwrap()).unwrap();
            let (record, rest) = octets.split_at(put.length as usize);
            octets = rest;
            self.records.borrow_mut().insert(path, record.to_vec());
            if is_providers {
                self.changed.borrow_mut().push(path);
            }
        }
    }
}

struct Timed {
    serve: Serve<'static, Machine, Composite>,
    machine: Machine,
    k: Thread,
    c: Rc<Control>,
}

impl Timed {
    fn epoch(&self) -> Option<u64> {
        let state = self.machine.look().durable_state();
        state.map(|state| state.epoch())
    }

    fn begin(&self) {
        let mut sim = self.machine.sim();
        sim.now = sim.now.max(self.k.node().now() * COUNT);
        sim.begin_turn();
    }

    /// The service's own work, until it has none. The machine's clock goes on
    /// for as long as it wants to wait.
    fn work(&mut self) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            self.begin();
            let next = self.serve.work();
            self.machine.sim().end_turn();
            match next {
                Next::Now => {}
                Next::At(at) => {
                    let mut sim = self.machine.sim();
                    sim.now = sim.now.max(at.0);
                }
                Next::Idle(_) => return,
            }
        }
    }
}

impl Source for Timed {
    fn pull(&mut self, a: u64, b: u64, w: &mut BatchWriter<'_>) -> Pulled {
        self.serve.pull(a, b, w)
    }

    fn ended(&mut self, n: u64) {
        self.serve.ended(n);
    }
}

impl Service<CSlot> for Timed {
    fn objects(&self) -> &dyn Objects {
        self.serve.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.k.node().pass(self.c.takes.get());
        let mut asked = self.c.asked.borrow_mut();
        *asked.entry((served, req.method)).or_default() += 1;
        drop(asked);
        self.begin();
        let is_set = served == 0 && req.method == submit::NUMBER;
        let body = is_set.then(|| req.body.to_vec());
        let before = self.epoch();
        self.serve.dispatch(host, served, req, resp);
        self.machine.sim().end_turn();
        if let Some(body) = body.filter(|_| self.epoch() != before) {
            self.c.made(&body);
        }
    }
}

#[derive(Clone)]
pub struct Desk {
    stage: Rc<Stage>,
    pub machine: Machine,
    pub c: Rc<Control>,
}

impl Desk {
    /// A realm with these records at epoch 1, on a node whose date was `date`
    /// at the count 0.
    pub fn on(node: &Node, records: &BTreeMap<Path, Vec<u8>>, date: i64) -> Desk {
        let desk = Desk {
            stage: Rc::new(Stage::new(node)),
            machine: Machine::new(1, real(papers::TREE)),
            c: Rc::default(),
        };
        desk.machine.sim().date = Some(date);
        let mut all = records.clone();
        all.insert(Key::Realm.path(), realm_record(realm(), 365));
        all.insert(issuer_path(realm()), issuer_head(realm()));
        *desk.c.records.borrow_mut() = all.clone();
        let set = Asks::new(all.into_iter().map(|(path, r)| Ask::put(path, r, None)));
        let mut first = started::<Composite>(&desk.machine);
        desk.idle(&mut first);
        assert_eq!(set.found(&mut first), Ok(1));
        desk.idle(&mut first);
        drop(first);
        desk.machine.sim().crash(false);
        desk.start();
        desk
    }

    fn idle(&self, service: &mut Authz<Machine, Composite>) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            self.machine.sim().begin_turn();
            let next = service.background();
            self.machine.sim().end_turn();
            match next {
                Next::Now => {}
                Next::At(at) => self.machine.sim().now = at.0,
                Next::Idle(_) => return,
            }
        }
    }

    fn start(&self) {
        let us = Process::new(&self.stage.node);
        let changed = us.k.slot(3);
        us.k.object(changed, EVENTCOUNT, Rights(15), false);
        let clients: &'static Clients = Box::leak(Box::default());
        let mut service = Timed {
            serve: Serve::new(started(&self.machine), clients, changed),
            machine: self.machine.clone(),
            k: us.k.clone(),
            c: self.c.clone(),
        };
        service.work();
        let sizes = Sizes {
            limits: LIMITS,
            served: &SERVED,
            shares: SHARES,
            buffer: BUFFER,
            request: REQUEST,
            answer: ANSWER,
            offers: LIFECYCLE,
        };
        let after = |service: &mut Timed, turn: &Turn, _: &mut [u8]| {
            if matches!(turn, Turn::Message) {
                service.work();
            }
        };
        self.stage.start::<_, _, 6, 8, 53, 1, 64, 0>(
            &us,
            &sizes,
            Binds(clients),
            &GRANTS,
            service,
            after,
        );
    }

    /// The service starts again, with what it had committed.
    pub fn restart(&self) {
        self.stop();
        self.start();
    }

    /// It ends, and nobody starts it.
    pub fn stop(&self) {
        self.stage.stop();
        self.machine.sim().crash(false);
    }

    pub fn starts(&self) {
        self.start();
    }

    pub fn grant(&self, to: (&Thread, CSlot)) {
        self.stage.grant(0, to);
    }

    /// The registry's grant.
    pub fn registry(&self, to: (&Thread, CSlot)) {
        self.stage.grant(1, to);
    }

    pub fn epoch(&self) -> u64 {
        self.machine.look().durable_state().unwrap().epoch()
    }

    pub fn asked(&self, served: u8, method: u16) -> u32 {
        let asked = self.c.asked.borrow();
        asked.get(&(served, method)).copied().unwrap_or(0)
    }
}

pub fn hash_of(record: &[u8]) -> Hash {
    hash::record(record)
}

/// Another program, which hands in one record at a time. It gives the epoch, or
/// 0 if the service refused.
pub fn registry(town: &super::town::Town) -> impl FnMut(Path, Vec<u8>) -> u64 + use<> {
    use aspis_session::{Binder, Until, Want};
    let other = Process::new(&town.node);
    let at = other.k.slot(1);
    town.desk().registry((&other.k, at));
    let caller = other.caller();
    let mut session = Binder::new(&caller, at)
        .bind_with::<16_384>(&Want::all(&authz::META, "registry"), Until::Never)
        .unwrap();
    session.set_long(Some(aspis_session::Long {
        copier: other.k.copier(2),
        answer: &mut [],
        out: Some(super::stage::buffer(&other, 9, 4)),
    }));
    let mut client = authz::Client { channel: session };
    move |path, record| {
        let set = Asks::new([Ask::put(path, record, None)]);
        let (changes, records) = (set.types(), set.records());
        let request = authz::methods::submit::Request {
            changes: idl_rt::view::Seq::from(&changes[..]),
            records: idl_rt::view::Bytes::from(&records[..]),
            next: None,
            actor: None,
            unknown_: idl_rt::view::Unknown::default(),
        };
        let opts = idl_rt::channel::CallOptions::new(Until::Never.deadline());
        client.submit(&opts, request).map_or(0, |r| r.epoch)
    }
}
