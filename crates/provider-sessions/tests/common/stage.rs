// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server of the call runtime's on the fake kernel with an authorizer, a loop
//! and grants of its own, where [`Site`](super::site::Site) has one for all. It
//! can start again: the endpoint and the grants outlive a run.

use std::cell::{Cell, RefCell};

use aspis_call::{
    MAX_INLINE,
    authorize::Authorizer,
    grants::Groups,
    limits::{Limits, Served, Table},
    loans::Loan,
    server::{Issue, Service},
    session::Object,
};
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Buffer, Kernel as _, LongParts, Parts, Server, Session, Stop, Turn, Until,
    testing::{Node, Thread},
};
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    meta::InterfaceMeta,
    view::{Seq, Str, Unknown},
};

use super::site::Process;

/// What a server needs besides its service.
pub struct Sizes {
    pub limits: Limits,
    pub served: &'static [Served],
    pub shares: Table,
    /// The octets of a buffer, of the room for long requests, and of the loop's
    /// buffer.
    pub buffer: usize,
    pub request: usize,
    pub answer: usize,
    /// Which interface each run offers a session of.
    pub offers: u8,
}

/// An interface that a grant allows, with its groups if not all.
pub type Allows = (&'static InterfaceMeta, Option<&'static [Str<'static>]>);

/// A grant, whose number is its place from 1 on.
pub struct Grant {
    pub role: Option<u32>,
    pub label: &'static str,
    pub allows: &'static [Allows],
}

/// Where the root server keeps things.
const ENDPOINT: u64 = 1;
const OFFERED: u64 = 2;
/// The first grant.
const FIRST: u64 = 10;
/// The first buffer of a run.
const BUFFERS: u64 = 30;

pub struct Stage {
    pub node: Node,
    root: Process,
    epoch: Cell<u16>,
    run: RefCell<Option<Thread>>,
}

impl Stage {
    pub fn new(node: &Node) -> Stage {
        let root = Process::new(node);
        root.k.endpoint(root.k.slot(ENDPOINT));
        Stage {
            node: node.clone(),
            root,
            epoch: Cell::new(0),
            run: RefCell::new(None),
        }
    }

    /// Starts a run in the process `us`, whose slots 1, 2 and from 30 on it
    /// takes. `after` is what the program's loop does after each turn.
    pub fn start<
        U: Authorizer + 'static,
        V: Service<CSlot> + 'static,
        const G: usize,
        const A: usize,
        const N: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &self,
        us: &Process,
        sizes: &Sizes,
        who: U,
        grants: &[Grant],
        mut service: V,
        mut after: impl FnMut(&mut V, &Turn, &mut [u8]) + 'static,
    ) {
        let k = us.k.clone();
        let (endpoint, reply) = (k.slot(1), k.slot(2));
        let from = (&self.root.k, self.root.k.slot(ENDPOINT));
        self.node.give(from, (&k, endpoint), Rights(15), 0);
        k.reply_object(reply);
        self.epoch.set(self.epoch.get() + 1);
        let pages = sizes.buffer.div_ceil(4_096);
        let buffers = (0..u64::from(sizes.shares.total)).map(|i| buffer(us, BUFFERS + i, pages));
        let buffers: Vec<_> = buffers.collect();
        let long = LongParts {
            copier: k.copier(sizes.request.div_ceil(4_096) as u64 + 1),
            room: Vec::leak(vec![0; sizes.request]),
            loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
            buffers: Vec::leak(buffers),
            shares: sizes.shares,
        };
        let parts = Parts {
            endpoint,
            reply,
            limits: sizes.limits,
            epoch: self.epoch.get(),
            served: sizes.served,
            long: Some(long),
        };
        let caller = us.caller();
        let mut server =
            Server::<'static, Thread, U, G, A, N, S, CELLS, MARKS>::start(parts, &caller, who)
                .unwrap();
        let (core, port) = server.split();
        let minter = core.issue_minter(port).unwrap().cap;
        let payer = core.open_account().unwrap();
        let issue = Issue {
            served: sizes.offers,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "root-server",
        };
        let offered = core.issue(payer, issue, port).unwrap().cap;
        let kept = self.root.k.slot(OFFERED);
        self.root.k.delete(kept);
        self.node
            .give((&k, offered), (&self.root.k, kept), Rights(15), 0);
        us.space.discard(&k, offered);

        let mut buf = vec![0; sizes.answer.max(MAX_INLINE)];
        self.node.serve(&k, endpoint, move || {
            loop {
                let turn = server.turn(&mut service, &mut buf);
                match turn {
                    Turn::Stop(Stop::Canceled) => return,
                    Turn::Stop(why) => panic!("{why:?}"),
                    turn => after(&mut service, &turn, &mut buf),
                }
            }
        });
        self.mint((&k, minter), grants);
        us.space.discard(&k, minter);
        *self.run.borrow_mut() = Some(k);
    }

    fn mint(&self, minter: (&Thread, CSlot), all: &[Grant]) {
        let (root, space) = (&self.root.k, self.root.space);
        let at = space.alloc().unwrap();
        self.node.give(minter, (root, at), Rights(15), 0);
        let mut to = grants::Client {
            channel: Session::<_>::new(&self.root.caller(), at, grants::MINOR),
        };
        let now = CallOptions::new(Until::Never.deadline());
        for (i, grant) in all.iter().enumerate() {
            let number = i as u32 + 1;
            let req = minting::mint::Request {
                number,
                object: None,
                role: grant.role,
                label: grant.label.into(),
                remote: false,
                unknown_: Unknown::default(),
            };
            let mut got = to.mint(&now, req).unwrap();
            let cap = got.caps.take(got.reply.grant).unwrap();
            for (meta, groups) in grant.allows {
                let req = minting::allow::Request {
                    number,
                    allows: grants::types::Allowed {
                        interface: meta.id,
                        major: meta.major,
                        groups: groups.map(Seq::Slice),
                        unknown_: Unknown::default(),
                    },
                    unknown_: Unknown::default(),
                };
                to.allow(&now, req).unwrap();
            }
            let kept = root.slot(FIRST + i as u64);
            if root.holds(kept).is_none() {
                root.move_to(cap, kept).unwrap();
                space.free(cap);
            } else {
                space.discard(root, cap);
            }
        }
    }

    /// The run ends, and all that its process has goes with it.
    pub fn stop(&self) {
        let k = self.run.borrow_mut().take().expect("a run");
        let endpoint = k.slot(1);
        self.node.stop(&k, endpoint);
        for address in k.full() {
            assert!(k.delete(CSlot {
                address,
                ..endpoint
            }));
        }
    }

    /// Gives the grant at this place, from 0 on, to a process.
    pub fn grant(&self, place: u64, to: (&Thread, CSlot)) {
        let from = (&self.root.k, self.root.k.slot(FIRST + place));
        self.node.give(from, to, Rights(15), 0);
    }

    /// Gives a process the session that the run offers.
    pub fn offered(&self, to: (&Thread, CSlot)) {
        let from = (&self.root.k, self.root.k.slot(OFFERED));
        self.node.give(from, to, Rights(15), 0);
    }
}

/// A buffer of so many pages, whose memory is in this slot.
pub fn buffer(of: &Process, slot: u64, pages: usize) -> Buffer<'static, Thread> {
    let at = of.k.slot(slot);
    of.k.memory(at, pages);
    let window = of.k.map(at, 0, pages as u64, true).unwrap();
    Buffer::new(&of.k, of.space, at, window).unwrap()
}
