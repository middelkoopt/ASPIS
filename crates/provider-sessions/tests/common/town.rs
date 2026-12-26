// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node with every server that the provider asks, and the provider's own
//! process, which has the grants that the boot manifest gives it.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;

use aspis_enforce::client::Client;
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_provider::outside::{Note, Outside};
use aspis_provider_sessions::{
    Control, Dates, Grants, KEYS_ROOM, KEYS_ROOM_PAGES, Keys, Needs, SET, Servers, Shared, Stored,
    Tree, now,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel as _, Long, Space,
    testing::{Node, Thread},
};
use aspis_tree_replica::{Bounds, Pins, Roots, Seen, Time, client::ROOM};
use aspis_x509::EnterpriseNumber;

use super::{
    authz_model::{papers, records},
    clock::Clock,
    desk::Desk,
    entropy::{self, Kept, View},
    keys::Keys as KeyService,
    outside,
    pdp::{PAGES as PDP_PAGES, Pdp},
    site::Process,
    stage::buffer,
    store::{Hands, Store},
};

/// 2027-01-15, after the committed certificates were made.
pub const DATE: i64 = papers::MADE + 14 * 86_400;
pub const SECOND: u64 = 1_000_000_000;

/// The node's authority.
pub fn authority() -> Uuid {
    Uuid::v8_from_hash(&[9; 16])
}

pub fn state() -> ObjectId {
    well_known::provider_state(authority()).unwrap()
}

/// A process with a table for a server with many sessions.
fn large(node: &Node) -> Process {
    let k = node.process();
    let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.many_slots())));
    Process {
        all: space.available(),
        k,
        space,
    }
}

type Tells = Box<dyn FnMut(Note)>;
pub type Together = Shared<'static, Thread, View, Kept>;
pub type Us = Servers<'static, 'static, Thread, Hands, View, Kept, Tells>;

/// The slots of the provider's process. A server takes 1, 2 and those from 30
/// on.
const STORE: u64 = 11;
const NUMBERS: u64 = 12;
const KEYS: u64 = 13;
const TREE: u64 = 14;
const TIME: u64 = 15;
const CONTROL: u64 = 16;
const PDP: u64 = 17;
/// The memory of its own long requests.
const SETS: u64 = 20;
const QUESTIONS: u64 = 21;

pub struct Town {
    pub node: Node,
    /// The provider's process. The entropy service's client is another, that of
    /// its own tests.
    pub us: Process,
    pub store: Store,
    pub keys: KeyService,
    pub clock: Clock,
    pub pdp: Pdp,
    pub entropy: Rc<entropy::World>,
    kept: Kept,
    /// Made when somebody asks for it: its signatures take long.
    desk: OnceCell<Desk>,
    pub notes: Rc<RefCell<Vec<Note>>>,
    pub refuses: Rc<Cell<bool>>,
}

impl Town {
    /// Ada's realm, whose tree nobody serves yet.
    pub fn without_tree() -> Town {
        let node = Node::new();
        let first = outside::World::new(1);
        let last = ObjectId::FIRST_MINTED - 1;
        let store = Store::on(
            &node,
            &state().octets(),
            first.store.clone(),
            authority(),
            last,
        );
        let keys = KeyService::on(&node, authority());
        let clock = Clock::on(&node, DATE);
        let pdp = Pdp::on(&node, DATE);
        let entropy = Rc::new(entropy::World::on(&node));
        entropy.c.open();
        let kept = Kept::new(&entropy);
        let town = Town {
            us: large(&node),
            node,
            store,
            keys,
            clock,
            pdp,
            entropy,
            kept,
            desk: OnceCell::new(),
            notes: Rc::default(),
            refuses: Rc::default(),
        };
        town.give();
        town
    }

    /// What the root server gives the provider's process.
    fn give(&self) {
        let to = |n| (&self.us.k, self.us.k.slot(n));
        self.store.grant(to(STORE));
        self.store.offered(to(NUMBERS));
        self.keys.grant(to(KEYS));
        self.clock.grant(to(TIME));
        self.clock.grant(to(CONTROL));
        self.pdp.grant(to(PDP));
        if let Some(desk) = self.desk.get() {
            desk.grant(to(TREE));
        }
    }

    /// The provider's process ended, and another one takes its place.
    pub fn next_process(&mut self) {
        self.us = large(&self.node);
        self.kept = Kept::new(&self.entropy);
        self.give();
    }

    /// The slot of the grant on the time service, which the enforcer has too.
    pub fn time(&self) -> CSlot {
        self.slot(TIME)
    }

    /// Ada's realm, at epoch 1.
    pub fn new() -> Town {
        let town = Town::without_tree();
        town.desk();
        town
    }

    pub fn desk(&self) -> &Desk {
        self.desk.get_or_init(|| {
            let first = outside::World::new(1);
            let desk = Desk::on(&self.node, &first.flat.records, DATE);
            desk.grant((&self.us.k, self.us.k.slot(TREE)));
            desk
        })
    }

    pub fn caller(&self) -> Caller<'static, Thread> {
        self.us.caller()
    }

    pub fn now(&self) -> Time {
        now(&self.caller())
    }

    /// So many seconds from now.
    pub fn within(&self, seconds: u64) -> Time {
        self.now().after(seconds * SECOND)
    }

    /// The date that the node has now.
    pub fn date(&self) -> i64 {
        DATE + (self.node.now() / 1_000) as i64
    }

    fn slot(&self, n: u64) -> CSlot {
        self.us.k.slot(n)
    }

    /// The memory for long requests is new in each run.
    fn free(&self, n: u64) {
        let at = self.slot(n);
        if self.us.k.holds(at).is_some() {
            assert!(self.us.k.revoke(at) && self.us.k.delete(at));
        }
    }

    /// What the provider shares with its enforcer, in a new run.
    pub fn shared(&self) -> &'static Together {
        self.free(QUESTIONS);
        let long = Long {
            copier: self.us.k.copier(PDP_PAGES as u64 + 1),
            answer: Vec::leak(vec![0; aspis_enforce::client::ROOM + 256]),
            out: Some(buffer(&self.us, QUESTIONS, PDP_PAGES)),
        };
        let policy = Client::new(self.caller(), self.slot(PDP), long);
        let random = self.entropy.random(&self.kept);
        Box::leak(Box::new(Shared::new(policy, random)))
    }

    /// The seam that is tested, in a new run of the provider.
    pub fn servers(&self, shared: &'static Together) -> Us {
        self.free(SETS);
        let k = &self.us.k;
        let caller = self.caller();
        // The grant's slot is empty as long as nobody serves the tree.
        let needs = Needs {
            grant: self.slot(TREE),
            answers: Vec::leak(vec![0; ROOM]),
            copier: k.copier(ROOM as u64 / 4_096 + 2),
            no_copier: k.copier(1),
            sets: buffer(&self.us, SETS, SET.div_ceil(4_096)),
        };
        let pins = Pins {
            realm: records::realm(),
            domain: papers::DOMAIN,
            root_certificate: papers::ROOT_CER,
            seen: Seen::default(),
        };
        let roots = |world| Roots::new(world, Some(EnterpriseNumber::example()), &pins, 1);
        let bounds = Bounds {
            nodes: 4_096,
            octets: 1 << 20,
        };
        let dates = Dates::new(&caller, self.slot(TIME));
        let tree = Tree::new(&caller, needs, dates, roots, bounds, 1).unwrap();
        let grants = Grants {
            object: self.slot(STORE),
            numbers: self.slot(NUMBERS),
        };
        let hands = Hands {
            k: k.clone(),
            refuses: self.refuses.clone(),
        };
        let room = Vec::leak(vec![0; KEYS_ROOM]);
        let notes = self.notes.clone();
        Servers {
            shared,
            tree,
            keys: Keys::new(&caller, self.slot(KEYS), k.copier(KEYS_ROOM_PAGES), room),
            stored: Stored::new(&caller, grants, hands),
            control: Control::new(&caller, self.slot(CONTROL)),
            note: Box::new(move |note| notes.borrow_mut().push(note)),
            caller,
        }
    }

    /// The same, with nothing that anybody else shares.
    pub fn outside(&self) -> Us {
        self.servers(self.shared())
    }

    /// One that has read the tree.
    pub fn outside_with_tree(&self) -> Us {
        self.desk();
        let mut us = self.outside();
        assert!(us.reach(1, self.within(30)), "{:?}", us.tree.trouble());
        us
    }

    /// The storage server starts again. The root server then gives the
    /// provider another session for numbers, which only the provider's next run
    /// has.
    pub fn numbers_again(&self) {
        let at = self.slot(NUMBERS);
        assert!(self.us.k.delete(at));
        self.store.offered((&self.us.k, at));
    }

    pub fn state(&self) -> ObjectId {
        state()
    }
}

impl Drop for Town {
    /// The node and its servers have each other, so neither would ever go.
    fn drop(&mut self) {
        self.node.end();
    }
}
