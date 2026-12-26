// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider as a server on the fake kernel, joined as its program joins
//! it, and the programs that call it.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_enforce::{Bounds, Config, Enforcer, client::Clock};
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle, login::v1 as login, people::v1 as people,
};
use aspis_object_id::{ObjectId, well_known};
use aspis_provider::{Program as Known, Provider};
use aspis_provider_sessions::{
    Gate,
    policy::{People, Shared as SharedPolicy},
    wire::{ANSWER, BUFFER, LIFECYCLE, LIMITS, REQUEST, SERVED, SHARES, Serve, Sessions, roles},
};
use aspis_seal::SealCost;
use aspis_session::{
    Binder, Kernel, Long, NotBound, Session, TokenBinder, Turn, Until, Want,
    shown::{self, Ask, NotShown, Prover, Purpose, Shown},
    testing::Thread,
};
use aspis_token::{Bind, ProofSpec, Request, TokenHash, TokenId, Word};
use idl_rt::{
    channel::CallOptions,
    meta::InterfaceMeta,
    view::{Str, Unknown},
};

use super::{
    manager::sign,
    outside::{self, PAD_ROLE, PROGRAM_KEY, public, tree},
    site::{Process, T},
    stage::{Grant, Sizes, Stage, buffer},
    town::{Town, Us},
};

/// A role that isn't a program's, though its grant allows a login.
pub const ANOTHER_ROLE: u32 = 9;

/// The grants, by their places.
pub const PAD: u64 = 0;
pub const SHELL: u64 = 1;
pub const STRANGER: u64 = 2;
pub const NOBODY: u64 = 3;
static GRANTS: [Grant; 4] = [
    Grant {
        role: Some(PAD_ROLE),
        label: "pad",
        allows: &[(&login::META, None), (&people::META, None)],
    },
    Grant {
        role: None,
        label: "shell",
        allows: &[(&people::META, None)],
    },
    Grant {
        role: Some(ANOTHER_ROLE),
        label: "stranger",
        allows: &[(&login::META, None), (&people::META, None)],
    },
    Grant {
        role: None,
        label: "nobody",
        allows: &[(&login::META, None), (&people::META, None)],
    },
];

thread_local! {
    /// How often the program's function that clears ran.
    pub static CLEARED: Cell<u32> = const { Cell::new(0) };
}

fn clear() {
    CLEARED.set(CLEARED.get() + 1);
}

type Serves = Serve<'static, Us>;

/// The provider's own work, until it has none that is due.
fn works(serve: &mut Serves, k: &Thread) {
    for _ in 0..2_000 {
        let next = serve.work();
        if next.0 / 1_000_000 > k.now() {
            return;
        }
    }
    panic!("it never comes to rest");
}

/// The program, as a program is that never gets to do anything without a
/// message. Between two messages a test has it work ([`Serving::idle`]).
pub struct Serving {
    pub town: Town,
    stage: Stage,
    serve: Rc<RefCell<Option<Serves>>>,
}

/// The service in the loop's hands. The test can have it in between.
struct Lent(Rc<RefCell<Option<Serves>>>);

impl aspis_call::streams::Source for Lent {
    fn pull(
        &mut self,
        _: u64,
        _: u64,
        _: &mut aspis_call::stream::BatchWriter<'_>,
    ) -> aspis_call::streams::Pulled {
        panic!("there is no stream")
    }

    fn ended(&mut self, _: u64) {}
}

/// As [`Serve`] has it.
impl aspis_call::authorize::Objects for Lent {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<aspis_call::session::Object> {
        self.0.borrow().as_ref().unwrap().resolve(object)
    }
}

impl aspis_call::server::Service<aspis_rt::slots::CSlot> for Lent {
    fn objects(&self) -> &dyn aspis_call::authorize::Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn aspis_call::server::Host<aspis_rt::slots::CSlot>,
        served: u8,
        req: idl_rt::channel::Request<'_, aspis_rt::slots::CSlot>,
        resp: &mut dyn idl_rt::channel::Responder<Cap = aspis_rt::slots::CSlot>,
    ) {
        let mut serve = self.0.borrow_mut();
        serve.as_mut().unwrap().dispatch(host, served, req, resp);
    }
}

pub fn programs() -> Vec<Known> {
    vec![Known {
        role: PAD_ROLE,
        principal: outside::program(),
    }]
}

impl Serving {
    /// The provider serves Ada's realm, and has read what it has to.
    pub fn new() -> Serving {
        let town = Town::new();
        {
            let mut policy = town.pdp.c.town.borrow_mut();
            policy.put(aspis_enforce::principal(&outside::ada()));
            policy.put(aspis_enforce::principal(&outside::program()));
            policy.right(50, outside::ada(), well_known::people_type(), false);
        }
        let mut serving = Serving {
            stage: Stage::new(&town.node),
            town,
            serve: Rc::default(),
        };
        serving.start();
        serving.idle(20);
        serving
    }

    fn start(&mut self) {
        let town = &self.town;
        let shared = town.shared();
        let servers = town.servers(shared);
        let programs = programs();
        let roles = roles(&programs);
        let caller = town.caller();
        let config = Config {
            timing: T,
            node: tree::node(1),
            trusted: roles.clone(),
            bounds: Bounds::DEFAULT,
        };
        let draws = caller.clone();
        let clock = Clock::new(caller, town.time(), move || shared.word(&draws));
        let policy = SharedPolicy::new(&shared.policy);
        let guard = Enforcer::new(config, clock, policy, People).unwrap();
        let gate = Gate::new(guard, &shared.open);
        let cost = SealCost::weak_for_tests();
        let provider = Provider::with_cost(servers, outside::realm(), programs, cost);
        *self.serve.borrow_mut() = Some(Serve::new(provider, roles, &shared.open, clear));
        let sizes = Sizes {
            limits: LIMITS,
            served: &SERVED,
            shares: SHARES,
            buffer: BUFFER,
            request: REQUEST,
            answer: ANSWER,
            offers: LIFECYCLE,
        };
        let k = town.us.k.clone();
        let after = move |lent: &mut Lent, turn: &Turn, buf: &mut [u8]| {
            let mut serve = lent.0.borrow_mut();
            let serve = serve.as_mut().unwrap();
            let before = CLEARED.get();
            serve.end_turn(turn, buf);
            if matches!(turn, Turn::Message) {
                assert!(buf.iter().all(|octet| *octet == 0), "an answer is left");
                assert_eq!(CLEARED.get(), before + 1);
            }
            works(serve, &k);
        };
        self.stage.start::<_, _, 8, 10, 97, 1, 64, 0>(
            &town.us,
            &sizes,
            gate,
            &GRANTS,
            Lent(self.serve.clone()),
            after,
        );
    }

    /// The provider ends and starts again. Its clients' grants go on.
    pub fn restart(&mut self) {
        self.stage.stop();
        *self.serve.borrow_mut() = None;
        self.town.next_process();
        self.start();
        self.idle(20);
    }

    /// Nobody calls for so many seconds, and the program does what is due.
    pub fn idle(&self, seconds: u64) {
        let end = self.town.node.now() + seconds * 1_000;
        for _ in 0..20_000 {
            let next = self.with(|serve| serve.work()).0 / 1_000_000;
            let now = self.town.node.now();
            if now >= end {
                return;
            }
            self.town.node.pass(next.min(end).saturating_sub(now));
        }
        panic!("it never has nothing to do");
    }

    pub fn with<T>(&self, act: impl FnOnce(&mut Serves) -> T) -> T {
        act(self.serve.borrow_mut().as_mut().unwrap())
    }

    /// Another program, with the grant at this place.
    pub fn program(&self, grant: u64) -> Client {
        let of = Process::new(&self.town.node);
        self.stage.grant(grant, (&of.k, of.k.slot(1)));
        Client {
            of,
            slots: Cell::new(100),
        }
    }

    /// The root server's session of `aspis.lifecycle/1`.
    pub fn lifecycle(&self) -> lifecycle::Client<Session<'static, Thread>> {
        let root = Process::new(&self.town.node);
        let at = root.k.slot(1);
        self.stage.offered((&root.k, at));
        lifecycle::Client {
            channel: Session::borrowed(&root.caller(), at, lifecycle::MINOR),
        }
    }
}

/// A session whose requests and answers may be long.
pub type On = Session<'static, Thread, LONG>;
const LONG: usize = REQUEST + 4_096;

pub struct Client {
    pub of: Process,
    slots: Cell<u64>,
}

pub fn opts() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

impl Client {
    fn long(&self) -> Long<'static, Thread> {
        let slot = self.slots.get();
        self.slots.set(slot + 1);
        Long {
            copier: self.of.k.copier(BUFFER as u64 / 4_096 + 1),
            answer: Vec::leak(vec![0; BUFFER]),
            out: Some(buffer(&self.of, slot, LONG.div_ceil(4_096))),
        }
    }

    /// A bind by the grant alone. The error is `aspis.rpc`'s.
    pub fn bind(
        &self,
        meta: &'static InterfaceMeta,
        object: Option<ObjectId>,
    ) -> Result<On, String> {
        let mut binder = Binder::new(&self.of.caller(), self.of.k.slot(1));
        let want = Want {
            object: object.map(|id| id.octets()),
            ..Want::all(meta, "a client's own words")
        };
        let session = binder.bind_with::<LONG>(&want, Until::Never);
        let mut session = session.map_err(|e| match e {
            NotBound::Call(e) => e.rpc().unwrap().name().unwrap().to_owned(),
            e => panic!("{e:?}"),
        })?;
        assert!(session.set_long(Some(self.long())).is_none());
        Ok(session)
    }

    pub fn login(&self) -> login::Client<On> {
        login::Client {
            channel: self.bind(&login::META, None).unwrap(),
        }
    }

    /// A bind to the realm's people with tokens.
    pub fn people(
        &self,
        by: &mut Tokens,
    ) -> Result<(people::Client<On>, TokenBinder<'static, Thread>), NotShown> {
        let mut binder = TokenBinder::new(&self.of.caller(), self.of.k.slot(1), self.long());
        let want = Want {
            object: Some(well_known::people_type().octets()),
            ..Want::all(&people::META, "shell")
        };
        let until = Until::At(self.of.k.now() + 30_000);
        let shown::Bound { mut session, .. } = binder.bind_with::<LONG>(&want, by, until)?;
        assert!(session.set_long(Some(self.long())).is_none());
        Ok((people::Client { channel: session }, binder))
    }
}

/// A program's tokens, as the provider gave them, and its key.
pub struct Tokens {
    pub access: Option<String>,
    pub wit: String,
    /// The date for the proofs, in seconds since 1970.
    pub date: u64,
    pub proofs: u8,
    proof: String,
}

impl Tokens {
    pub fn new(access: Option<String>, wit: String, date: i64) -> Tokens {
        Tokens {
            access,
            wit,
            date: date as u64,
            proofs: 0,
            proof: String::new(),
        }
    }
}

impl Prover for Tokens {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        let object = ObjectId::from_octets(ask.object?);
        let interface = ObjectId::from_octets(ask.interface.id);
        let bind = Bind::new(object, interface, ask.interface.major, 0)?;
        let word = Word::from_random(*ask.word);
        let request = match ask.purpose {
            Purpose::Bind { groups, label } => {
                let groups: Option<Vec<&str>> =
                    groups.map(|all: &[Str<'_>]| all.iter().map(|group| &**group).collect());
                Request::bind(bind, word, groups.as_deref(), label)?
            }
            Purpose::Renew { session } => Request::renew(bind, word, session),
        };
        self.proofs += 1;
        let access = self.access.as_deref();
        let spec = ProofSpec {
            request: &request,
            workload_token: TokenHash::of(self.wit.as_bytes()),
            access_token: access.map(|text| TokenHash::of(text.as_bytes())),
            issued: self.date,
            life: 60,
            id: TokenId::from_random([self.proofs; 16]),
        };
        let unsigned = spec.unsigned(public(PROGRAM_KEY)).unwrap();
        self.proof = sign(unsigned, PROGRAM_KEY).into_string();
        Some(Shown {
            access,
            wit: &self.wit,
            proof: &self.proof,
        })
    }
}

/// The program's type is the same one.
const _: fn(
    aspis_session::Server<'static, Thread, NoGate, 8, 10, 97, 1, 64, 0>,
) -> Sessions<'static, NoGate, Thread> = |s| s;
type NoGate = aspis_call::authorize::Bootstrap;
