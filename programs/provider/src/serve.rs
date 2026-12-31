// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process as the provider has it: its servers, the memory of its long
//! messages and of the hash, and its loop.

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_call::loans::Loan;
use aspis_crypto::stack;
use aspis_driver::server::offer_lifecycle;
use aspis_driver::{Process, limit};
use aspis_enforce::{
    Bounds as Kept, Config, Enforcer,
    client::{self, Client},
};
use aspis_object_id::well_known;
use aspis_provider::outside::Note;
use aspis_provider::{Program, Provider, numbers::COST_KIB};
use aspis_provider_sessions::wire::{
    ANSWER, BUFFER, LIMITS, REQUEST, SERVED, SHARES, Serve, Sessions, roles,
};
use aspis_provider_sessions::{
    Control, Dates, Gate, Grants, KEYS_ROOM, KEYS_ROOM_PAGES, Keys, Mapped, Needs, SET, Servers,
    Shared, Stored, Tree,
    policy::{People, Shared as Decides},
};
use aspis_random::{DRAW, Random, Service};
use aspis_rt::buffer::Page as IpcBuffer;
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, Kernel as _, Long, LongParts, Parts, Rt, Turn};
use aspis_tree_replica::{Bounds, Roots, client::ROOM as TREE_ROOM};
use aspis_x509::EnterpriseNumber;
use idl_rt::cap::CapArg;
use idl_rt::kernel::Slot;

use crate::HEAP;
use crate::record::{NAME, no_decision, note};

/// The endpoint that it serves on, and the grants, by their names in the boot
/// manifest (`tools/boot-manifest/src/entries/provider.rs`).
const ENDPOINT: &str = "provider";
const STORE: &str = "store";
const NUMBERS: &str = "numbers";
const TREE: &str = "tree";
const KEYS: &str = "keys";
const TIME: &str = "time";
const CONTROL: &str = "control";
const PDP: &str = "pdp";
const ENTROPY: &str = "entropy";
/// The manifest's variable with the programs that may act for a person
/// ([`Program::list`]).
const PROGRAMS: &str = "PROGRAMS";

/// **The largest tree that this process keeps:** as large as the authorization
/// service takes one (`aspis_authz::limits`), like the policy programs. With
/// less, nobody could log in to a realm that has grown past it.
pub const BOUNDS: Bounds = Bounds {
    nodes: 32_768,
    octets: 8 << 20,
};

/// How much of the stack a turn needs at the most, in octets: what the boot test
/// `login` measured, on a stack that had been cleared, and one step of that
/// measure more. It counts from the stack's top, so the part below [`clear`]'s
/// caller is some 50 KiB less.
const DEEPEST: usize = 172 << 10;
/// How much of the stack is cleared after each turn. The program's stack has
/// 1 MiB (`build.rs`).
const WIPED: usize = 256 << 10;
// `wiped` can't tell that it clears too little.
const _: () = assert!(WIPED >= DEEPEST + DEEPEST / 4);

const PAGE: usize = 4_096;
/// The pages of so many octets.
const fn pages(octets: usize) -> u64 {
    octets.div_ceil(PAGE) as u64
}

/// The pages of the hash's memory.
const HASH_PAGES: u64 = pages((COST_KIB as usize) << 10);

/// Where long messages are copied to. They take no room in the program's file,
/// and none of the heap. **None ever has what somebody typed**
/// (`aspis_provider_sessions::wire`).
static REQUESTS: InPlace<[u8; REQUEST]> = InPlace::new([0; REQUEST]);
static FROM_TREE: InPlace<[u8; TREE_ROOM]> = InPlace::new([0; TREE_ROOM]);
static FROM_KEYS: InPlace<[u8; KEYS_ROOM]> = InPlace::new([0; KEYS_ROOM]);
static FROM_PDP: InPlace<[u8; client::ROOM]> = InPlace::new([0; client::ROOM]);

type Seen<'p> = Shared<'p, Rt, aspis_random::Mapped, Rw>;
type Node<'p> = Servers<'p, 'p, Rt, Mapped, aspis_random::Mapped, Rw, fn(Note)>;
/// What the provider sees of the node. A test build measures there.
#[cfg(not(aspis_test_build))]
type World<'p> = Node<'p>;
#[cfg(aspis_test_build)]
type World<'p> = crate::measure::Measured<Node<'p>>;

/// The number under which the realm's certificates have their own fields, if
/// this build has one (module docs of the program).
fn number() -> Option<EnterpriseNumber> {
    #[cfg(feature = "example-number")]
    return Some(EnterpriseNumber::example());
    #[cfg(not(feature = "example-number"))]
    None
}

/// Clears what a turn left on the stack below the caller, and in the thread's
/// message buffer.
fn clear() {
    #[cfg(aspis_test_build)]
    crate::measure::stack();
    if let Some(page) = IpcBuffer::current() {
        page.clear_message();
    }
    stack::wiped::<WIPED, _>(|| ());
}

/// A room that nobody has taken before.
fn room<const N: usize>(of: &'static InPlace<[u8; N]>) -> &'static mut [u8] {
    match of.take() {
        Some(room) => room,
        None => panic!("the room was taken before"),
    }
}

/// A new memory object of so many pages.
fn object(p: &mut Process<'_, '_>, pages: u64) -> CSlot {
    let at = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &at) {
        panic!("no memory: {e:?}");
    }
    at
}

/// The same with a window on it.
fn memory(p: &mut Process<'_, '_>, pages: u64) -> (CSlot, Rw) {
    let at = object(p, pages);
    let area = p.addresses(pages);
    match Rw::map_in(area, Memory::from(Slot(at.address)), 0) {
        Ok(window) => (at, window),
        Err((_, e)) => panic!("can't map memory: {e:?}"),
    }
}

/// A buffer for a long message, in an object of its own.
fn buffer<'p>(p: &mut Process<'p, '_>, pages: u64) -> Buffer<'p, Rt> {
    let (at, window) = memory(p, pages);
    match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer: {e:?}"),
    }
}

/// So many pages of the hash's memory are taken after a message, or when none
/// comes ([`WARM_NS`]): some 100 ms of the entry's share. Until all are there
/// nobody has to have waited for them, unless they log in right after the
/// start.
const WARM: usize = 256;
/// How long the loop waits for a message then, in nanoseconds. So whoever calls
/// in the meantime waits for one piece at the most.
const WARM_NS: u64 = 1_000_000;

/// Gives the heap the memory for the hash. The loop takes its pages, a piece at
/// a time ([`WARM`]).
fn lend_the_hash_its_memory(p: &mut Process<'_, '_>) {
    let at = object(p, HASH_PAGES);
    let area = p.addresses(HASH_PAGES);
    let lent = HEAP.inner().lend(area, Memory::from(Slot(at.address)));
    if let Err((_, e)) = lent {
        panic!("no memory for the hash: {e:?}");
    }
}

/// What the enforcer and the provider both use: the session with the policy
/// decision point, and the process's own random numbers.
fn shared<'p>(p: &mut Process<'p, '_>) -> &'p Seen<'p> {
    let long = Long {
        copier: Copier::new(p.addresses(pages(client::ROOM) + 1)),
        answer: room(&FROM_PDP),
        out: Some(buffer(p, pages(client::REQUEST))),
    };
    let policy = Client::new(p.caller.clone(), p.named(PDP), long);
    let (_, state) = memory(p, 1);
    let page = aspis_random::Mapped::new(p.addresses(1));
    let service = Service::new(p.caller, p.named(ENTROPY), DRAW, NAME, page);
    Box::leak(Box::new(Shared::new(policy, Random::new(service, state))))
}

/// The rest of the node. Nobody is called yet but the entropy service.
fn servers<'p>(p: &mut Process<'p, '_>, shared: &'p Seen<'p>) -> Node<'p> {
    let needs = Needs {
        grant: p.named(TREE),
        answers: room(&FROM_TREE),
        copier: Copier::new(p.addresses(pages(TREE_ROOM) + 1)),
        no_copier: Copier::new(p.addresses(1)),
        sets: buffer(p, pages(SET)),
    };
    let Some(word) = shared.word(p.caller) else {
        panic!("no random octets");
    };
    let [seed, _] = *word.as_chunks::<8>().0 else {
        panic!("16 octets");
    };
    let seed = u64::from_ne_bytes(seed);
    // It is the founding node's program: it believes the authorization service
    // beside it which realm this is.
    let roots = |world| Ok(Roots::on_this_node(world, number(), seed));
    let dates = Dates::new(p.caller, p.named(TIME));
    let tree = match Tree::new(p.caller, needs, dates, roots, BOUNDS, seed) {
        Ok(tree) => tree,
        Err(e) => panic!("no copy of the tree: {e:?}"),
    };
    let grants = Grants {
        object: p.named(STORE),
        numbers: p.named(NUMBERS),
    };
    let copier = Copier::new(p.addresses(KEYS_ROOM_PAGES));
    let page = Mapped::new(p.addresses(1));
    Servers {
        caller: p.caller.clone(),
        shared,
        tree,
        keys: Keys::new(p.caller, p.named(KEYS), copier, room(&FROM_KEYS)),
        stored: Stored::new(p.caller, grants, page),
        control: Control::new(p.caller, p.named(CONTROL)),
        note,
    }
}

/// Serves for good.
pub fn serve(p: &mut Process<'_, '_>) -> ! {
    #[cfg(aspis_test_build)]
    let began = aspis_driver::now_ms();
    let Some(programs) = Program::list(p.text(PROGRAMS)) else {
        panic!("the variable {PROGRAMS} isn't a list of programs");
    };
    lend_the_hash_its_memory(p);
    let shared = shared(p);
    let world = servers(p, shared);
    #[cfg(aspis_test_build)]
    let world = crate::measure::Measured::new(world, began, crate::dies::Point::of(p));

    let roles = roles(&programs);
    let config = Config {
        timing: p.caller.timing,
        // The enforcer asks for its node only about what an object's
        // attributes name, and the realm's people have none.
        node: well_known::people_type(),
        trusted: roles.clone(),
        bounds: Kept::DEFAULT,
    };
    let draws = p.caller.clone();
    let clock = client::Clock::new(p.caller.clone(), p.named(TIME), move || shared.word(&draws));
    let Some(guard) = Enforcer::new(config, clock, Decides::new(&shared.policy), People) else {
        panic!("no random octets");
    };
    let gate = Gate::new(guard, &shared.open);
    let Some(provider) = Provider::new(world, programs) else {
        panic!("the cost of a hash is out of its bounds");
    };
    let mut service = Box::new(Serve::new(provider, roles, &shared.open, clear));

    let one = |_| buffer(p, pages(BUFFER));
    let mut buffers: Vec<_> = (0..SHARES.total).map(one).collect();
    let mut loans = [Loan::Free; SHARES.total as usize];
    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            // What is copied may start anywhere in its first page.
            copier: Copier::new(p.addresses(pages(REQUEST) + 1)),
            room: room(&REQUESTS),
            buffers: &mut buffers,
            loans: &mut loans,
            shares: SHARES,
        }),
    };
    let mut sessions = start(p, parts, gate);
    offer_lifecycle(p, &mut sessions, &SERVED);
    p.ready();
    #[cfg(aspis_test_build)]
    aspis_rt::testing::clear_stack();
    let trouble = || shared.policy.borrow().trouble();
    run(p, &mut sessions, &mut service, &trouble)
}

/// Makes the tables of the sessions, on the heap. They come by value, and are
/// copied a few times on the way. This has a frame of its own, so that the
/// stack has no room for them while the provider works.
#[inline(never)]
fn start<'b, U: aspis_call::authorize::Authorizer>(
    p: &Process<'b, '_>,
    parts: Parts<'b, '_, Rt>,
    gate: U,
) -> Box<Sessions<'b, U>> {
    let mut sessions = match Sessions::start(parts, p.caller, gate) {
        Ok(s) => Box::new(s),
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = sessions.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    sessions
}

/// The loop: one message, and then what is due of the provider's own work and
/// of its sessions'.
#[inline(never)]
fn run<'b, U: aspis_call::authorize::Authorizer>(
    p: &Process<'_, '_>,
    sessions: &mut Sessions<'b, U>,
    service: &mut Serve<'_, World<'_>>,
    trouble: &dyn Fn() -> Option<&'static str>,
) -> ! {
    let mut said = None;
    #[cfg(aspis_test_build)]
    let mut turns = crate::measure::Turns::new();
    #[cfg(aspis_test_build)]
    let mut guest = crate::guest::Guest::of(p);
    let mut buf = [0; ANSWER];
    loop {
        #[cfg(aspis_test_build)]
        turns.begins();
        let next = service.work();
        #[cfg(aspis_test_build)]
        guest.turn(service.provider());
        let own = p.caller.timing.counts(next.0);
        let own = match HEAP.inner().warm(WARM) {
            true => own.min(p.caller.kernel.now() + p.caller.timing.counts(WARM_NS)),
            false => own,
        };
        let until = sessions.tend(service).map_or(own, |due| due.min(own));
        #[cfg(aspis_test_build)]
        turns.ends();
        // A message that waits comes first.
        let turn = turn(sessions, service, &mut buf, until);
        service.end_turn(&turn, &mut buf);
        // A session that can't be decided about is refused for now, and the
        // person at the pad hears no more than that. It names nobody.
        let now = trouble();
        if now != said {
            said = now;
            if let Some(why) = now {
                no_decision(why);
            }
        }
        if let Turn::Stop(why) = turn {
            panic!("the server stopped: {why:?}");
        }
    }
}

/// One turn, which waits for a message until the count `until` at the latest.
///
/// **It has a frame of its own.** A message is copied on its way to a method,
/// and may have a passphrase in it. Those copies lie below [`run`]'s frame only
/// because this isn't a part of it, and [`clear`] reaches nothing else.
#[inline(never)]
fn turn<U: aspis_call::authorize::Authorizer>(
    sessions: &mut Sessions<'_, U>,
    service: &mut Serve<'_, World<'_>>,
    buf: &mut [u8],
    until: u64,
) -> Turn {
    sessions.turn_until(service, buf, Some(until))
}
