// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process as the service has it: its servers, its files' addresses, the
//! memory of its long messages, and its loop.

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_authz::service::{Next, Phase, Status};
use aspis_authz::world::Note;
use aspis_authz::{Authz, Composite};
use aspis_authz_sessions::wire::{
    ANSWER, BUFFER, Binds, Clients, LIMITS, REQUEST, SERVED, SHARES, Serve, Sessions,
};
use aspis_authz_sessions::{Grants, KeyGrants, Keys, Mapped, Outside, ROOM, ROOM_PAGES, Stored};
use aspis_call::loans::Loan;
use aspis_driver::server::offer_lifecycle;
use aspis_driver::{Process, limit};
use aspis_log::fixed;
use aspis_random::{DRAW, Random, Service};
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, Kernel as _, LongParts, Parts, Rt, Turn};
use aspis_time::client::Time;
use aspis_x509::EnterpriseNumber;
use idl_rt::cap::CapArg;
use idl_rt::kernel::Slot;

use crate::record::{LOG, NAME};

/// The endpoint that it serves on, and the grants, by their names in the boot
/// manifest (`tools/boot-manifest/src/entries/authz.rs`).
const ENDPOINT: &str = "authz";
const STORE: &str = "store";
const NUMBERS: &str = "numbers";
const TREE_KEY: &str = "tree_key";
const KEY_STATUS: &str = "key_status";
const ENTROPY: &str = "entropy";
const TIME: &str = "time";

const PAGE: u64 = 4_096;
/// The pages of a buffer for a long answer, and of the longest request.
const BUFFER_PAGES: u64 = (BUFFER as u64).div_ceil(PAGE);
const REQUEST_PAGES: u64 = (REQUEST as u64).div_ceil(PAGE);

/// Where a long request is copied to: a genesis, or a set with long records.
/// It takes no room in the program's file, and none of the heap.
static REQUESTS: InPlace<[u8; REQUEST]> = InPlace::new([0; REQUEST]);
/// Where the key service's long answers are copied to.
static FROM_KEYS: InPlace<[u8; ROOM]> = InPlace::new([0; ROOM]);

type Files<'p> = Outside<'p, Rt, Mapped, aspis_random::Mapped, Rw, fn(Note)>;
/// What the service sees of the node. A test build measures there.
#[cfg(not(aspis_test_build))]
type World<'p> = Files<'p>;
#[cfg(aspis_test_build)]
type World<'p> = crate::measure::Measured<Files<'p>>;
type Handlers<'p> = Serve<'p, World<'p>, Composite>;

/// The number under which the realm's certificates have their own fields, if
/// this build has one (module docs of the program).
fn number() -> Option<EnterpriseNumber> {
    #[cfg(feature = "example-number")]
    return Some(EnterpriseNumber::example());
    #[cfg(not(feature = "example-number"))]
    None
}

/// A new memory object of so many pages, and a window on it.
fn memory(p: &mut Process<'_, '_>, pages: u64) -> (CSlot, Rw) {
    let at = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &at) {
        panic!("no memory: {e:?}");
    }
    let area = p.addresses(pages);
    match Rw::map_in(area, Memory::from(Slot(at.address)), 0) {
        Ok(window) => (at, window),
        Err((_, e)) => panic!("can't map memory: {e:?}"),
    }
}

/// The buffers for long answers, each in an object of its own.
fn buffers<'p>(p: &mut Process<'p, '_>) -> Vec<Buffer<'p, Rt>> {
    let one = |_| {
        let (at, window) = memory(p, BUFFER_PAGES);
        match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer: {e:?}"),
        }
    };
    (0..SHARES.total).map(one).collect()
}

/// The rest of the node. Nobody is called yet.
fn outside<'p>(p: &mut Process<'p, '_>, changed: CSlot) -> Files<'p> {
    let Some(room) = FROM_KEYS.take() else {
        panic!("the room was taken before");
    };
    let (_, state) = memory(p, 1);
    let page = aspis_random::Mapped::new(p.addresses(1));
    let service = Service::new(p.caller, p.named(ENTROPY), DRAW, NAME, page);
    let files = Grants {
        objects: p.named(STORE),
        numbers: p.named(NUMBERS),
    };
    let maps = Mapped::new(|pages| p.addresses(pages));
    let keys = KeyGrants {
        tree: p.named(TREE_KEY),
        watch: p.named(KEY_STATUS),
    };
    let copier = Copier::new(p.addresses(ROOM_PAGES));
    Outside {
        caller: p.caller.clone(),
        files: Stored::new(p.caller, files, maps),
        keys: Keys::new(p.caller, keys, copier, room),
        random: Random::new(service, state),
        time: Time::new(p.caller, p.named(TIME)),
        changed,
        tell: note,
    }
}

/// Serves for good.
pub fn serve(p: &mut Process<'_, '_>) -> ! {
    let changed = p.make(Object::Eventcount);
    let clients: &Clients = Box::leak(Box::default());
    let world = outside(p, changed);
    #[cfg(aspis_test_build)]
    let world = crate::measure::Measured::new(world);
    let authz = Authz::new(world, number());
    let mut service = Box::new(Serve::new(authz, clients, changed));

    let mut buffers = buffers(p);
    let mut loans = [Loan::Free; SHARES.total as usize];
    let Some(room) = REQUESTS.take() else {
        panic!("the room was taken before");
    };
    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            // What is copied may start anywhere in its first page.
            copier: Copier::new(p.addresses(REQUEST_PAGES + 1)),
            room,
            buffers: &mut buffers,
            loans: &mut loans,
            shares: SHARES,
        }),
    };
    let mut sessions = start(p, parts, clients);
    offer_lifecycle(p, &mut sessions, &SERVED);
    p.ready();
    run(p, &mut sessions, &mut service)
}

/// Makes the tables of the sessions, on the heap. They come by value, and are
/// copied a few times on the way. This has a frame of its own, so that the
/// stack has no room for them while the service works.
#[inline(never)]
fn start<'b>(
    p: &Process<'b, '_>,
    parts: Parts<'b, '_, Rt>,
    clients: &'b Clients,
) -> Box<Sessions<'b, Binds<'b>>> {
    let mut sessions = match Sessions::start(parts, p.caller, Binds(clients)) {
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

/// The loop: one message, then one piece of the service's own work.
#[inline(never)]
fn run<'b>(
    p: &Process<'_, '_>,
    sessions: &mut Sessions<'b, Binds<'b>>,
    service: &mut Handlers<'_>,
) -> ! {
    let mut told = Told::default();
    let mut buf = [0; ANSWER];
    loop {
        #[cfg(aspis_test_build)]
        crate::measure::rests();
        let next = service.work();
        #[cfg(aspis_test_build)]
        {
            crate::measure::rests();
            told.slots(p.caller.space.available());
        }
        told.tell(&service.authz().status());
        let until = match next {
            // A message that waits comes first.
            Next::Now => Some(p.caller.kernel.now()),
            Next::At(at) | Next::Idle(Some(at)) => Some(p.caller.timing.counts(at.0)),
            Next::Idle(None) => None,
        };
        if let Turn::Stop(why) = sessions.turn_until(service, &mut buf, until) {
            panic!("the server stopped: {why:?}");
        }
    }
}

/// What the log said last of what the service is doing.
#[derive(Default)]
struct Told {
    phase: Option<Phase>,
    /// The most KiB of the heap.
    #[cfg(aspis_test_build)]
    heap: usize,
    /// The fewest handle slots that were left.
    #[cfg(aspis_test_build)]
    slots: Option<u64>,
}

impl Told {
    /// Says what is new.
    fn tell(&mut self, s: &Status) {
        #[cfg(aspis_test_build)]
        self.heap();
        if self.phase.replace(s.phase) == Some(s.phase) {
            return;
        }
        match s.phase {
            // Each start begins so.
            Phase::Starting => {}
            Phase::NoRealm => fixed!(LOG, NOTICE, "there is no realm yet"),
            Phase::Serving => fixed!(
                LOG,
                INFO,
                "serves the realm's tree at epoch {}, by its key {}",
                s.epoch,
                s.generation
            ),
            Phase::Unsigned => fixed!(
                LOG,
                WARNING,
                "epoch {} waits for the key service's signature",
                s.epoch
            ),
            Phase::Restored => fixed!(
                LOG,
                WARNING,
                "the disk was restored or moved: a person has to bring a new key for the tree"
            ),
            Phase::Unknown => fixed!(
                LOG,
                ERROR,
                "the disk may have had a realm, and has no state of it: a person has to say"
            ),
            Phase::Damaged => fixed!(LOG, ERROR, "the tree is damaged, and nothing is written"),
        }
    }

    /// Says each time that fewer handle slots are left than ever, if it is four
    /// fewer at least.
    #[cfg(aspis_test_build)]
    fn slots(&mut self, left: u64) {
        if self.slots.is_none_or(|least| left + 4 <= least) {
            self.slots = Some(left);
            fixed!(LOG, INFO, "measured handle slots: {} are left", left);
        }
    }

    /// Says each time that the heap has had 32 KiB more.
    #[cfg(aspis_test_build)]
    fn heap(&mut self) {
        let most = crate::HEAP.inner().most() >> 10;
        if most >= self.heap + 32 {
            self.heap = most;
            fixed!(LOG, INFO, "the heap has had {} KiB", most as u64);
        }
    }
}

/// Something that went wrong, or that a person should know.
fn note(note: Note) {
    match note {
        // Where it showed is for a test, and is no fixed word here.
        Note::Damaged(_) => fixed!(LOG, ERROR, "what is stored isn't what it must be"),
        Note::UnknownFormat(format) => fixed!(
            LOG,
            ERROR,
            "the state has the format {}, which this version doesn't know",
            u64::from(format)
        ),
        Note::NoState => fixed!(LOG, WARNING, "there is no state under this node's identity"),
        Note::Moved(_) => fixed!(
            LOG,
            WARNING,
            "the state is from before the node got a new identity"
        ),
        Note::CommitUnknown => fixed!(
            LOG,
            WARNING,
            "nobody knows whether a commit was stored: it is read back"
        ),
        Note::WrongSignature(epoch) => fixed!(
            LOG,
            ERROR,
            "the key service's signature of epoch {} isn't right",
            epoch
        ),
        Note::OtherKey(epoch) => fixed!(
            LOG,
            ERROR,
            "the key service has another key than the one that signs epoch {}",
            epoch
        ),
        Note::EndsSoon => fixed!(
            LOG,
            WARNING,
            "a certificate of the realm's or its revocation list ends within 60 days"
        ),
        Note::Expired => fixed!(
            LOG,
            ERROR,
            "a certificate of the realm's or its revocation list has ended"
        ),
    }
}
