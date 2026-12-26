// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node as a run sees it (`aspis_ceremony::world`): a client of each
//! server, and the second disk. Each file has one server's part.
//!
//! **What goes through whose memory.** The recovery key comes in a message of
//! the key service's and goes back in one, both of which are cleared after the
//! call. The first administrator's code goes nowhere but into its hash. The
//! second disk's driver gets the two only as `aspis_ceremony::hand_over` has
//! encrypted them, and the storage server the code's hash alone.

mod authz;
mod drive;
mod keys;
mod root;
mod store;
mod time;

use alloc::vec;

use aspis_ceremony::{
    hand_over::RecoveryKey,
    world::{self, EntropyError, Point, Time},
};
use aspis_driver::{Log, Process};
use aspis_random::{DRAW, Random, Service};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Copier, Rw},
};
use aspis_session::{Caller, Kernel as _, Long, Rt};
use idl_rt::{
    kernel::Slot,
    view::{Array, Unknown},
};

use crate::link::{self, LABEL};

/// The grants, by their names in the boot manifest
/// (`tools/boot-manifest/src/entries/ceremony.rs`).
const ENTROPY: &str = "entropy";

const PAGE: u64 = 4_096;
/// The longest answer: a part of 8,192 octets with what goes with it.
const ANSWER: usize = 12_288;

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// The octets of a field.
fn octets<const N: usize, const M: u32>(from: &Array<'_, u8, M>) -> [u8; N] {
    const { assert!(N == M as usize) };
    let mut out = [0; N];
    for (to, octet) in out.iter_mut().zip(from.iter()) {
        *to = octet;
    }
    out
}

/// The node.
pub struct Node<'p> {
    caller: Caller<'p, Rt>,
    log: Log,
    keys: keys::Keys<'p>,
    root: root::Root<'p>,
    time: time::Clock<'p>,
    authz: authz::Tree<'p>,
    store: store::Store<'p>,
    drive: drive::Drive<'p>,
    random: Random<'p, Rt, aspis_random::Mapped, Rw>,
}

impl<'p> Node<'p> {
    /// Finds the grants, and makes the memory. Nobody is called yet.
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let state = memory(p, 1).1;
        let page = aspis_random::Mapped::new(p.addresses(1));
        let service = Service::new(p.caller, p.named(ENTROPY), DRAW, LABEL, page);
        Node {
            caller: p.caller.clone(),
            log: p.log(),
            keys: keys::Keys::new(p),
            root: root::Root::new(p),
            time: time::Clock::new(p),
            authz: authz::Tree::new(p),
            store: store::Store::new(p),
            drive: drive::Drive::new(p),
            random: Random::new(service, state),
        }
    }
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

/// What a session needs for its long answers.
fn long<'p>(p: &mut Process<'p, '_>) -> Long<'p, Rt> {
    Long {
        // What is copied may start anywhere in its first page.
        copier: Copier::new(p.addresses((ANSWER as u64).div_ceil(PAGE) + 1)),
        answer: vec![0; ANSWER].leak(),
        out: None,
    }
}

/// A server's eventcount, which says that something has changed.
#[derive(Default)]
struct Changes(Option<CSlot>);

impl Changes {
    fn is_there(&self) -> bool {
        self.0.is_some()
    }

    fn set(&mut self, caller: &Caller<'_, Rt>, cap: Option<CSlot>) {
        self.drop(caller);
        self.0 = cap;
    }

    fn drop(&mut self, caller: &Caller<'_, Rt>) {
        if let Some(old) = self.0.take() {
            caller.space.discard(&caller.kernel, old);
        }
    }
}

impl<'p> Node<'p> {
    pub fn caller(&self) -> &Caller<'p, Rt> {
        &self.caller
    }

    fn changes(&mut self, point: Point) -> &mut Changes {
        match point {
            Point::Keys => self.keys.changes(),
            Point::Authz => self.authz.changes(),
            Point::Time => self.time.changes(),
        }
    }
}

impl world::Clock for Node<'_> {
    fn now(&mut self) -> Time {
        link::now(&self.caller)
    }
}

impl world::Points for Node<'_> {
    fn count(&mut self, point: Point) -> u64 {
        let caller = self.caller.clone();
        let changes = self.changes(point);
        let Some(count) = changes.0.and_then(|at| caller.kernel.count(at)) else {
            // Its server is gone. The next look asks the new one for another.
            changes.drop(&caller);
            return 0;
        };
        count
    }

    fn wait(&mut self, point: Point, seen: u64, until: Time) {
        let caller = self.caller.clone();
        let changes = self.changes(point);
        if let (Some(at), Some(next)) = (changes.0, seen.checked_add(1)) {
            let by = Some(link::count(&caller, until));
            match caller.kernel.wait_count(at, next, by) {
                Ok(_) | Err(aspis_session::kernel::WaitError::TimedOut) => return,
                Err(_) => changes.drop(&caller),
            }
        }
        link::sleep(&caller, until);
    }
}

impl world::Log for Node<'_> {
    fn line(&mut self, line: &str) {
        crate::log::line(&self.log, line);
    }
}

impl world::Entropy for Node<'_> {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        let by = Some(link::count(&self.caller, until));
        self.random.fill(out, by).map_err(|e| match e {
            aspis_random::Error::NotYet(_) | aspis_random::Error::Late => EntropyError::NotYet,
            _ => EntropyError::NoAnswer,
        })
    }
}

/// **Nobody can give the program a recovery key yet.** It would have to come
/// from the person to the node, encrypted to a key that the node made. So a
/// session for a new revocation list ends at the questions.
impl world::Recovery for Node<'_> {
    fn recovery_key(&mut self) -> Option<RecoveryKey> {
        None
    }
}
