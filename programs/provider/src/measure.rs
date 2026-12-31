// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says about its own work (C38): how long the hash took and
//! its memory, a commit, a signature and the provider's own work, and the most
//! that the stack and the heap had. [`Measured`] stands between the provider and the
//! rest of the node. A run of the boot test can also end there
//! ([`crate::dies`]), and a second person is made there ([`crate::guest`]).
//!
//! The lines begin with `measured`. No test holds the program to them: the
//! numbers behind its constants were read there, at the entry's own share of a
//! core, and are beside each constant.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use aspis_crypto::{
    Error, Zeroizing,
    argon2::{KEY_LEN, Memory},
    composite::PREHASH_LEN,
};
use aspis_driver::now_ms;
use aspis_log::fixed;
use aspis_object_id::{Class, ObjectId, Uuid};
use aspis_provider::{
    Outside,
    outside::{
        Clock, Date, Epoch, NoAnswer, NoMemory, NotConfirmed, NotMade, NotReplaced, NotSigned,
        Note, Question, Set, Write,
    },
    passphrase::Salt,
};
use aspis_provider_sessions::wire::Node;
use aspis_rt::testing::stack_used;
use aspis_seal::SealCost;
use aspis_tree_replica::Time;

use crate::{HEAP, dies::Point, guest, record::LOG};

/// A shorter turn isn't worth a line.
const LONG_MS: u64 = 200;
/// Nor is the stack's or the heap's growth by less than these octets.
const STEP: usize = 4 << 10;

/// The rest of the node, with a watch.
pub struct Measured<W> {
    world: W,
    /// When the program began.
    began: u64,
    dies: Option<Point>,
    /// Somebody's passphrase or code was hashed since the last commit.
    hashed: bool,
}

impl<W> Measured<W> {
    pub const fn new(world: W, began: u64, dies: Option<Point>) -> Self {
        Self {
            world,
            began,
            dies,
            hashed: false,
        }
    }

    /// Ends the process, if this is its point.
    fn at(&self, point: Point) {
        if self.dies == Some(point) {
            point.end();
        }
    }
}

/// Does `work`, and gives how many milliseconds it took.
fn timed<T>(work: impl FnOnce() -> T) -> (T, u64) {
    let began = now_ms();
    let done = work();
    (done, now_ms() - began)
}

impl<W: Outside> Outside for Measured<W> {
    fn tree(&self) -> Option<Epoch<'_>> {
        self.world.tree()
    }

    fn reach(&mut self, epoch: u64, until: Time) -> bool {
        self.world.reach(epoch, until)
    }

    fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade> {
        self.world.submit(set, until)
    }

    fn may(&mut self, question: &Question, until: Time) -> Result<bool, NoAnswer> {
        // The policies that ship allow nobody to make a person.
        if guest::is_made_now() {
            return Ok(true);
        }
        self.world.may(question, until)
    }

    fn is_restored(&mut self) -> Result<bool, NoAnswer> {
        self.world.is_restored()
    }

    fn token_key(&mut self, until: Time) -> Result<Vec<u8>, NoAnswer> {
        self.world.token_key(until)
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NotSigned> {
        self.at(Point::LoggedIn);
        let (done, ms) = timed(|| self.world.sign(digest, until));
        fixed!(LOG, INFO, "measured signature: {} ms", ms);
        done
    }

    fn replace_key(&mut self, old: &[u8], until: Time) -> Result<Vec<u8>, NotReplaced> {
        self.world.replace_key(old, until)
    }

    fn read(&mut self, first: usize, count: usize) -> Result<Zeroizing<Vec<u8>>, NoAnswer> {
        self.world.read(first, count)
    }

    fn commit(&mut self, slots: &[Write]) -> Result<(), NoAnswer> {
        let (done, ms) = timed(|| self.world.commit(slots));
        fixed!(
            LOG,
            INFO,
            "measured commit: {} slots in {} ms",
            slots.len(),
            ms
        );
        // The first commit of a try counts it. The one after the hash stores
        // what came of it.
        if core::mem::take(&mut self.hashed) && done.is_ok() {
            self.at(Point::CodeUsed);
        }
        done
    }

    fn now(&mut self) -> Time {
        self.world.now()
    }

    fn date(&mut self) -> Option<i64> {
        self.world.date()
    }

    fn clock(&mut self) -> Result<Clock, NoAnswer> {
        self.world.clock()
    }

    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<(), NotConfirmed> {
        self.world.confirm(time, at, go_back, until)
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer> {
        if guest::is_made_now() && out.len() == guest::CODE.len() {
            out.copy_from_slice(&guest::CODE);
            return Ok(());
        }
        self.world.random(out)
    }

    fn new_id(&mut self, class: Class) -> Result<ObjectId, NoAnswer> {
        self.world.new_id(class)
    }

    fn reserve(&mut self, cost: SealCost) -> Result<Memory, NoMemory> {
        self.at(Point::BeforeTheTry);
        let (done, ms) = timed(|| self.world.reserve(cost));
        fixed!(LOG, INFO, "measured memory for the hash: {} ms", ms);
        done
    }

    fn derive(
        &mut self,
        typed: &[u8],
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
        self.at(Point::Counted);
        let (done, ms) = timed(|| self.world.derive(typed, salt, cost, memory));
        fixed!(LOG, INFO, "measured hash: {} ms", ms);
        self.hashed = true;
        done
    }

    fn note(&mut self, note: Note) {
        if let Note::Serves(_) = note {
            let ms = now_ms() - self.began;
            fixed!(LOG, INFO, "measured start: {} ms", ms);
        }
        self.world.note(note);
    }
}

impl<W: Node> Node for Measured<W> {
    fn step(&mut self) -> Time {
        self.world.step()
    }

    fn time_of(&self, count: u64) -> Time {
        self.world.time_of(count)
    }

    fn node(&mut self) -> Result<Uuid, NoAnswer> {
        self.world.node()
    }
}

/// The most octets of the stack that were said.
static STACK: AtomicUsize = AtomicUsize::new(0);

/// Says how deep the stack went since it was cleared last. **It is called
/// before that is done again.** What the start of the program left there isn't
/// a turn's, so that is cleared first ([`aspis_rt::testing::clear_stack`]).
pub fn stack() {
    let used = stack_used().unwrap_or(0) as usize;
    if used >= STACK.load(Relaxed) + STEP {
        STACK.store(used, Relaxed);
        fixed!(LOG, INFO, "measured stack: {} octets at the most", used);
    }
}

/// How long the provider's own work took, and the most of the heap.
pub struct Turns {
    /// When the turn under way began.
    began: u64,
    heap: usize,
}

impl Turns {
    pub fn new() -> Self {
        Self {
            began: now_ms(),
            heap: 0,
        }
    }

    /// A piece of the provider's own work begins. How long a message took is
    /// its client's to say.
    pub fn begins(&mut self) {
        self.began = now_ms();
    }

    /// It is done.
    pub fn ends(&mut self) {
        let took = now_ms() - self.began;
        if took >= LONG_MS {
            fixed!(LOG, INFO, "measured own work: {} ms", took);
        }
        self.heap();
    }

    fn heap(&mut self) {
        let most = HEAP.inner().inner().most();
        if most >= self.heap + 16 * STEP {
            self.heap = most;
            fixed!(LOG, INFO, "measured heap: {} octets at the most", most);
        }
    }
}
