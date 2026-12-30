// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Servers`]: what is outside of the provider, over sessions with the node's
//! servers.

use alloc::vec::Vec;
use core::cell::RefCell;

use aspis_crypto::{Zeroizing, composite::PREHASH_LEN};
use aspis_enforce::client::Client;
use aspis_object_id::{Class, ObjectId, Random as Drawn, Uuid};
use aspis_provider::{
    Outside,
    outside::{
        Clock, Date, Epoch, NoAnswer, NotConfirmed, NotMade, NotReplaced, NotSigned, Note,
        Question, Set, Write,
    },
};
use aspis_random::{Page as Counters, Random, State};
use aspis_session::{Caller, Kernel};
use aspis_tree_replica::{Time, source::SECOND};

use crate::{
    gate::Open,
    keys::{Keys, Status},
    link::{at, count, now},
    policy,
    stored::{Page, Stored},
    time::Control,
    tree::Tree,
    wire::Node,
};

/// How long a call may take that is given no limit, in nanoseconds: the
/// provider's own for another service.
pub const LIMIT: u64 = 10 * SECOND;
/// How long the entropy service has. It gives no seed before its gate has
/// opened, and a person waits meanwhile.
pub const RANDOM: u64 = 5 * SECOND;

/// What the provider shares with the enforcer, which the server's runtime has.
/// All of it is one thread's.
pub struct Shared<'a, K: Kernel, R: Counters, S: State> {
    /// The session with the PDP.
    pub policy: RefCell<Client<'a, K>>,
    /// The process's generator.
    pub random: RefCell<Random<'a, K, R, S>>,
    /// What the gate remembers for the provider.
    pub open: Open,
}

impl<K: Kernel, R: Counters, S: State> core::fmt::Debug for Shared<'_, K, R, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl<'a, K: Kernel, R: Counters, S: State> Shared<'a, K, R, S> {
    /// Nothing is called yet.
    pub const fn new(policy: Client<'a, K>, random: Random<'a, K, R, S>) -> Self {
        Shared {
            policy: RefCell::new(policy),
            random: RefCell::new(random),
            open: Open::new(),
        }
    }

    /// Fills `out` in [`RANDOM`] at the most.
    fn fill(&self, caller: &Caller<'_, K>, out: &mut [u8]) -> Result<(), NoAnswer> {
        let _apart = caller.kernel.serve(None);
        let by = count(caller, now(caller).after(RANDOM));
        let mut random = self.random.borrow_mut();
        random.fill(out, Some(by)).map_err(|_| NoAnswer)
    }

    /// Octets for the enforcer's word.
    pub fn word(&self, caller: &Caller<'_, K>) -> Option<[u8; 16]> {
        let mut word = [0; 16];
        self.fill(caller, &mut word).ok()?;
        Some(word)
    }
}

/// The node's servers, as the provider needs them (crate docs). `N` gets each
/// line for the log.
pub struct Servers<'c, 'a, K: Kernel, P, R: Counters, S: State, N> {
    /// The process, as a client.
    pub caller: Caller<'a, K>,
    /// What the enforcer uses too.
    pub shared: &'c Shared<'a, K, R, S>,
    /// The realm's tree.
    pub tree: Tree<'a, K>,
    /// The key service.
    pub keys: Keys<'a, K>,
    /// The storage server.
    pub stored: Stored<'a, K, P>,
    /// The time service, for what an administrator says.
    pub control: Control<'a, K>,
    /// What writes to the log. It may neither fail nor wait.
    pub note: N,
}

impl<K: Kernel, P, R: Counters, S: State, N> core::fmt::Debug for Servers<'_, '_, K, P, R, S, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Servers").finish_non_exhaustive()
    }
}

impl<K, P, R, S, N> Servers<'_, '_, K, P, R, S, N>
where
    K: Kernel,
    P: Page,
    R: Counters,
    S: State,
{
    fn until(&self, nanoseconds: u64) -> Time {
        now(&self.caller).after(nanoseconds)
    }

    /// Who the node is, if the store needs to know that.
    fn status(&mut self, until: Time) -> Result<Option<Status>, NoAnswer> {
        if self.stored.needs_node() {
            return self.keys.status(until).map(Some);
        }
        Ok(None)
    }
}

impl<'a, K, P, R, S, N> Outside for Servers<'_, 'a, K, P, R, S, N>
where
    K: Kernel + 'a,
    P: Page,
    R: Counters,
    S: State,
    N: FnMut(Note),
{
    fn tree(&self) -> Option<Epoch<'_>> {
        self.tree.newest()
    }

    fn reach(&mut self, epoch: u64, until: Time) -> bool {
        self.tree.reach(epoch, until)
    }

    fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade> {
        self.tree.submit(set, until)
    }

    fn may(&mut self, question: &Question, until: Time) -> Result<bool, NoAnswer> {
        let whose = self.shared.open.whose();
        let mut client = self.shared.policy.borrow_mut();
        let now = || now(&self.caller);
        policy::may(&mut *client, question, whose.as_ref(), until, now)
    }

    fn is_restored(&mut self) -> Result<bool, NoAnswer> {
        let until = self.until(LIMIT);
        Ok(self.keys.status(until)?.is_locked)
    }

    fn token_key(&mut self, until: Time) -> Result<Vec<u8>, NoAnswer> {
        self.keys.public_key(until)
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NotSigned> {
        self.keys.sign(digest, until)
    }

    fn replace_key(&mut self, old: &[u8], until: Time) -> Result<Vec<u8>, NotReplaced> {
        self.keys.replace(old, until)
    }

    fn read(&mut self, first: usize, count: usize) -> Result<Zeroizing<Vec<u8>>, NoAnswer> {
        let until = self.until(LIMIT);
        let status = self.status(until)?;
        self.stored.read(status, first, count, until)
    }

    fn commit(&mut self, slots: &[Write]) -> Result<(), NoAnswer> {
        let until = self.until(LIMIT);
        let status = self.status(until)?;
        self.stored.commit(status, slots, until)
    }

    fn now(&mut self) -> Time {
        now(&self.caller)
    }

    fn date(&mut self) -> Option<i64> {
        self.tree.date()
    }

    fn clock(&mut self) -> Result<Clock, NoAnswer> {
        let until = self.until(LIMIT);
        self.control.clock(until)
    }

    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<(), NotConfirmed> {
        self.control.confirm(time, at, go_back, until)
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer> {
        self.shared.fill(&self.caller, out)
    }

    fn new_id(&mut self, class: Class) -> Result<ObjectId, NoAnswer> {
        let until = self.until(LIMIT);
        // Asked each time: a node that gave up its identity has another one,
        // and no ID may be under the old one from then on.
        let node = self.keys.status(until)?.node;
        let mut drawn = [0; 5];
        self.random(&mut drawn)?;
        let number = self.stored.number(node, until)?;
        let random = Drawn::from_octets(drawn);
        let version = ObjectId::VERSION_1;
        Ok(ObjectId::from_parts(node, number, version, class, random))
    }

    fn note(&mut self, note: Note) {
        (self.note)(note);
    }
}

impl<'a, K, P, R, S, N> Node for Servers<'_, 'a, K, P, R, S, N>
where
    K: Kernel + 'a,
    P: Page,
    R: Counters,
    S: State,
    N: FnMut(Note),
{
    fn step(&mut self) -> Time {
        self.tree.step()
    }

    fn time_of(&self, count: u64) -> Time {
        at(&self.caller, count)
    }

    fn node(&mut self) -> Result<Uuid, NoAnswer> {
        let until = self.until(LIMIT);
        Ok(self.keys.status(until)?.node)
    }
}
