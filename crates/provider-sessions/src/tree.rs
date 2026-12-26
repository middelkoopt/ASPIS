// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service, as the provider uses it: the realm's tree, which
//! this process has its own copy of, and the sets that change it.
//!
//! **One grant, for `aspis.tree` and `aspis.authz`,** whose role says that its
//! holder is the provider and reads the tree. Reading and writing have a
//! session each.
//!
//! **A set is sent once.** Neither the runtime nor this sends it again, whatever
//! became of the answer. The provider looks in the tree then.

use alloc::{boxed::Box, rc::Rc};

use aspis_call::{MAX_HEADER_WORDS, header::WORD};
use aspis_interfaces::aspis::{
    authz::v1::{self as authz, errors::Error},
    tree::record::v1::consts as record,
};
use aspis_provider::outside::{Epoch, NotMade, Set};
use aspis_rt::slots::CSlot;
use aspis_session::{Buffer, Caller, Kernel, Long, Session};
use aspis_tree_replica::{
    Bounds, Next, Problem, Replica, Roots, Time,
    bell::Bell,
    client::{CALL, Client, Trouble},
    source::{Both, Clock, SECOND},
};
use idl_rt::error::{CallError, ErrorKind, Outcome, RpcError};

use crate::{
    link::{Kind, Link, Undone, Why, count, now},
    time::Dates,
};

/// The octets of the longest set, without its header: a principal in as many
/// groups as there may be. A key for tokens is far shorter.
pub const SET: usize = record::MAX_GROUPS as usize * 32 + 2_048;
/// The same with its header. It lies in the session, which is on the heap.
const REQUEST: usize = SET + MAX_HEADER_WORDS as usize * WORD;

/// How long one step of the replica may take: a call, and the end of the
/// session that it was made on. It takes no limit from its caller.
const STEP: u64 = 2 * CALL;
/// How many steps [`Tree::reach`] takes at the most.
const STEPS: usize = 4_096;

type Tell<'a> = Box<dyn FnMut(CSlot) + 'a>;
/// What the replica reads from, and the date that it checks certificates with.
pub type World<'a, K> = Both<Client<'a, K, Tell<'a>>, Dates<'a, K>>;
type Sets<'a, K> = Box<authz::Client<Session<'a, K, REQUEST>>>;

/// The realm's tree (module docs).
pub struct Tree<'a, K: Kernel> {
    caller: Caller<'a, K>,
    replica: Replica<World<'a, K>>,
    bell: Rc<Bell<K>>,
    sets: Link<'a, K, Sets<'a, K>, REQUEST>,
}

impl<K: Kernel> core::fmt::Debug for Tree<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tree").finish_non_exhaustive()
    }
}

/// What the tree needs of the program.
#[derive(Debug)]
pub struct Needs<'a, K: Kernel> {
    /// The bind grant on the authorization service.
    pub grant: CSlot,
    /// For long answers: [`ROOM`](aspis_tree_replica::client::ROOM) octets.
    pub answers: &'a mut [u8],
    /// What copies those.
    pub copier: K::Copier,
    /// What would copy a long answer to a set. There is none.
    pub no_copier: K::Copier,
    /// For a set that is too long for a message: [`SET`] octets.
    pub sets: Buffer<'a, K>,
}

impl<'a, K: Kernel + 'a> Tree<'a, K> {
    /// It has read nothing yet. `roots` says whom the replica trusts, and
    /// `bounds` how large a tree may get.
    pub fn new(
        caller: &Caller<'a, K>,
        needs: Needs<'a, K>,
        dates: Dates<'a, K>,
        roots: impl FnOnce(World<'a, K>) -> Result<Roots<World<'a, K>>, Problem>,
        bounds: Bounds,
        seed: u64,
    ) -> Result<Self, Problem> {
        let bell = Rc::new(Bell::new(caller.kernel.clone()));
        let rings = bell.clone();
        let tell: Tell<'a> = Box::new(move |slot| rings.tell(slot));
        let source = Client::new(caller, needs.grant, needs.copier, needs.answers, tell);
        let clock = dates;
        let kind = Kind {
            meta: &authz::META,
            groups: None,
            client: |channel| Box::new(authz::Client { channel }),
            channel: |client: &mut Sets<'a, K>| &mut client.channel,
        };
        Ok(Tree {
            caller: caller.clone(),
            replica: Replica::new(roots(Both { source, clock })?, bounds, seed),
            bell,
            sets: Link::new(caller, needs.grant, kind).with_long(Long {
                copier: needs.no_copier,
                answer: &mut [],
                out: Some(needs.sets),
            }),
        })
    }

    /// The tree, if anything may be decided on it now.
    pub fn newest(&self) -> Option<Epoch<'_>> {
        let tree = self.replica.decide_on(now(&self.caller)).ok()?;
        let stands = tree.stands_until()?.0;
        let long = u64::from(tree.staleness_s()).saturating_mul(SECOND);
        Some(Epoch {
            records: tree,
            epoch: tree.epoch(),
            confirmed: Time(stands.saturating_sub(long)),
        })
    }

    /// What was last wrong with the tree, and with the last call. For a log.
    pub fn trouble(&mut self) -> (Option<Problem>, Option<Trouble>) {
        let problem = self.replica.problem();
        let world = self.replica.roots_mut().world();
        (problem, world.source.trouble())
    }

    /// The date in seconds since 1970, if the node has one.
    pub fn date(&mut self) -> Option<i64> {
        self.replica.roots_mut().world().clock.date()
    }

    /// Does one thing of what is due, in [`STEP`] at the most, and says when it
    /// wants to be called again. A time that is past already means at once.
    pub fn step(&mut self) -> Time {
        let at = now(&self.caller);
        if self.next(at) <= at {
            // Apart from the request that the thread serves.
            let _apart = self.caller.kernel.serve(None);
            self.bell.step(&mut self.replica, at);
        }
        let at = now(&self.caller);
        self.next(at)
    }

    fn next(&self, at: Time) -> Time {
        match self.bell.next(self.replica.next(at), at) {
            Next::Now => at,
            Next::At(then) => then,
        }
    }

    /// Reads until the tree has this epoch, or a later one. **It begins nothing
    /// that could last beyond `until`.** While there is nothing to do it sleeps
    /// until something is due.
    pub fn reach(&mut self, epoch: u64, until: Time) -> bool {
        for _ in 0..STEPS {
            if self.newest().is_some_and(|tree| tree.epoch >= epoch) {
                return true;
            }
            let at = now(&self.caller);
            if at.after(STEP) > until {
                return false;
            }
            let next = self.step().min(until);
            if next > now(&self.caller) {
                let by = count(&self.caller, next);
                let _apart = self.caller.kernel.serve(None);
                if !self.caller.kernel.sleep_until(by) {
                    return false;
                }
            }
        }
        false
    }

    /// Hands in a set, once.
    pub fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade> {
        let mut why = None;
        let made = self.sets.change(until, |client, opts| {
            let asked = set.request(|request| {
                let reply = client.submit(opts, request.clone());
                reply.map(|reply| reply.epoch).map_err(|e| {
                    why = Some(not_made(&e));
                    Undone::of(&e, |_| Why::Refused)
                })
            });
            // A bind that fails after this says nothing of an earlier error.
            if asked.is_ok() {
                why = None;
            }
            asked
        });
        // There may be another epoch, whatever the answer was.
        self.replica.changed();
        made.map_err(|undone| match undone.why {
            Why::Unknown => why.unwrap_or(NotMade::Unknown),
            _ => why.unwrap_or(NotMade::NotNow),
        })
    }
}

/// Why a set isn't made, or isn't known to be.
fn not_made(e: &CallError<'_, Error<'_>>) -> NotMade {
    if e.outcome == Outcome::Indeterminate {
        return NotMade::Unknown;
    }
    match (&e.kind, e.outcome) {
        (ErrorKind::App(own), _) => match own {
            Error::Moved(moved) => NotMade::Moved(moved.epoch),
            Error::Unsigned(stored) => NotMade::Unsigned(stored.epoch),
            Error::NoSpace(_) | Error::LogFull(_) => NotMade::NoSpace,
            Error::NotNow(_) | Error::Sealed(_) | Error::NoState(_) => NotMade::NotNow,
            Error::NotYours(_)
            | Error::Invalid(_)
            | Error::Conflict(_)
            | Error::Covered(_)
            | Error::Spread(_) => NotMade::Fault,
            // `unfinished`, and what a later minor adds.
            _ => NotMade::Unknown,
        },
        // It isn't [`SET`] octets, or the service has less room.
        (
            ErrorKind::Rpc(RpcError::TooLarge(_) | RpcError::Malformed(_)),
            Outcome::Refused | Outcome::Unreachable,
        ) => NotMade::Fault,
        (_, Outcome::Refused | Outcome::Unreachable) => NotMade::NotNow,
        _ => NotMade::Unknown,
    }
}
