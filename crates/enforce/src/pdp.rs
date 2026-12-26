// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the library needs of the world around it: the policy decision point,
//! the node, and the manager's own objects.

use alloc::{string::String, vec::Vec};

use aspis_authzen::{Resource, TreeKey};
use aspis_interfaces::aspis::pdp::v1::types::Fate;
use aspis_object_id::ObjectId;
use aspis_token::Now;

/// Why the policy decision point gave no answer that can be used now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Away {
    /// The question was too much for one call. Half of it may do.
    Limit,
    /// Its tree is too old to decide from. It may be good again after so many
    /// nanoseconds.
    Stale(u64),
    /// It has too much to do, or isn't ready. The same.
    Overloaded(u64),
    /// It answered from another tree than the newest one that it had named.
    /// Which tree holds has to be asked anew, for all sessions. No other
    /// variant says anything about sessions that weren't asked about.
    OtherTree,
    /// It can't read the question. That is no.
    Refused,
    /// No answer came, or none that can be read.
    Gone,
}

/// The value of the eventcount that advances with each new tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    /// Which session with the policy decision point it is of, each with a
    /// number of its own. On another session, everything that has no epoch
    /// counts from anew.
    pub link: u64,
    pub count: u64,
}

/// `aspis.pdp/1.newest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Newest {
    pub epoch: u64,
    /// The hash of the signed root.
    pub root: [u8; 32],
    /// How long ago it was confirmed that there is no newer one, in
    /// nanoseconds.
    pub age: u64,
    /// How long after a confirmation the realm lets a tree stand, in
    /// nanoseconds: 2 minutes to 24 hours. Then every session ends.
    pub staleness: u64,
    /// How often a directory was moved or taken away.
    pub moves: u64,
}

/// `aspis.pdp/1.realm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realm {
    pub epoch: u64,
    pub domain: String,
    /// The octets of each key that signs tokens.
    pub keys: Vec<Vec<u8>>,
}

/// `aspis.pdp/1.fates`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fates {
    pub epoch: u64,
    /// A static policy or the schema may have changed.
    pub rules: bool,
    /// One for each path, in the order asked.
    pub fates: Vec<Fate>,
}

/// The policy decision point. Each method but [`heard`](Pdp::heard) is one
/// call that ends within [`CALL`](crate::limits::CALL), and gives
/// [`Away::Gone`] without a session. Only [`connect`](Pdp::connect) makes one.
pub trait Pdp {
    /// The eventcount's value now. This is no call. None without a session.
    fn heard(&self) -> Option<Heard>;

    /// Makes a session, with its eventcount, if there is none.
    fn connect(&mut self) -> Result<(), Away>;

    fn newest(&mut self) -> Result<Newest, Away>;

    fn realm(&mut self) -> Result<Realm, Away>;

    /// At most 512 paths.
    fn fates(&mut self, since: u64, paths: &[TreeKey]) -> Result<Fates, Away>;

    /// Asks an AuthZEN batch, and gives the text of the answer.
    fn evaluations(&mut self, request: &str) -> Result<&str, Away>;
}

/// The policy decision point, for a manager of directories: it hears where each
/// of them is (`aspis.pdp/1`, the group `place`). A right on a directory holds
/// for all that is below it, and only this way does it know what that is.
///
/// Each method is one call, as those of [`Pdp`] are, but that it ends within
/// `within` nanoseconds: a manager says some of it while somebody waits. **What
/// was said counts for one run of the policy decision point.** So on another
/// session ([`Heard::link`]) the manager says everything again, and asks nothing
/// before it has: a directory that isn't known is denied.
///
/// After a call without an answer nobody knows whether it was done. Each may be
/// made again.
pub trait Placer {
    /// Nothing that was said before counts any more.
    fn begin_again(&mut self, within: u64) -> Result<(), Away>;

    /// This directory, whose type has this name, is in that one, or at the
    /// top. [`Away::Refused`] if it can't be there, or if there is no room for
    /// it.
    fn place(
        &mut self,
        directory: &ObjectId,
        kind: &str,
        parent: Option<&ObjectId>,
        within: u64,
    ) -> Result<(), Away>;

    /// This directory is gone.
    fn remove(&mut self, directory: &ObjectId, within: u64) -> Result<(), Away>;

    /// Everything was said.
    fn done(&mut self, within: u64) -> Result<(), Away>;
}

/// The node that the manager runs on.
pub trait Node {
    /// The node's count, which runs at the rate that the enforcer was told.
    fn now(&self) -> u64;

    /// The date, if there is one that may be relied on.
    fn date(&mut self) -> Option<Now>;

    /// Random octets that nobody can guess, for the manager's word.
    fn random(&mut self) -> Option<[u8; 16]>;
}

/// The manager's own objects.
pub trait Things {
    /// Shows this object to `see` as it is now: its type, its attributes and
    /// what it is directly in. False if there is no such object, and then `see`
    /// isn't called.
    ///
    /// **The attributes are what a policy decides by,** so they are read anew
    /// each time and none may be left out. The library itself notes which
    /// principals they name.
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool;

    /// An object of which an attribute changed, or what it is in, each once.
    /// The library takes them before it lets anything go on, and asks again
    /// about the sessions on them. So whoever changes an object only notes it
    /// here, in the same step.
    fn changed(&mut self) -> Option<ObjectId> {
        None
    }

    /// Somebody's request on a session goes on, right after this: `subject` is
    /// the person that the session's tokens named, or the program if they named
    /// nobody. None for a session without tokens
    /// ([`Config::trusted`](crate::Config::trusted)).
    ///
    /// It is for a manager whose log says who did something, which keeps it
    /// until the next. **It decides nothing:** whoever comes this far may do
    /// what the request says.
    fn uses(&mut self, subject: Option<&ObjectId>) {
        let _ = subject;
    }
}
