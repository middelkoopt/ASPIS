// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of this library, in one place.
//!
//! **What doesn't fit is refused, and nothing is forgotten silently.** The one
//! memory that forgets by itself is that of checked tokens: such a token is
//! checked again, which costs time and nothing else.

/// A second, in nanoseconds.
pub const SECOND: u64 = 1_000_000_000;

/// A session that has to be asked about again does nothing meanwhile, and ends
/// if there is no answer so long after the tree that made it so (ADR 0085,
/// rule 8). A later tree doesn't begin the time anew.
pub const ANSWER: u64 = 60 * SECOND;
/// The same after a permit's `expires`, when no tree changed.
pub const AFTER_EXPIRY: u64 = 10 * SECOND;
/// How often a manager with sessions asks whether the tree is still confirmed,
/// if nothing makes it ask before.
pub const REFRESH: u64 = 60 * SECOND;
/// How often an idle manager with sessions looks whether the eventcount
/// advanced. That is no call. A request on a session looks by itself, so
/// nothing is used in between that a new tree took away.
pub const LISTEN: u64 = SECOND;

/// The wait after a call that got no answer at all.
pub const AGAIN: u64 = SECOND;
/// It is so many times as long as the call took, if that is more. A call to a
/// policy decision point that has ended waits for its next run, and the manager
/// serves nobody meanwhile. So its clients have four fifths of its time.
pub const FOR_OTHERS: u64 = 4;
/// So this is the longest one, after a call that took all of its time.
pub const LONGEST_PAUSE: u64 = FOR_OTHERS * CALL;
/// The shortest wait that is told to anybody, and the longest that the policy
/// decision point can ask for.
pub const SHORTEST_WAIT: u64 = SECOND / 100;
pub const LONGEST_WAIT: u64 = 5 * SECOND;

/// How long one call to the policy decision point may take. A hard question
/// takes it up to 4 seconds.
pub const CALL: u64 = 5 * SECOND;
/// The same for a new session with it and its eventcount. That is no work, but
/// it may have to wait until a hard question of somebody else's is answered, and
/// then a later try gets it.
pub const CONNECT: u64 = SECOND;
/// A bind or a renewal begins no further call after so long, and is told to
/// come again. The last call may still take all of [`CALL`], so nobody else is
/// served for up to 15 seconds.
pub const BIND: u64 = 10 * SECOND;
/// The same for a request on a session that has to be asked about first: up to 7
/// seconds in all.
pub const USE: u64 = 2 * SECOND;
/// Most calls for one request on a session, and for a bind until its question
/// begins, whatever the count says: more than 1,024 methods need, in batches of
/// 64, with all else. A session's question goes on with the next request. A
/// bind's own question has only its time ([`BIND`]), since it would begin anew.
pub const CALLS: usize = 64;

/// What a manager keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Checked workload identity tokens. Each has its key ready, about 45 KB.
    pub workload_tokens: usize,
    /// Checked access tokens, up to 4 KB each.
    pub access_tokens: usize,
    /// Used proofs, about 100 octets each: how many places all bind grants
    /// share, how many one grant can use, and how many each has for itself,
    /// beside the shared ones. A proof is kept for 180 seconds at most, so this
    /// bounds how often somebody binds.
    pub proofs: usize,
    pub proofs_of_one: usize,
    pub proofs_kept: usize,
    /// Sessions that were bound with tokens.
    pub sessions: usize,
    /// Sessions of one person, or of a program that acts for itself, those that
    /// its methods made among them. One more ends the one that was used longest
    /// ago, and whoever had it binds again.
    ///
    /// Many people may share one grant, the one of the shell that they use, and
    /// the call runtime bounds the sessions of a grant. So a manager sets this
    /// well below that bound, or one of them can keep all others out.
    pub sessions_of_one: usize,
    /// Different paths of the tree, 33 octets each, over all sessions.
    pub paths: usize,
    /// The paths of all sessions, each session's counted by itself, 4 octets
    /// each. One session can have 642.
    pub tags: usize,
}

impl Bounds {
    pub const DEFAULT: Bounds = Bounds {
        workload_tokens: 16,
        access_tokens: 64,
        proofs: 2_048,
        proofs_of_one: 512,
        proofs_kept: 32,
        sessions: 256,
        sessions_of_one: 64,
        paths: 4_096,
        tags: 32_768,
    };
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds::DEFAULT
    }
}
