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
/// Every session ends when nobody has confirmed for so long that the tree is
/// the newest one (ADR 0085, rule 10).
pub const UNCONFIRMED: u64 = 600 * SECOND;
/// How often a manager with sessions asks whether the tree is still confirmed,
/// if nothing makes it ask before.
pub const REFRESH: u64 = 60 * SECOND;
/// How often an idle manager with sessions looks whether the eventcount
/// advanced. That is no call. A request on a session looks by itself, so
/// nothing is used in between that a new tree took away.
pub const LISTEN: u64 = SECOND;

/// The wait after a call that got no answer at all.
pub const AGAIN: u64 = SECOND;
/// It is so many times as long as the call took, if that is more, and never
/// longer than [`LONGEST_WAIT`]. A call to a policy decision point that has
/// ended waits for its next run, and the manager serves nobody meanwhile. So its
/// clients have four fifths of its time.
pub const FOR_OTHERS: u64 = 4;
/// The shortest wait that is told to anybody, and the longest that there is,
/// also if the policy decision point says a longer one.
pub const SHORTEST_WAIT: u64 = SECOND / 100;
pub const LONGEST_WAIT: u64 = 5 * SECOND;

/// How long one call to the policy decision point may take. A hard question
/// takes it up to 4 seconds.
pub const CALL: u64 = 5 * SECOND;
/// The same for a new session with it. That is no work, but it may have to
/// wait until a hard question of somebody else's is answered, and then a later
/// try gets it.
pub const CONNECT: u64 = SECOND;
/// A bind or a renewal makes no further call after so long, and is told to
/// come again.
pub const BIND: u64 = 10 * SECOND;
/// The same for a request on a session that has to be asked about first.
pub const USE: u64 = 2 * SECOND;
/// Most calls for one request on a session or one bind, whatever the count
/// says: more than 1,024 methods need, in batches of 64, with all else.
pub const CALLS: usize = 64;

/// What a manager keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Checked workload identity tokens. Each has its key ready, about 45 KB.
    pub workload_tokens: usize,
    /// Checked access tokens, up to 4 KB each.
    pub access_tokens: usize,
    /// Used proofs, of all programs and of one, about 100 octets each. A proof
    /// is kept for 180 seconds at most, so this bounds how often a program
    /// binds.
    pub proofs: usize,
    pub proofs_of_one: usize,
    /// Sessions that were bound with tokens.
    pub sessions: usize,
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
        sessions: 256,
        paths: 4_096,
        tags: 32_768,
    };
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds::DEFAULT
    }
}
