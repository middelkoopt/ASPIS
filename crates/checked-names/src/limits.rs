// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bounds of the name service that checks people.
//!
//! Most say how long it may say to the policy decision point where the
//! directories are, in nanoseconds, before it serves its clients again.
//!
//! No call begins after such a time, and the last one may take what one call
//! may ([`CALL`], or [`CHANGE`]).

use aspis_enforce::{
    Bounds,
    limits::{BIND, CALL, CONNECT, SECOND, USE},
};
use aspis_names::{
    kept::{ANSWER_MS, LIVENESS_MS, is_enough},
    server::LIMITS,
};

/// When nobody waits for it, between two messages.
pub const SLICE: u64 = SECOND / 2;
/// Before a question. A tenant's first question after a start of the policy
/// decision point finds more to say than that only if each call is slow.
pub const TELL: u64 = SECOND;
/// How long one call may take while a client waits whose change it is. The
/// client may be one that needs nobody's answer.
pub const CHANGE: u64 = SECOND;

/// How long a change of the directories may take in the build that checks
/// people, in milliseconds, in place of [`aspis_names::kept::CHANGE_MS`]: one
/// turn may begin with a question about the session, and end with the word to the
/// policy decision point.
pub const CHANGE_MS: u64 = 35_000;

/// The bounds of the check. **One person never has all sessions of the grant
/// that everybody comes with,** the shell's. Four are enough to go down a path
/// and to read a directory meanwhile.
pub const BOUNDS: Bounds = Bounds {
    sessions_of_one: 4,
    ..Bounds::DEFAULT
};
const _: () = assert!(2 * BOUNDS.sessions_of_one <= LIMITS.badges.max as usize);

const MS: u64 = 1_000_000;
/// One question's longest: what is told before it, and itself.
const ASKED: u64 = CONNECT + TELL + CALL;
/// The longest that the service may be away from its endpoint in one turn: a
/// request on a session that has to be asked about first, which changes a
/// directory.
pub const LONGEST_CHANGE: u64 = USE + ASKED + CHANGE_MS * MS + SLICE + CHANGE + ANSWER_MS * MS;
/// The same for a bind.
pub const LONGEST_BIND: u64 = BIND + ASKED + ANSWER_MS * MS;

const _: () = {
    assert!(2 * LONGEST_CHANGE < LIVENESS_MS * MS);
    assert!(LONGEST_BIND < LONGEST_CHANGE);
    assert!(is_enough(CHANGE_MS));
};
