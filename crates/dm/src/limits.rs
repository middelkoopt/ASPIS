// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of dm's, in one place, with its reason. What a pad's text may
//! hold is in [`aspis_pad::limits`].
//!
//! Times are in nanoseconds.

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::{pad::v1::consts, surface::v1::consts as surface};
use aspis_pad::limits as text;

const SECOND: u64 = 1_000_000_000;
const MILLISECOND: u64 = 1_000_000;

/// Most pads at once. Each has a transcript of 1 MiB, so they are 16 MiB. It is
/// a guess, to be measured.
pub const PADS: usize = 16;
/// Most windows at once. The console's is one of them, so the last pad may find
/// no place while that is there.
pub const WINDOWS: usize = 16;
/// Most programs with a grant for `aspis.pad/1`: each pad has one at most.
pub const PROGRAMS: usize = 16;

/// How often something may be done: so much at once, and then so much in each
/// second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    pub burst: u32,
    pub per_second: u32,
}

/// What a program may write into a pad, in octets. A burst has room for the
/// longest message, and a log of 1 MiB takes about a second. Both are guesses,
/// to be measured.
pub const WRITES: Rate = Rate {
    burst: 256 << 10,
    per_second: 1 << 20,
};
/// What a line counts at least, so that lines without text cost something too.
/// It is what the transcript needs for a line itself.
pub const LEAST_LINE: usize = 16;

/// How often a pad is drawn at most. More can't be told apart by anybody, and
/// what is in between is never drawn.
pub const DRAWS: u32 = 30;
/// The time between two drawings of a pad.
pub const DRAW_EVERY: u64 = SECOND.div_ceil(DRAWS as u64);

/// Octets of one change of a surface at most. Display SVG takes 65,536, and
/// what dm counts is no less than what an operation takes.
pub const BATCH: usize = 48 << 10;
/// Pixels of all windows' surfaces together, which is Display SVG's limit. A
/// window for which nothing is left keeps its document and has a surface of one
/// pixel until there is room.
pub const PIXELS: i64 = 6_291_456;
/// Pixels of all windows in the root document together, with what is covered.
/// Display SVG bounds the work of a document, and counts a window as if nothing
/// lay over it. With this many the root document takes less than nine tenths of
/// that. One screen of 2560 by 1440 has 3.7 million, so only somebody with a
/// dozen windows of that size sees that those behind aren't drawn.
pub const DRAWN: i64 = 40_000_000;
/// When something is tried again that Display SVG refused.
pub const RETRY: u64 = SECOND / 5;
/// When dm asks for an answer that nobody told it of.
pub const WAITED: u64 = SECOND;

/// How long a call of Display SVG's may take: far longer than one does, and so
/// short that whoever types a letter doesn't wait for a second. After one that
/// took longer nothing is asked for [`RETRY`].
pub const CALL: u64 = 400 * MILLISECOND;
/// How long dm leaves a stream alone in which nothing comes. A server ends one
/// that nobody reads for a minute, and with the screen's stream dm would lose the
/// screen: whoever goes away for two minutes would find it locked.
pub const READ_EVERY: u64 = 30 * SECOND;

/// How often dm asks for the date while there is none, and how often once there
/// is one: the clock may be set meanwhile.
pub const NO_DATE: u64 = 5 * SECOND;
pub const DATE: u64 = 60 * SECOND;

/// Octets of what one key types, as Display SVG has it.
pub const KEY_TEXT: usize = surface::MAX_KEY_TEXT as usize;
/// Keys that wait for a program. A quick typist makes some 20 a second, with
/// one more for each when it goes up.
pub const KEYS_WAIT: usize = consts::MAX_WAITING_KEYS as usize;
/// Keys in one answer. An answer with more wouldn't fit into a message.
pub const KEYS_AT_ONCE: usize = consts::MAX_KEYS as usize;

/// What a page of help may have, in octets and in lines.
pub const PAGE: text::Transcript = text::Transcript {
    octets: 64 << 10,
    lines: 1_000,
};
/// Rows that dm's output takes at most, until somebody presses a key.
pub const SAID_ROWS: usize = 6;

/// How far one command scrolls at most, in pages, lines or columns. A transcript
/// has 10,000 lines.
pub const SCROLLED: i64 = 10_000;

/// Octets of a title that a program sets.
pub const TITLE: usize = consts::MAX_TITLE as usize;
/// Octets of what a change says of itself, once each broken octet is a mark.
pub const CHANGE: usize = 3 * consts::MAX_CHANGE as usize;

/// Questions of programs that wait for a manager. A question takes 5 seconds at
/// most, and nobody waits longer than [`QUEUE_WAIT`]: more than this many would
/// only be refused later.
pub const QUESTIONS: usize = 8;
/// Sessions that are bound before a program asks for them.
pub const AHEAD: usize = 8;
/// How long after a login each of them is asked for that isn't there: at once,
/// and again for a node whose servers have only just started.
pub const AHEAD_AT: [u64; 3] = [0, 10 * SECOND, 30 * SECOND];
/// What dm itself has to ask.
pub const OWN_QUESTIONS: usize = 4;
/// Sessions of the person who is logged in that dm keeps for the next question.
/// Each takes a manager's badge and a slot of dm's.
pub const SESSIONS: usize = 32;
/// Copies of those that one program may have at once. A command of the shell's has
/// two at most. Of one more dm closes the first, so no program takes all the places
/// that a manager has for dm.
pub const LENT: usize = 4;
/// Most action groups that a question names, and octets of a group's name.
pub const GROUPS: usize = consts::MAX_GROUPS as usize;
pub const GROUP_NAME: usize = 63;

/// How long a manager has for a bind, with the policy decision point's part.
pub const ASK: u64 = 5 * SECOND;
/// How long a question may wait for its turn.
pub const QUEUE_WAIT: u64 = 10 * SECOND;
/// How long a session may take to end or to be copied.
pub const SHORT: u64 = SECOND;
/// How long an answer is kept for a program that doesn't come back for it.
pub const ANSWER_KEPT: u64 = 30 * SECOND;
/// When a program is told to ask again. The eventcount says it sooner.
pub const ASK_AGAIN: u64 = 50 * MILLISECOND;

// What the interface says, and what a pad has.
const _: () = {
    assert!(consts::MAX_TEXT as usize == text::LINE_TEXT);
    assert!(consts::MAX_SPANS as usize == text::LINE_SPANS);
    assert!(consts::MAX_NAMES as usize == text::LINE_NAMES);
    assert!(consts::MAX_NAME as usize == text::NAME);
    assert!(consts::MAX_PROMPT as usize == text::PROMPT);
    assert!(consts::MAX_LINE as usize == text::Input::PAD.text);
    // Any call may be made at once by a program that has waited.
    let longest = consts::MAX_ENTRIES * (consts::MAX_TEXT + consts::MAX_NAMES);
    assert!(longest <= WRITES.burst);
    // Even if a read comes late by as much again, no stream of dm's was left alone for
    // as long as its server allows.
    assert!(2 * READ_EVERY <= Timing::at(SECOND).stream_idle);
    // A full queue can be reached: each program has one question.
    assert!(QUESTIONS < PROGRAMS);
    assert!(PROGRAMS >= PADS);
};
