// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of this crate, with its reason.

use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, node::v1 as node,
    pad::v1 as pad, people::v1 as people,
};
use idl_rt::meta::InterfaceMeta;

/// How long dm has for a call, in milliseconds. It waits for nobody, so this is
/// for a machine that is slow.
pub const DM: u64 = 2_000;
/// When dm is asked again that gave no answer, in milliseconds.
pub const AGAIN: u64 = 250;

/// How long a stopped line has to end, and one whose time is over, in
/// milliseconds. Then the whole shell ends (the guide says so).
pub const GRACE: u64 = 2_000;
/// How often the call of a stopped line is canceled, in milliseconds. A cancel
/// of a thread that waits for nothing leaves nothing behind, so one isn't
/// enough.
pub const CANCEL_EVERY: u64 = 5;

/// How long a completion may ask, in milliseconds. It shows what it has by then.
pub const TAB: u64 = 300;
/// Names that a completion looks at. It shows 200 of them, and more than this
/// take longer than [`TAB`] on any server.
pub const FOUND: usize = 4_096;

/// Lines that were typed ahead and that the shell has taken from dm, since they
/// stood before the answer to a question. dm keeps 16. With more than this,
/// nobody can answer any more, and that means no.
pub const HELD: usize = 32;

/// Octets of a line that has surely come in a message, and not through the memory
/// for long answers. That one is overwritten behind each line that is longer.
pub const SHORT: usize = 512;

/// How many changes `stcode -u` lists, the newest.
pub const UNKNOWN: usize = 32;
/// Octets of a command's text that is kept for `stcode`. That is as much as a part
/// of a line can name in dm, so what is whole can be chosen.
pub const KEPT: usize = 1_024;
/// Octets of what dm is told of a change.
pub const TEXT: usize = pad::consts::MAX_CHANGE as usize;

/// Room for a request to dm, with its header: one line as long as they get, or
/// a completion. Several short ones go in one call.
pub const REQUEST: usize = 10 << 10;
/// How often a call is made again that dm holds back, since the pad has had
/// enough for now. Its longest wait is a quarter of a second.
pub const HELD_BACK: usize = 64;

/// Octets of the longest answer of dm's, without its header: a line that a
/// person entered.
pub const PAD_ANSWER: usize = longest(&pad::META);
/// The same of all that a command asks. **One room for them is enough,** since
/// a command has one session with such answers at a time.
pub const COMMAND_ANSWER: usize = {
    let all: [&InterfaceMeta; 5] = [
        &node::META,
        &people::META,
        &directory::META,
        &collection::META,
        &base::META,
    ];
    let mut most = 0;
    let mut rest: &[&InterfaceMeta] = &all;
    while let [meta, others @ ..] = rest {
        let length = longest(meta);
        if length > most {
            most = length;
        }
        rest = others;
    }
    most
};

const fn longest(meta: &InterfaceMeta) -> usize {
    let mut most = 0;
    let mut rest = meta.methods;
    while let [method, others @ ..] = rest {
        if let Some(reply) = &method.reply
            && reply.max > most
        {
            most = reply.max;
        }
        rest = others;
    }
    most as usize
}

// A line with its names, its spans of 9 octets each, and what is around them.
const _: () = {
    let line = pad::consts::MAX_TEXT + pad::consts::MAX_NAMES + 9 * pad::consts::MAX_SPANS;
    assert!(line as usize + 512 <= REQUEST);
    assert!(pad::consts::MAX_COMPLETION as usize + 512 <= REQUEST);
};
