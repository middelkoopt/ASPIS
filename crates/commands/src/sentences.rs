// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every sentence and every question of the commands, each once. What an
//! interface's error means stands in `aspis-words`' table, and so do the words
//! about what happened.
//!
//! All of it is a default of Claude's.

// Of paths.
pub const LONG_PATH: &str = "The path is too long, or a link on it makes it so.";
pub const MANY_LINKS: &str = "The path leads through more than 40 links. They may go in a circle.";
pub const MANY_STEPS: &str = "The path takes too many steps.";
pub const NO_VALUE: &str = "A link on the path names a variable that has no value here.";
pub const ELSEWHERE: &str = "Another server keeps what is there, and no command can ask it yet.";

// Of answers.
pub const NO_SENSE: &str = "The server's answer makes no sense.";
pub const NO_SESSION: &str = "The server gave no session that can be used.";
pub const MISTAKE: &str = "The command asked for what it may not. That is a mistake in ASPIS.";

// Of changes.
pub const UNTOLD: &str = "Nobody could be told of the change before it was sent, so it wasn't.";
pub const NOT_YES: &str = "You didn't say yes.";

// Of single commands.
pub const NO_LINK: &str = "It isn't a link.";
pub const NOT_DESCRIBED: &str = "It doesn't describe itself yet.";
pub const NO_DATE: &str = "The node has no date.";
pub const UNSURE_DATE: &str = "The time is too unsure to rely on.";
pub const NO_TODAY: &str = "A time alone means one of today, and the node has no date that you may see. Write the date too.";
pub const NO_MOMENT: &str =
    "Nobody knows when you entered this line, so its time may be wrong. Type it again.";
pub const LOST_LINES: &str = "Some lines of the log were overwritten before they could be read.";

/// What `shut` asks, and with `-r`.
pub const SHUT: &str = "This node starts again only when somebody types its passphrase. Shut down?";
pub const SHUT_AND_START: &str =
    "This node then starts again, and waits until somebody types its passphrase. Shut down?";
/// What `calendar` asks before the clock goes back. Between the two stands the
/// time that somebody vouched for.
pub const BACK: [&str; 2] = [
    "The node's clock was at ",
    " UTC already. If it goes back, dates that it gave since then lie in the future. Go back?",
];

// What `date -a` says of the clock.
pub const SYNCHRONIZED: &str = "A clock that the node trusts agreed a moment ago.";
pub const HOLDOVER: &str = "No clock confirms the time now, so it gets less sure.";
pub const UNSYNCHRONIZED: &str =
    "The time is no longer confirmed, or other clocks say another one.";
pub const UNSET: &str = "Nobody has vouched for a time since the node started.";
pub const OTHER_STATE: &str =
    "The node says something of its clock that this command doesn't know.";
