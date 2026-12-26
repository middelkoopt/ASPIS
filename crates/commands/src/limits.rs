// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of this crate, with its reason.

/// How long a command may take, in seconds (ADR 0105): so long, a person waits
/// without thinking that all has stopped. It begins again with each round of
/// `-r`, and once a person has answered a question. Neither the time that a
/// person takes to answer nor the pause between two rounds counts.
///
/// **A change can take longer, and still happen:** the name service has up to
/// 50 s for a stored directory while its storage is slow. The command then ends
/// `unknown`, which is true.
pub const DEADLINE: u64 = 10;

/// Most action groups that a command asks for in one bind.
pub const GROUPS: usize = 8;
