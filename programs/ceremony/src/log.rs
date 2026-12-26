// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's log: the run's own lines, which people and `cargo xtask
//! found` read. **Everybody may read it,** and the run puts no secret into it:
//! `crates/ceremony`'s tests search every line for its secrets.

use aspis_driver::Log;

/// What the kernel's ring takes of one line, less the program's name.
const LONGEST: usize = 240;

/// Logs a line of the run's. What is longer than the ring takes goes on in the
/// next line. A question's facts are always shorter.
pub fn line(log: &Log, line: &str) {
    let mut rest = line;
    while !rest.is_empty() {
        let (first, later) = rest.split_at(end(rest));
        log.say(format_args!("{first}"));
        rest = later.trim_start();
    }
}

/// Where the first line of this text ends: between two words, if that is
/// possible.
fn end(text: &str) -> usize {
    if text.len() <= LONGEST {
        return text.len();
    }
    let mut end = LONGEST;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let (whole, _) = text.split_at(end);
    whole.rfind(' ').filter(|at| *at > 0).unwrap_or(end)
}
