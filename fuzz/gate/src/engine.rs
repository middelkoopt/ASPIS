// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the harness starts a target's libFuzzer program
//! (docs/design/call-language.md, "The harness").
//!
//! libFuzzer's `-rss_limit_mb` reads the process's peak resident memory from
//! `getrusage`, for the first time one second after the start. On Linux that
//! peak outlives `execve`: a program begins with the peak of the memory it
//! replaced, and what `posix_spawn` starts shares its parent's memory until
//! then. So a program that the harness starts directly begins with the
//! harness's own peak, which has nothing to do with the target. The harness
//! reads whole target binaries and `llvm-cov`'s output, and from 2026-12-25
//! on, its peak was over 512 MB on CI. Every merge and every coverage replay
//! that took over a second was then "out of memory", most of them before
//! they had read an input.
//!
//! [`command`] puts a shell between the two. The shell forks once more, and
//! the target's program begins with the shell's peak, about 2 MB. A run has
//! `/usr/bin/time` there, which does the same.

use std::{path::Path, process::Command};

/// The shell's script: its arguments as a command, in a process of its own.
/// The `exit` after it keeps the shell from replacing itself with the
/// command, which would hand on the harness's peak after all.
const FORK: &str = "\"$@\"; exit $?";

/// A command that runs a target's `program` with a peak memory of its own
/// (above). Its exit status is the program's, or 128 and the signal's number
/// if a signal ended it. Whoever kills it has to kill its whole process
/// group ([`kill_group`]), since the program isn't its direct child.
pub fn command(program: &Path) -> Command {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", FORK, "sh"]).arg(program);
    c
}

/// Kills every process of the group that `leader` leads.
pub fn kill_group(leader: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{leader}")])
        .status();
}

/// What a failed libFuzzer process's standard error says went wrong: the
/// panic, libFuzzer's report and the input it saved, or the last lines when
/// it has none of them.
pub fn why(stderr: &str) -> String {
    const SAYS: &[&str] = &[
        "panicked at",
        "ALARM:",
        "libFuzzer:",
        "Test unit written to",
    ];
    let lines: Vec<&str> = stderr.lines().collect();
    let said: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|&(i, l)| {
            // A panic's message is on the line after its place.
            SAYS.iter().any(|s| l.contains(s)) || (i > 0 && lines[i - 1].contains("panicked at"))
        })
        .map(|(_, l)| *l)
        .collect();
    if said.is_empty() {
        lines[lines.len().saturating_sub(10)..].join("\n")
    } else {
        said.join("\n")
    }
}
