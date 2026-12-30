// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the harness starts a target's libFuzzer program, and how it merges a
//! target's corpus (docs/design/call-language.md, "The harness").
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

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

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

/// The line libFuzzer's merge prints once a pass over the corpus has come to
/// its end (`CrashResistantMerge` in `FuzzerMerge.cpp`).
pub const MERGE_DONE: &str = "MERGE-OUTER: successful in ";

/// What a merge begins its line with that names an input which ended the
/// pass before, and that it has left out since. The path comes next, between
/// single quotes.
const MERGE_INNER: &str = "MERGE-INNER: '";
const MERGE_DROPPED: &str = "' caused a failure at the previous merge step";

/// The inputs that a merge left out because a pass ended on them.
pub fn dropped(log: &str) -> Vec<PathBuf> {
    log.lines()
        .filter_map(|l| {
            l.trim_end()
                .strip_prefix(MERGE_INNER)?
                .strip_suffix(MERGE_DROPPED)
        })
        .map(PathBuf::from)
        .collect()
}

/// A merge of a target's corpus.
pub struct Merge<'a> {
    /// The target's libFuzzer program, and its flags
    /// ([`libfuzzer_flags`](crate::harness::libfuzzer_flags)).
    pub program: &'a Path,
    pub flags: &'a [String],
    /// Where it runs.
    pub cwd: &'a Path,
    /// The corpus, and where the merged one is made before it takes its
    /// place.
    pub corpus: &'a Path,
    pub fresh: &'a Path,
    /// The target's directory of findings.
    pub artifacts: &'a Path,
    /// Where libFuzzer's output goes.
    pub log: &'a Path,
}

/// What a merge came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merged {
    /// The number of inputs before and after, or why there is no merged
    /// corpus, and then the corpus is as it was.
    pub inputs: Option<(usize, usize)>,
    pub why: String,
    /// The files in the directory of findings that hold inputs on which a
    /// pass ended: a crash, a timeout or an out-of-memory. The merged corpus
    /// doesn't have them, so nothing else would tell of them.
    pub findings: Vec<String>,
}

fn names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

impl Merge<'_> {
    /// Merges the corpus into a fresh directory (`-merge=1`), which keeps
    /// only inputs that add coverage, and swaps it in.
    ///
    /// libFuzzer runs the inputs in a process of its own, the inner one, and
    /// starts another when that one ends early, without the input it ended
    /// on. It exits with 0 all the same, even when it gives up before every
    /// input has run, and would then leave a corpus without them. So the
    /// corpus is swapped only if the log says that a pass came to its end
    /// ([`MERGE_DONE`]), and an input left out on the way is a finding.
    pub fn run(&self) -> Merged {
        let mut m = Merged::default();
        let _ = fs::remove_dir_all(self.fresh);
        for d in [self.fresh, self.artifacts] {
            if let Err(e) = fs::create_dir_all(d) {
                m.why = format!("{}: {e}", d.display());
                return m;
            }
        }
        let before = names(self.corpus).len();
        let had = names(self.artifacts);
        let out = command(self.program)
            .current_dir(self.cwd)
            .arg("-merge=1")
            .args(self.flags)
            .arg(format!("-artifact_prefix={}/", self.artifacts.display()))
            .arg(self.fresh)
            .arg(self.corpus)
            .output();
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                m.why = format!("{}: {e}", self.program.display());
                return m;
            }
        };
        let text = String::from_utf8_lossy(&out.stderr);
        let _ = fs::write(self.log, &out.stderr);
        for name in names(self.artifacts).difference(&had) {
            let path = self.artifacts.join(name);
            // The outer process runs no input. If it ends on its own memory,
            // it saves an empty file, which is no finding.
            if fs::metadata(&path).is_ok_and(|f| f.len() == 0) {
                let _ = fs::remove_file(&path);
            } else {
                m.findings.push(name.clone());
            }
        }
        // An input that a pass ended on is a finding even if libFuzzer saved
        // no file, or if there was one of it before.
        for input in dropped(&text) {
            let Some(name) = input.file_name().map(|n| n.to_string_lossy()) else {
                continue;
            };
            if !m.findings.iter().any(|f| f.ends_with(&*name)) {
                let saved = format!("merge-{name}");
                let _ = fs::copy(&input, self.artifacts.join(&saved));
                m.findings.push(saved);
            }
        }
        if !out.status.success() {
            m.why = format!("libFuzzer ended with {}\n{}", out.status, why(&text));
        } else if before > 0 && !text.lines().any(|l| l.starts_with(MERGE_DONE)) {
            m.why = format!("no pass over the corpus came to its end\n{}", why(&text));
        } else if let Err(e) =
            fs::remove_dir_all(self.corpus).and_then(|()| fs::rename(self.fresh, self.corpus))
        {
            m.why = format!("{}: {e}", self.corpus.display());
        } else {
            m.inputs = Some((before, names(self.corpus).len()));
        }
        m
    }
}
