// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the harness starts a target's program and merges its corpus
//! (`fuzz_gate::engine`): what the program inherits, and what each end of a
//! merge comes to. Small shell scripts stand in for libFuzzer. They print
//! the lines that `CrashResistantMerge` does (`FuzzerMerge.cpp`).

use std::{
    env, fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use fuzz_gate::engine::{self, Merge, Merged};

/// Set for the child process that prints its own peak.
const CHILD: &str = "ASPIS_ENGINE_TEST_PEAK";

/// This process's peak resident memory in MiB, from where libFuzzer's
/// `GetPeakRSSMb` reads it.
fn peak_mib() -> i64 {
    unsafe extern "C" {
        fn getrusage(who: i32, usage: *mut [i64; 32]) -> i32;
    }
    let mut usage = [0i64; 32];
    // SAFETY: `struct rusage` is 144 octets on 64-bit Linux and macOS, less
    // than the array, and 0 is RUSAGE_SELF on both.
    assert_eq!(unsafe { getrusage(0, &mut usage) }, 0);
    // Two `struct timeval`s of 16 octets come before `ru_maxrss`, which is
    // in KiB on Linux and in octets on macOS.
    usage[4] >> if cfg!(target_os = "macos") { 20 } else { 10 }
}

/// A target's program doesn't begin with the harness's peak memory, which
/// libFuzzer would hold against the target's limit. The nightlies from
/// 2026-12-25 on failed so. On macOS a program's peak is always its own, so
/// there this holds however it is started.
#[test]
fn a_program_begins_with_a_peak_of_its_own() {
    if env::var_os(CHILD).is_some() {
        println!("peak {} MiB", peak_mib());
        return;
    }
    const MIB: usize = 1 << 20;
    let mut big = vec![0u8; 512 * MIB];
    for page in big.chunks_mut(4096) {
        page[0] = 1;
    }
    std::hint::black_box(&big);
    drop(big);
    assert!(peak_mib() >= 512, "this process's peak: {}", peak_mib());
    let out = engine::command(&env::current_exe().unwrap())
        .args(["a_program_begins_with_a_peak_of_its_own", "--exact"])
        .arg("--nocapture")
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let peak: i64 = text
        .split_once("peak ")
        .and_then(|(_, r)| r.split_once(" MiB")?.0.parse().ok())
        .unwrap_or_else(|| panic!("no peak in {text}"));
    // The program is this test's own, a debug build of over 100 MiB of which
    // it touches little.
    assert!(peak < 256, "the program began with a peak of {peak} MiB");
}

/// A directory of the test's own, empty.
fn scratch(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("aspis-engine-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn script(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("a program");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Arguments, streams and the exit status go through as they are.
#[test]
fn a_program_is_run_as_it_was_told() {
    let dir = scratch("args");
    let p = script(&dir, "printf '<%s>' \"$@\"; echo oops >&2; exit 71");
    let out = engine::command(&p)
        .args(["a b", "$HOME", "\"quoted\" 'x'", "", "*"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "<a b><$HOME><\"quoted\" 'x'><><*>"
    );
    assert_eq!(out.stderr, b"oops\n");
    assert_eq!(out.status.code(), Some(71));
    let killed = script(&dir, "kill -KILL $$");
    assert_eq!(
        engine::command(&killed).output().unwrap().status.code(),
        Some(128 + 9)
    );
    fs::remove_dir_all(dir).unwrap();
}

/// A kill of the group ends the program, not only the shell before it.
#[test]
fn a_kill_reaches_the_program() {
    let dir = scratch("kill");
    let pid = dir.join("pid");
    let p = script(
        &dir,
        &format!(
            "echo $$ > '{0}.new'; mv '{0}.new' '{0}'; exec sleep 600",
            pid.display()
        ),
    );
    let mut child = engine::command(&p).process_group(0).spawn().unwrap();
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait("the program starts", &|| pid.exists());
    let program = fs::read_to_string(&pid).unwrap();
    let runs = || {
        // A zombie that nobody has waited for yet doesn't run any more.
        let out = Command::new("ps")
            .args(["-o", "stat=", "-p", program.trim()])
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
        !stat.is_empty() && !stat.starts_with('Z')
    };
    assert!(runs());
    engine::kill_group(child.id());
    assert!(!child.wait().unwrap().success());
    wait("the program ends", &|| !runs());
    fs::remove_dir_all(dir).unwrap();
}

/// Merges a corpus of three inputs, `aa`, `bb` and `cc`, with `body` as
/// libFuzzer, in which `$fresh`, `$corpus` and `$findings` are its
/// directories. It gives the outcome, and the names that the corpus and the
/// directory of findings then have.
fn merged(name: &str, body: &str) -> (Merged, Vec<String>, Vec<String>) {
    let dir = scratch(name);
    let (corpus, artifacts) = (dir.join("corpus"), dir.join("artifacts"));
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&artifacts).unwrap();
    for f in ["aa", "bb", "cc"] {
        fs::write(corpus.join(f), f).unwrap();
    }
    // One of a run before, which is no news of the merge's.
    fs::write(artifacts.join("crash-old"), "old").unwrap();
    let program = script(
        &dir,
        &format!(
            "[ \"$1\" = -merge=1 ] && [ \"$2\" = -max_len=9 ] || exit 99\n\
             findings=${{3#-artifact_prefix=}}; fresh=$4; corpus=$5\n{body}"
        ),
    );
    let m = Merge {
        program: &program,
        flags: &["-max_len=9".into()],
        cwd: &dir,
        corpus: &corpus,
        fresh: &dir.join("fresh"),
        artifacts: &artifacts,
        log: &dir.join("log"),
    }
    .run();
    let names = |d: &Path| {
        let mut v: Vec<String> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let (c, a) = (names(&corpus), names(&artifacts));
    fs::remove_dir_all(dir).unwrap();
    (m, c, a)
}

#[test]
fn a_merge_swaps_the_corpus() {
    let (m, corpus, artifacts) = merged(
        "swap",
        "cp \"$corpus/aa\" \"$fresh/aa\"; echo 'MERGE-OUTER: successful in 1 attempt(s)' >&2",
    );
    assert_eq!(m.inputs, Some((3, 1)));
    assert_eq!((m.why, m.findings), (String::new(), vec![]));
    assert_eq!(corpus, ["aa"]);
    assert_eq!(artifacts, ["crash-old"]);
}

/// The outer process over its limit: the corpus stays, the reason is
/// libFuzzer's, and the empty file it saves is no finding.
#[test]
fn a_merge_that_fails_says_why_and_is_no_finding() {
    let (m, corpus, artifacts) = merged(
        "fails",
        "echo '==1== ERROR: libFuzzer: out-of-memory (used: 833Mb; limit: 512Mb)' >&2\n\
         : > \"${findings}oom-da39a3ee\"; exit 71",
    );
    assert_eq!(m.inputs, None);
    assert!(m.why.contains("exit status: 71"), "{}", m.why);
    assert!(m.why.contains("used: 833Mb; limit: 512Mb"), "{}", m.why);
    assert!(m.findings.is_empty());
    assert_eq!(corpus, ["aa", "bb", "cc"]);
    assert_eq!(artifacts, ["crash-old"]);
}

/// An input that ends a pass is left out of the merged corpus, with an exit
/// status of 0. It is a finding, with or without a file that libFuzzer saved.
#[test]
fn a_merge_tells_of_the_inputs_it_drops() {
    let (m, corpus, artifacts) = merged(
        "drops",
        "cp \"$corpus/aa\" \"$fresh/aa\"; cp \"$corpus/bb\" \"${findings}crash-bb\"\n\
         echo \"MERGE-INNER: '$corpus/bb' caused a failure at the previous merge step\" >&2\n\
         echo \"MERGE-INNER: '$corpus/cc' caused a failure at the previous merge step\" >&2\n\
         echo 'MERGE-OUTER: successful in 3 attempt(s)' >&2",
    );
    assert_eq!(m.inputs, Some((3, 1)));
    assert_eq!(m.findings, ["crash-bb", "merge-cc"]);
    assert_eq!(corpus, ["aa"]);
    assert_eq!(artifacts, ["crash-bb", "crash-old", "merge-cc"]);
}

/// libFuzzer gives up after as many passes as there are inputs, and still
/// exits with 0. Inputs that never ran would be lost with the corpus.
#[test]
fn a_merge_without_a_whole_pass_keeps_the_corpus() {
    let (m, corpus, _) = merged(
        "gives-up",
        "echo 'MERGE-OUTER: attempt 3' >&2\n\
         echo 'MERGE-OUTER: 0 new files with 0 new features added; 0 new coverage edges' >&2",
    );
    assert_eq!(m.inputs, None);
    assert!(m.why.contains("no pass"), "{}", m.why);
    assert_eq!(corpus, ["aa", "bb", "cc"]);
}
