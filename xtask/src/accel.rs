// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether QEMU emulates the processor or runs ASPIS on the Mac's own, through
//! Apple's Hypervisor framework (HVF) (ADR 0036, rule 2).
//!
//! **Emulation is the judge.** CI, `matrix` and the kernel-call fuzzer never
//! use anything else, and `test` and `boot-test` only when they are asked to.
//! On the hypervisor a run is 5 to 30 times as fast, with real caches and a
//! real memory order, and so it shows other faults than emulation does.
//!
//! **There is one machine on the hypervisor,** [`MACHINE`]: the Mac's own
//! processor, with Apple's GICv3, which has a GICv2m frame for MSIs and no ITS.
//! A row of the boot test keeps its cores, memory and devices, and its CPU and
//! GIC are this machine's. [`NOT_THERE`] names the rows that need something
//! else.
//!
//! **`auto`**, which `run --window` uses by itself, takes the hypervisor if it
//! can. It never fails for it: it says in one sentence what is used, and why
//! not the other ([`choose`]). That macOS has the hypervisor doesn't say that
//! QEMU may use it, so [`trial`] starts QEMU once.
//!
//! **How a run ends there.** QEMU's status is 0 however a test build ended,
//! since there is no semihosting. The kernel's line [`EXIT`] says it, and
//! [`status`] holds both together.

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::fail;

/// What the hypervisor's machine is called, in logs and directories. It is no
/// value of `--config`.
pub const MACHINE: &str = "host-v3";

/// Its CPU and its GIC, for QEMU.
pub const CPU_AND_GIC: (&str, &str) = ("host", "3");

/// What was asked for with `--accel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accel {
    /// The hypervisor if this machine can, else emulation.
    Auto,
    /// Emulation, by QEMU's TCG.
    Tcg,
    /// The hypervisor, or a refusal.
    Hvf,
}

impl Accel {
    pub fn parse(name: &str) -> Result<Accel, String> {
        match name {
            "auto" => Ok(Accel::Auto),
            "tcg" => Ok(Accel::Tcg),
            "hvf" => Ok(Accel::Hvf),
            _ => Err(format!("bad --accel {name}; use auto, hvf or tcg")),
        }
    }
}

/// What a run asks for that has to do with the processor.
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked<'a> {
    pub accel: Option<Accel>,
    pub window: bool,
    /// Whether `--config` was given.
    pub config: bool,
    pub virtualization: bool,
    pub gdb: bool,
    /// The variable `ASPIS_QEMU_EXTRA`.
    pub extra: &'a str,
}

/// What this program knows of the machine it runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    pub macos: bool,
    /// Whether this program is one for ARM64. One for Intel's processors runs
    /// on Apple's too, and QEMU is one of these then, most likely.
    pub arm64: bool,
    /// macOS's word that it has the hypervisor (`kern.hv_support`).
    pub hypervisor: bool,
}

impl Host {
    fn of_this_program() -> Host {
        let macos = cfg!(target_os = "macos");
        let says = || {
            let mut sysctl = Command::new("sysctl");
            let out = sysctl.args(["-n", "kern.hv_support"]).output();
            out.is_ok_and(|o| o.stdout.trim_ascii() == b"1")
        };
        Host {
            macos,
            arm64: cfg!(target_arch = "aarch64"),
            hypervisor: macos && says(),
        }
    }

    /// Why this machine has no hypervisor for ASPIS, if it has none.
    fn lacks(self) -> Option<&'static str> {
        match self {
            Host { macos: false, .. } => Some("only a Mac has Apple's hypervisor"),
            Host { arm64: false, .. } => Some("this program isn't one for Apple's processors"),
            Host {
                hypervisor: false, ..
            } => Some("macOS offers no hypervisor here"),
            _ => None,
        }
    }
}

/// What a run uses, and the sentence that says so, if anybody asked or looks at
/// a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub hvf: bool,
    pub said: Option<String>,
}

const USES_HVF: &str = "ASPIS runs on Apple's hypervisor, at the processor's own speed";
const USES_TCG: &str = "ASPIS runs in emulation, which is slower";
/// What a debugger takes away there.
const GDB_TAKES: &str = "; the debugger takes the processor's debug registers, so breakpoints that \
                         ASPIS sets itself don't work";

/// What a run uses, or why there is no such machine. `trial` starts QEMU on the
/// hypervisor, and gives QEMU's reason if it can't. It is called at most once,
/// and only if nothing else speaks against the hypervisor.
pub fn choose(
    asked: &Asked<'_>,
    host: Host,
    trial: impl FnOnce() -> Result<(), String>,
) -> Result<Choice, String> {
    let accel = match asked.accel {
        Some(accel) => accel,
        None if asked.window => Accel::Auto,
        None => Accel::Tcg,
    };
    let emulation = |why: Option<String>| Choice {
        hvf: false,
        said: (asked.accel.is_some() || asked.window).then(|| match why {
            Some(why) => format!("{USES_TCG}: {why}"),
            None => USES_TCG.into(),
        }),
    };
    if accel == Accel::Tcg {
        return Ok(emulation(None));
    }
    let against = [
        names_a_machine(asked.extra).then_some("ASPIS_QEMU_EXTRA names the machine itself"),
        asked
            .config
            .then_some("--config names a machine of the emulator's"),
        asked
            .virtualization
            .then_some("--virtualization is for the emulator alone here"),
        host.lacks(),
    ];
    let against = against.into_iter().flatten().next();
    if accel == Accel::Hvf {
        if let Some(why) = against {
            return Err(format!("--accel hvf: {why}"));
        }
        trial().map_err(|e| format!("--accel hvf: QEMU can't use it: {e}"))?;
        let debugger = if asked.gdb { GDB_TAKES } else { "" };
        return Ok(Choice {
            hvf: true,
            said: Some(format!("{USES_HVF}{debugger}")),
        });
    }
    // A debugger's breakpoints are QEMU's in emulation, and the kernel keeps its
    // own.
    let debugger = asked.gdb.then_some("a debugger will attach");
    if let Some(why) = against.or(debugger) {
        return Ok(emulation(Some(why.into())));
    }
    Ok(match trial() {
        Ok(()) => Choice {
            hvf: true,
            said: Some(format!("{USES_HVF} (--accel tcg emulates it)")),
        },
        Err(e) => emulation(Some(format!("QEMU can't use Apple's hypervisor: {e}"))),
    })
}

/// Whether these arguments of QEMU's name an accelerator, a CPU or a machine.
fn names_a_machine(extra: &str) -> bool {
    let names = ["accel", "cpu", "machine", "M", "enable-kvm"];
    extra.split_whitespace().any(|word| {
        let name = word.strip_prefix("--").or(word.strip_prefix('-'));
        name.is_some_and(|name| names.contains(&name))
    })
}

/// How long QEMU may take to start on the hypervisor and to end.
const TRIAL: Duration = Duration::from_secs(5);

/// Starts QEMU on the hypervisor with [`MACHINE`]'s CPU and GIC, stopped, with
/// no image, no devices and no window, and ends it. The error is QEMU's first
/// line about it.
fn trial() -> Result<(), String> {
    let (cpu, gic) = CPU_AND_GIC;
    let mut qemu = Command::new("qemu-system-aarch64");
    qemu.args(["-machine", &format!("virt,gic-version={gic}")])
        .args(["-accel", "hvf", "-cpu", cpu, "-m", "128M", "-S"])
        .args(["-nodefaults", "-display", "none", "-monitor", "stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = qemu.spawn().map_err(|e| e.to_string())?;
    // QEMU may be gone already: then its status says so.
    if let Some(mut monitor) = child.stdin.take() {
        let _ = monitor.write_all(b"quit\n");
    }
    let began = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if began.elapsed() < TRIAL => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("it didn't start within {} s", TRIAL.as_secs()));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let mut says = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut says);
    }
    Err(reason(&says).unwrap_or_else(|| status.to_string()))
}

/// QEMU's first line, without its own name before it.
fn reason(says: &str) -> Option<String> {
    let line = says.lines().map(str::trim).find(|l| !l.is_empty())?;
    let line = line.strip_prefix("qemu-system-aarch64: ").unwrap_or(line);
    Some(line.into())
}

/// Whether `test` or `boot-test` was told to use the hypervisor.
static EVERYWHERE: AtomicBool = AtomicBool::new(false);

/// Whether each run uses the hypervisor that says nothing else.
pub fn everywhere() -> bool {
    EVERYWHERE.load(Ordering::Relaxed)
}

/// Decides what one run uses, says so, and ends this program if there is no such
/// machine.
pub fn decide(asked: &Asked<'_>) -> bool {
    let choice = choose(asked, Host::of_this_program(), trial).unwrap_or_else(|e| fail(e));
    if let Some(said) = choice.said {
        eprintln!("xtask: {said}");
    }
    choice.hvf
}

/// Takes `--accel` out of the arguments of `test` or `boot-test`, and has every
/// run of the command use what it says ([`everywhere`]). Without it they stay in
/// emulation.
pub fn for_all(args: &[String]) -> Vec<String> {
    let (accel, rest) = taken(args).unwrap_or_else(|e| fail(e));
    if accel.is_some() {
        let extra = std::env::var("ASPIS_QEMU_EXTRA").unwrap_or_default();
        let asked = Asked {
            accel,
            extra: &extra,
            ..Asked::default()
        };
        EVERYWHERE.store(decide(&asked), Ordering::Relaxed);
    }
    rest
}

/// The value of `--accel`, and the other arguments.
fn taken(args: &[String]) -> Result<(Option<Accel>, Vec<String>), String> {
    let (mut accel, mut rest) = (None, Vec::new());
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if a != "--accel" {
            rest.push(a.clone());
            continue;
        }
        let value = args.next().ok_or("--accel needs a value")?;
        accel = Some(Accel::parse(value)?);
    }
    Ok((accel, rest))
}

/// The kernel's line before a test build ends QEMU (`kernel/src/testing/
/// exit.rs`), up to the status.
const EXIT: &str = "test exit: ";

/// The status in that line, if it came. No program's line can be one, since the
/// kernel puts the program's number before each.
pub fn said_exit(seen: &str) -> Option<i32> {
    let lines = seen.lines().map(str::trim_end);
    lines
        .filter_map(|l| l.strip_prefix(EXIT)?.parse().ok())
        .next_back()
}

/// The status of a run that ended by itself: `qemu` is QEMU's own, and `seen`
/// what the UART showed.
///
/// - **On the hypervisor** the line has it. QEMU's own counts if it isn't 0,
///   which is a failure of QEMU's.
/// - **In emulation** the line and QEMU's status must be the same.
/// - A run of the kernel's own tests, `must_say`, has failed without the line.
pub fn status(hvf: bool, must_say: bool, qemu: i32, seen: &str) -> Result<i32, String> {
    match said_exit(seen) {
        None if must_say && qemu == 0 => {
            Err("the kernel ended with no word of how its tests went".into())
        }
        None => Ok(qemu),
        Some(said) if hvf && qemu == 0 => Ok(said),
        Some(said) if said == qemu => Ok(qemu),
        Some(said) => Err(format!(
            "the kernel ended with status {said}, and QEMU with {qemu}"
        )),
    }
}

/// The rows of the boot test that [`MACHINE`] can't run, each with what it needs
/// that isn't there. They are reported as not run, never as passed.
pub const NOT_THERE: &[(&str, &str)] = &[];

/// Why the row `name` doesn't run on the hypervisor, if it doesn't.
pub fn not_there(name: &str) -> Option<&'static str> {
    let mut rows = NOT_THERE.iter();
    rows.find(|(row, _)| *row == name).map(|(_, why)| *why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qemu::Options;

    const MAC: Host = Host {
        macos: true,
        arm64: true,
        hypervisor: true,
    };
    const LINUX: Host = Host {
        macos: false,
        arm64: true,
        hypervisor: false,
    };

    /// What is chosen, whether QEMU was tried, and that nothing else is said
    /// than one sentence.
    fn chosen(asked: Asked<'_>, host: Host, works: bool) -> (Result<bool, String>, String, bool) {
        let mut tried = false;
        let choice = choose(&asked, host, || {
            tried = true;
            match works {
                true => Ok(()),
                false => Err("Error: HV_DENIED".into()),
            }
        });
        match choice {
            Ok(c) => {
                let said = c.said.unwrap_or_default();
                assert!(!said.contains('\n'), "{said}");
                assert_eq!(said.starts_with(USES_HVF), c.hvf, "{said}");
                (Ok(c.hvf), said, tried)
            }
            Err(e) => (Err(e.clone()), e, tried),
        }
    }

    const WINDOW: Asked<'static> = Asked {
        accel: None,
        window: true,
        config: false,
        virtualization: false,
        gdb: false,
        extra: "",
    };
    const NOTHING: Asked<'static> = Asked {
        window: false,
        ..WINDOW
    };

    #[test]
    fn a_window_uses_the_hypervisor_by_itself() {
        let (hvf, said, tried) = chosen(WINDOW, MAC, true);
        assert_eq!((hvf, tried), (Ok(true), true));
        assert!(said.contains("--accel tcg"), "{said}");
    }

    /// CI and every unattended run stay in emulation, and say nothing new.
    #[test]
    fn without_a_window_nothing_changes() {
        for host in [MAC, LINUX] {
            let found = chosen(NOTHING, host, true);
            assert_eq!(found, (Ok(false), String::new(), false));
        }
        let config = Asked {
            config: true,
            virtualization: true,
            gdb: true,
            extra: "-accel hvf",
            ..NOTHING
        };
        assert_eq!(chosen(config, MAC, true), (Ok(false), String::new(), false));
    }

    /// All that speaks against the hypervisor, with a word of what is said.
    fn against() -> Vec<(Asked<'static>, Host, &'static str)> {
        let intel = Host {
            arm64: false,
            ..MAC
        };
        let off = Host {
            hypervisor: false,
            ..MAC
        };
        let mut all = vec![
            (WINDOW, LINUX, "only a Mac"),
            (WINDOW, intel, "Apple's processors"),
            (WINDOW, off, "macOS offers no hypervisor"),
            (
                Asked {
                    config: true,
                    ..WINDOW
                },
                MAC,
                "--config",
            ),
            (
                Asked {
                    virtualization: true,
                    ..WINDOW
                },
                MAC,
                "--virtualization",
            ),
        ];
        for extra in [
            "-accel hvf -cpu host",
            "-d int --accel tcg",
            "-cpu max",
            "-machine gic-version=3",
            "-M virt",
        ] {
            all.push((Asked { extra, ..WINDOW }, MAC, "ASPIS_QEMU_EXTRA"));
        }
        all
    }

    /// `auto` falls back, says why, and never fails. Nobody tries QEMU for
    /// nothing.
    #[test]
    fn auto_never_fails() {
        for (asked, host, word) in against() {
            for accel in [None, Some(Accel::Auto)] {
                let (hvf, said, tried) = chosen(Asked { accel, ..asked }, host, true);
                assert_eq!((hvf, tried), (Ok(false), false), "{said}");
                assert!(said.starts_with(USES_TCG) && said.contains(word), "{said}");
            }
        }
        let gdb = Asked {
            gdb: true,
            ..WINDOW
        };
        let (hvf, said, tried) = chosen(gdb, MAC, true);
        assert_eq!((hvf, tried), (Ok(false), false));
        assert!(said.contains("debugger"), "{said}");
        let (hvf, said, tried) = chosen(WINDOW, MAC, false);
        assert_eq!((hvf, tried), (Ok(false), true));
        assert!(said.contains("HV_DENIED"), "{said}");
    }

    /// `hvf` refuses all that, but for a debugger, and says what it takes away.
    #[test]
    fn hvf_is_the_hypervisor_or_a_refusal() {
        let accel = Some(Accel::Hvf);
        for (asked, host, word) in against() {
            let (hvf, said, tried) = chosen(Asked { accel, ..asked }, host, true);
            assert!(hvf.is_err() && !tried, "{said}");
            assert!(
                said.starts_with("--accel hvf: ") && said.contains(word),
                "{said}"
            );
        }
        let (hvf, said, _) = chosen(Asked { accel, ..NOTHING }, MAC, false);
        assert!(hvf.is_err() && said.contains("HV_DENIED"), "{said}");
        for gdb in [false, true] {
            let asked = Asked {
                accel,
                gdb,
                ..NOTHING
            };
            let (hvf, said, tried) = chosen(asked, MAC, true);
            assert_eq!((hvf, tried), (Ok(true), true));
            assert_eq!(said.contains("debug registers"), gdb, "{said}");
        }
    }

    #[test]
    fn tcg_is_emulation_whatever_there_is() {
        let accel = Some(Accel::Tcg);
        for (asked, host, _) in against() {
            for window in [false, true] {
                let asked = Asked {
                    accel,
                    window,
                    ..asked
                };
                let found = chosen(asked, host, true);
                assert_eq!(found, (Ok(false), USES_TCG.into(), false));
            }
        }
    }

    /// Other arguments of QEMU's leave the choice alone.
    #[test]
    fn other_arguments_name_no_machine() {
        for extra in [
            "",
            "-d int -D qemu.log",
            "-device virtio-gpu-pci",
            "-smp 2",
            "cpu",
        ] {
            assert!(!names_a_machine(extra), "{extra}");
        }
    }

    #[test]
    fn the_option_is_taken_out_of_a_commands() {
        let args = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
        let took = |s: &str| taken(&args(s));
        assert_eq!(took("main empty"), Ok((None, args("main empty"))));
        let both = Ok((Some(Accel::Hvf), args("main empty")));
        assert_eq!(took("main --accel hvf empty"), both);
        assert_eq!(took("--accel auto"), Ok((Some(Accel::Auto), Vec::new())));
        assert!(took("main --accel").is_err());
        assert!(took("--accel kvm").unwrap_err().contains("kvm"));
    }

    #[test]
    fn qemus_reason_is_its_first_line() {
        let says = "\nqemu-system-aarch64: -accel hvf: Error: ret = HV_DENIED\nmore\n";
        let is = "-accel hvf: Error: ret = HV_DENIED";
        assert_eq!(reason(says).as_deref(), Some(is));
        assert_eq!(reason("  \n"), None);
    }

    /// The line of the kernel's, which the host reads.
    const PASSED: &str = "test result: ok. 3 passed; 0 failed\r\ntest exit: 0\r\n";
    const FAILED: &str = "KERNEL PANIC: x\r\ntest exit: 101\r\n";
    const HALTED: &str = "power: the firmware returned -1, halted\r\ntest exit: 103\r\n";
    /// None is the kernel's own.
    const NO_WORD: &str = "user:3: test exit: 0\r\ntest exit: \r\ntest exit: 0 or not\r\n x\r\n";

    #[test]
    fn on_the_hypervisor_the_line_has_the_status() {
        for (seen, is) in [(PASSED, 0), (FAILED, 101), (HALTED, 103)] {
            for must_say in [false, true] {
                assert_eq!(status(true, must_say, 0, seen), Ok(is));
                assert!(status(true, must_say, 1, seen).is_err());
            }
        }
        // A power-off has none, and the kernel's tests must have one.
        assert_eq!(status(true, false, 0, NO_WORD), Ok(0));
        assert!(status(true, true, 0, NO_WORD).is_err());
        assert_eq!(status(true, true, 1, NO_WORD), Ok(1));
    }

    #[test]
    fn in_emulation_the_line_and_qemu_agree() {
        for (seen, is) in [(PASSED, 0), (FAILED, 101), (HALTED, 103)] {
            assert_eq!(status(false, true, is, seen), Ok(is));
            assert_eq!(status(false, false, is, seen), Ok(is));
            for other in [0, 1, 101, 103] {
                assert_eq!(status(false, false, other, seen).is_ok(), other == is);
            }
        }
        assert_eq!(status(false, false, 0, NO_WORD), Ok(0));
        assert!(status(false, true, 0, NO_WORD).is_err());
        assert_eq!(status(false, true, 101, NO_WORD), Ok(101));
    }

    /// Which runs have failed if the kernel doesn't say how it ended: its own
    /// tests', and one that ends with a panic. One that boots a node and turns
    /// it off has no such line.
    #[test]
    fn who_must_say_how_it_ended() {
        let ended = |args: &str, seen: &str| {
            let args = ["--test-build", "--args", args].map(String::from);
            let o = Options::try_parse(&args).unwrap();
            [
                Options {
                    hvf: true,
                    ..o.clone()
                },
                o,
            ]
            .map(|o| o.ended(0, seen))
        };
        let fails = |args: &str, seen: &str| ended(args, seen).iter().all(|e| e.is_err());
        let passes = |args: &str, seen: &str| ended(args, seen).iter().all(|e| *e == Ok(0));
        for args in ["", "test.only=gic", "test.fuzz test.fuzz-plant=x"] {
            assert!(fails(args, "") && passes(args, PASSED), "{args}");
        }
        for args in ["test.boot", "test.boot root.x=1", "test.power=off"] {
            assert!(passes(args, "") && passes(args, PASSED), "{args}");
            let panic = "boot: stub 0.1\r\nKERNEL PANIC: x\r\n";
            assert!(fails(args, panic), "{args}");
            let again = format!("{panic}boot: stub 0.1\r\npower: off\r\n");
            assert!(passes(args, &again), "{args}");
        }
    }

    /// The kernel writes the line that is looked for.
    #[test]
    fn the_line_is_the_kernels() {
        let text = include_str!("../../kernel/src/testing/exit.rs");
        assert!(text.contains(&format!("\"{EXIT}{{code}}\"")));
    }
}
