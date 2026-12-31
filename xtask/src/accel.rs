// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether QEMU emulates the processor or runs ASPIS on the Mac's own, through
//! Apple's Hypervisor framework (HVF) (ADR 0036, rule 2).
//!
//! **On a Mac that can, a local boot runs on the hypervisor by itself.** The
//! caches and the order of memory accesses are real ones there, and so it shows
//! other faults than emulation does. It is also faster: 87 rows of the boot test
//! took 2.2 times less time together (2026-12-30, an M5 Max), one of them 7 times
//! less, and those that wait on purpose about the same. GitHub's boots are all
//! emulated, on the two configurations of ADR 0036, rule 3, and so is every boot
//! on Linux.
//! **`--accel tcg`, or [`VARIABLE`] with that value, has a Mac do the same,** for
//! the whole run once some chunks are joined, and to look for the cause of a
//! failure on GitHub.
//!
//! **What was asked for** is the option, else the variable, else the default
//! ([`choose`]). `auto` takes the hypervisor if it can. It never fails for it: it
//! says in one sentence what is used, and why not the other. That macOS has the
//! hypervisor doesn't say that QEMU may use it, so [`trial`] starts QEMU once.
//!
//! **There is one machine on the hypervisor,** [`MACHINE`]: the Mac's own
//! processor, with Apple's GICv3, which has a GICv2m frame for MSIs and no ITS.
//! A boot keeps its cores, memory and devices, and its CPU and GIC are this
//! machine's. `test`, `boot-test` and `matrix` decide for each boot by what it
//! needs ([`Need`], [`place`]), and say so in a line of its own ([`begin`]). At
//! the end they count both kinds ([`counted`]), so that no run looks like more
//! than it was.
//!
//! **`ASPIS_QEMU_EXTRA` may name an accelerator too.** QEMU then uses that one,
//! and xtask says so, adds none of its own, and judges the run by it
//! ([`accelerator`]).
//!
//! **How a run ends there.** QEMU's status is 0 however a test build ended,
//! since there is no semihosting. The kernel's line [`EXIT`] says it, and
//! [`status`] holds both together.

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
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
        Accel::named(name).ok_or(format!("bad --accel {name}; use auto, hvf or tcg"))
    }

    pub fn named(name: &str) -> Option<Accel> {
        match name {
            "auto" => Some(Accel::Auto),
            "tcg" => Some(Accel::Tcg),
            "hvf" => Some(Accel::Hvf),
            _ => None,
        }
    }
}

/// The variable that does what `--accel` does, for each command that takes the
/// option and wasn't given it.
pub const VARIABLE: &str = "ASPIS_ACCEL";

/// What was asked for, by the option or else by [`VARIABLE`], whose empty value
/// asks for nothing.
fn asked_for(option: Option<Accel>, variable: &str) -> Result<Option<Accel>, String> {
    // A wrong value is an error whether or not the option hides it.
    let by_variable = match variable {
        "" => None,
        name => Some(Accel::named(name).ok_or(format!(
            "bad {VARIABLE}={name}; use auto, hvf or tcg, or unset it"
        ))?),
    };
    Ok(option.or(by_variable))
}

/// What a run asks for that has to do with the processor.
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked<'a> {
    /// By the option or the variable.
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
    /// Whether this is one of CI's machines, which set `CI`. Those with macOS
    /// use nothing by themselves either that GitHub's Linux ones don't have.
    pub ci: bool,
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
            ci: std::env::var_os("CI").is_some(),
        }
    }

    /// Whether a boot tries the hypervisor that nobody asked for.
    fn is_a_developers_mac(self) -> bool {
        self.macos && !self.ci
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

/// What a run uses, and the sentence that says so. There is none where nobody
/// asked and there is nothing to choose: on Linux and in CI.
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
    if let Some(name) = accelerator(asked.extra)
        && name != "tcg"
    {
        return chosen_by_the_extra(asked, name);
    }
    let accel = match asked.accel {
        Some(accel) => accel,
        None if asked.window || host.is_a_developers_mac() => Accel::Auto,
        None => Accel::Tcg,
    };
    let emulation = |why: Option<String>| Choice {
        hvf: false,
        said: (asked.accel.is_some() || accel == Accel::Auto).then(|| match why {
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

/// What a run uses if `ASPIS_QEMU_EXTRA` names the accelerator `name`, which
/// isn't the emulator. Nobody tries it: QEMU says itself if it can't. It is an
/// error if `--accel` names one as well.
fn chosen_by_the_extra(asked: &Asked<'_>, name: &str) -> Result<Choice, String> {
    let named = match asked.accel {
        Some(Accel::Hvf) => "hvf",
        Some(Accel::Tcg) => "tcg",
        Some(Accel::Auto) | None => {
            let hvf = name == "hvf";
            let mut said = match hvf {
                true => format!("{USES_HVF}, as ASPIS_QEMU_EXTRA says"),
                false => format!("QEMU runs ASPIS with {name}, as ASPIS_QEMU_EXTRA says"),
            };
            if hvf && asked.gdb {
                said.push_str(GDB_TAKES);
            }
            return Ok(Choice {
                hvf,
                said: Some(said),
            });
        }
    };
    Err(format!(
        "--accel {named}: ASPIS_QEMU_EXTRA names the accelerator {name} itself"
    ))
}

/// The accelerator that these arguments of QEMU's name, if any: the first, which
/// QEMU tries first.
pub fn accelerator(extra: &str) -> Option<&str> {
    let mut words = extra.split_whitespace();
    while let Some(word) = words.next() {
        let name = word.strip_prefix("--").or(word.strip_prefix('-'));
        let found = match name {
            Some("accel") => words.next().and_then(|v| v.split(',').next()),
            Some("machine" | "M") => words.next().and_then(|v| {
                let accel = v.split(',').find_map(|p| p.strip_prefix("accel="))?;
                accel.split(':').next()
            }),
            Some("enable-kvm") => Some("kvm"),
            _ => None,
        };
        // `-accel accel=hvf` is another way to say `-accel hvf`.
        if let Some(found) = found {
            return Some(found.strip_prefix("accel=").unwrap_or(found));
        }
    }
    None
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

/// Decides what one run uses, says so, and ends this program if there is no such
/// machine.
pub fn decide(asked: &Asked<'_>) -> bool {
    decided(asked).0
}

/// The same, with the sentence.
fn decided(asked: &Asked<'_>) -> (bool, Option<String>) {
    let variable = std::env::var(VARIABLE).unwrap_or_default();
    let accel = asked_for(asked.accel, &variable).unwrap_or_else(|e| fail(e));
    let asked = Asked { accel, ..*asked };
    let choice = choose(&asked, Host::of_this_program(), trial).unwrap_or_else(|e| fail(e));
    if let Some(said) = &choice.said {
        eprintln!("xtask: {said}");
    }
    (choice.hvf, choice.said)
}

/// The machines that the boots of a `test`, a `boot-test` or a `matrix` get.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Machines {
    /// Each its configuration, in emulation.
    #[default]
    Emulated,
    /// [`MACHINE`], or none.
    Hypervisor,
    /// Whichever fits it ([`Need`]).
    Each,
}

/// What a boot needs of its machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Its cores, memory and devices. Its configuration was only the usual one.
    Nothing,
    /// The same, but it is there for the configuration that it names, or
    /// another boot of the same run does the same on [`MACHINE`]. So it goes
    /// there only if all do.
    Rather(&'static str),
    /// What [`MACHINE`] hasn't got.
    Emulator(&'static str),
}

/// Where a boot runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Hypervisor,
    /// With the reason, if others run on the hypervisor.
    Emulated(Option<&'static str>),
    /// It isn't run, and has not passed.
    Nowhere(&'static str),
}

/// Where a boot with this need runs. This is the whole rule.
pub fn place(machines: Machines, need: Need) -> Place {
    match (machines, need) {
        (Machines::Emulated, _) => Place::Emulated(None),
        (Machines::Each, Need::Rather(why) | Need::Emulator(why)) => Place::Emulated(Some(why)),
        (Machines::Hypervisor, Need::Emulator(why)) => Place::Nowhere(why),
        (Machines::Hypervisor | Machines::Each, _) => Place::Hypervisor,
    }
}

impl Place {
    /// The line about the boot `what`, which names the configuration `config`.
    fn said(self, what: &str, config: &str) -> String {
        match self {
            Place::Hypervisor => {
                format!("{what}: on {MACHINE}, Apple's hypervisor, in place of {config}")
            }
            Place::Emulated(None) => format!("{what}: on {config}, emulated"),
            Place::Emulated(Some(why)) => format!("{what}: on {config}, emulated: {why}"),
            Place::Nowhere(why) => format!("{what}: NOT RUN, not on the hypervisor: {why}"),
        }
    }
}

/// How many boots ran where.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Count {
    hypervisor: usize,
    emulated: usize,
    not_run: usize,
}

impl Count {
    /// The lines for the end of a command.
    fn said(self) -> Vec<String> {
        let Count {
            hypervisor,
            emulated,
            not_run,
        } = self;
        let parts = [
            (hypervisor, "on Apple's hypervisor"),
            (emulated, "emulated"),
            (not_run, "NOT RUN"),
        ];
        let parts = parts.iter().filter(|(n, _)| *n > 0);
        let parts: Vec<String> = parts.map(|(n, what)| format!("{n} {what}")).collect();
        let all = hypervisor + emulated + not_run;
        if all == 0 {
            return Vec::new();
        }
        let mut lines = vec![format!(
            "{all} {}: {}",
            if all == 1 { "boot" } else { "boots" },
            parts.join(", ")
        )];
        if hypervisor > 0 {
            lines.push(format!(
                "GitHub emulates all of them, and so does --accel tcg or {VARIABLE}=tcg here"
            ));
        }
        lines
    }
}

/// What the command that runs has decided and done.
#[derive(Debug, Default)]
struct State {
    machines: Machines,
    /// Why there is no hypervisor, if it was wanted.
    without: Option<String>,
    /// Whether the boot that is being made is on the hypervisor.
    now: bool,
    count: Count,
}

static STATE: Mutex<State> = Mutex::new(State {
    machines: Machines::Emulated,
    without: None,
    now: false,
    count: Count {
        hypervisor: 0,
        emulated: 0,
        not_run: 0,
    },
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the boots of this command get.
pub fn machines() -> Machines {
    state().machines
}

/// Whether the boot that is being made is on the hypervisor ([`begin`]).
pub fn now() -> bool {
    state().now
}

/// Whether a boot of this command's with this need runs on the hypervisor.
pub fn on_the_hypervisor(need: Need) -> bool {
    place(machines(), need) == Place::Hypervisor
}

/// Whether no machine of this command's can run a boot with this need.
pub fn has_no_place(need: Need) -> bool {
    matches!(place(machines(), need), Place::Nowhere(_))
}

/// [`begin`] for a boot that was counted before, and is made once more.
pub fn begin_again(what: &str, config: &str, need: Need) {
    let mut state = state();
    let place = place(state.machines, need);
    state.now = place == Place::Hypervisor;
    eprintln!("xtask: again: {}", place.said(what, config));
}

/// Decides where the boot `what` runs, says so and counts it. Each
/// `qemu::Options` that is made from here on is for that machine. `false` if it
/// can't be run.
pub fn begin(what: &str, config: &str, need: Need) -> bool {
    let mut state = state();
    let place = place(state.machines, need);
    state.now = place == Place::Hypervisor;
    match place {
        Place::Hypervisor => state.count.hypervisor += 1,
        Place::Emulated(_) => state.count.emulated += 1,
        Place::Nowhere(_) => state.count.not_run += 1,
    }
    eprintln!("xtask: {}", place.said(what, config));
    !matches!(place, Place::Nowhere(_))
}

/// Has every boot of this process be on the hypervisor, or in emulation: its
/// parent decided, for one boot (`side_by_side`).
pub fn only(hvf: bool) {
    let mut state = state();
    state.now = hvf;
    state.machines = match hvf {
        true => Machines::Hypervisor,
        false => Machines::Emulated,
    };
}

/// Says at the end of a command how many boots ran where, and why there was no
/// hypervisor if it was wanted.
pub fn counted() {
    let state = state();
    for line in state.count.said().iter().chain(&state.without) {
        eprintln!("xtask: {line}");
    }
}

/// How many boots of this command weren't run, which its last line must say.
pub fn not_run() -> usize {
    state().count.not_run
}

/// Takes `--accel` out of the arguments of `test`, `boot-test` or `matrix`, and
/// decides which machines the boots of the command get ([`machines`]).
pub fn for_all(args: &[String]) -> Vec<String> {
    let (accel, rest) = taken(args).unwrap_or_else(|e| fail(e));
    let extra = std::env::var("ASPIS_QEMU_EXTRA").unwrap_or_default();
    let variable = std::env::var(VARIABLE).unwrap_or_default();
    let accel = asked_for(accel, &variable).unwrap_or_else(|e| fail(e));
    let asked = Asked {
        accel,
        extra: &extra,
        ..Asked::default()
    };
    let (hvf, said) = decided(&asked);
    let mut state = state();
    state.machines = match (hvf, accel) {
        (false, _) => Machines::Emulated,
        (true, Some(Accel::Hvf)) => Machines::Hypervisor,
        // Every QEMU of the command has those arguments.
        (true, _) if accelerator(&extra).is_some() => Machines::Hypervisor,
        (true, _) => Machines::Each,
    };
    state.without = said.filter(|_| !hvf && accel != Some(Accel::Tcg));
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
/// that isn't there: a part of the machine, or the time that emulation takes.
/// They are emulated, or not run if all must be on the hypervisor. A row that
/// only fails there for another reason isn't one of them.
pub const NOT_THERE: &[(&str, &str)] = &[
    ("entropy-max-v3", NO_RNDRRS),
    ("entropy-1-core-max-v3", NO_RNDRRS),
    ("entropy-8-cores-max-v3", NO_RNDRRS),
    ("pdp-serves", NO_RNDRRS),
    ("pdp-serves-1-core", NO_RNDRRS),
    ("pdp-serves-8-cores", NO_RNDRRS),
    ("pdp-restore", NO_RNDRRS),
    ("pdp-restore-1-core", NO_RNDRRS),
    ("pdp-restore-8-cores", NO_RNDRRS),
    ("pdp-sizes", NO_RNDRRS),
    ("pdp-sizes-1-core", NO_RNDRRS),
    ("pdp-sizes-8-cores", NO_RNDRRS),
    ("pdp-production", NO_RNDRRS),
    ("enforce", NO_RNDRRS),
    ("enforce-1-core", NO_RNDRRS),
    ("enforce-8-cores", NO_RNDRRS),
    (
        "display-pass-1-core",
        "a band is copied before the client has a turn to take its memory back",
    ),
    ("power-early", "the start is over before the command comes"),
    ("entropy-bus-1-core", OTHER_ORDER),
    ("names-kept-1-core", OTHER_ORDER),
    ("net-user-1-core", OTHER_ORDER),
    ("names-full", "no change of a name takes a second"),
    ("store-pressure", SHORT_COMMIT),
    ("store-pressure-1-core", SHORT_COMMIT),
];

const NO_RNDRRS: &str = "Apple's processors have no RNDRRS, the only source of this row";
/// On one core a server's first lines come before the root server's about it.
const OTHER_ORDER: &str = "the row reads an order from lines that two programs write at once";
const SHORT_COMMIT: &str = "the commit is over before memory gets short";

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
        ci: false,
    };
    const LINUX: Host = Host {
        macos: false,
        arm64: true,
        hypervisor: false,
        ci: false,
    };
    /// GitHub's machines, the Linux ones of today and one with macOS.
    const CI: [Host; 2] = [Host { ci: true, ..LINUX }, Host { ci: true, ..MAC }];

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

    /// On Linux and in CI every run that names nothing is emulated, as it was
    /// before there was a hypervisor, and nothing is said or tried.
    #[test]
    fn on_linux_and_in_ci_nothing_changes() {
        let config = Asked {
            config: true,
            virtualization: true,
            gdb: true,
            extra: "-cpu max -accel tcg",
            ..NOTHING
        };
        for host in [LINUX, CI[0], CI[1]] {
            for asked in [NOTHING, config] {
                let found = chosen(asked, host, true);
                assert_eq!(found, (Ok(false), String::new(), false));
            }
        }
    }

    /// A developer's Mac uses the hypervisor by itself, and says so. If it can't,
    /// it says that too.
    #[test]
    fn a_developers_mac_uses_it_by_itself() {
        let (hvf, said, tried) = chosen(NOTHING, MAC, true);
        assert_eq!((hvf, tried), (Ok(true), true));
        assert!(said.contains("--accel tcg"), "{said}");
        let (hvf, said, tried) = chosen(NOTHING, MAC, false);
        assert_eq!((hvf, tried), (Ok(false), true));
        assert!(said.contains("HV_DENIED"), "{said}");
        for (asked, host, word) in against().into_iter().filter(|(_, h, _)| h.macos) {
            let asked = Asked {
                window: false,
                ..asked
            };
            let (hvf, said, tried) = chosen(asked, host, true);
            assert_eq!((hvf, tried), (Ok(false), false), "{said}");
            assert!(said.contains(word), "{said}");
        }
    }

    #[test]
    fn the_option_comes_before_the_variable() {
        use Accel::{Auto, Hvf, Tcg};
        assert_eq!(asked_for(None, ""), Ok(None));
        for (name, is) in [("auto", Auto), ("tcg", Tcg), ("hvf", Hvf)] {
            assert_eq!(asked_for(None, name), Ok(Some(is)));
            assert_eq!(asked_for(Some(Tcg), name), Ok(Some(Tcg)));
            assert_eq!(asked_for(Some(is), ""), Ok(Some(is)));
        }
        for bad in ["TCG", "kvm", " tcg", "1"] {
            for option in [None, Some(Tcg)] {
                let why = asked_for(option, bad).unwrap_err();
                assert!(why.contains(VARIABLE) && why.contains(bad), "{why}");
            }
        }
    }

    /// The rule for the machine of each boot, whole.
    #[test]
    fn a_boots_machine_is_by_what_it_needs() {
        use Machines::{Each, Emulated, Hypervisor};
        let (rather, needs) = (Need::Rather("why"), Need::Emulator("RNDR"));
        for (machines, need, is) in [
            (Emulated, Need::Nothing, Place::Emulated(None)),
            (Emulated, rather, Place::Emulated(None)),
            (Emulated, needs, Place::Emulated(None)),
            (Each, Need::Nothing, Place::Hypervisor),
            (Each, rather, Place::Emulated(Some("why"))),
            (Each, needs, Place::Emulated(Some("RNDR"))),
            (Hypervisor, Need::Nothing, Place::Hypervisor),
            (Hypervisor, rather, Place::Hypervisor),
            (Hypervisor, needs, Place::Nowhere("RNDR")),
        ] {
            assert_eq!(place(machines, need), is, "{machines:?} {need:?}");
            let said = is.said("boot test x", "a72-v2");
            assert!(said.starts_with("boot test x: ") && !said.contains('\n'));
            assert_eq!(
                said.contains("hypervisor, in place"),
                is == Place::Hypervisor
            );
            assert_eq!(
                said.contains(", emulated"),
                matches!(is, Place::Emulated(_))
            );
            assert_eq!(said.contains("NOT RUN"), matches!(is, Place::Nowhere(_)));
        }
        assert_eq!(Machines::default(), Emulated);
    }

    /// The count never leaves out what wasn't run, nor that GitHub does
    /// otherwise.
    #[test]
    fn the_boots_are_counted_by_where_they_ran() {
        let count = |hypervisor, emulated, not_run| {
            let count = Count {
                hypervisor,
                emulated,
                not_run,
            };
            count.said()
        };
        assert_eq!(count(0, 0, 0), [""; 0]);
        assert_eq!(count(0, 94, 0), ["94 boots: 94 emulated"]);
        assert_eq!(count(0, 1, 0), ["1 boot: 1 emulated"]);
        let said = count(80, 13, 1);
        let first = "94 boots: 80 on Apple's hypervisor, 13 emulated, 1 NOT RUN";
        assert_eq!(said[0], first);
        assert!(said[1].starts_with("GitHub emulates all of them"));
        assert_eq!(said.len(), 2);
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

    /// `ASPIS_QEMU_EXTRA` may name the accelerator. xtask then never says that
    /// it emulates, tries nothing, and judges the run by what QEMU uses, with a
    /// window or without.
    #[test]
    fn the_extra_arguments_may_choose_the_accelerator() {
        for extra in [
            "-accel hvf -cpu host -machine gic-version=3",
            "--accel hvf,ipa-granule-size=4k",
            "-M virt,accel=hvf:tcg",
        ] {
            for (asked, host) in [(WINDOW, MAC), (NOTHING, MAC), (WINDOW, LINUX)] {
                for accel in [None, Some(Accel::Auto)] {
                    let asked = Asked {
                        accel,
                        extra,
                        ..asked
                    };
                    let (hvf, said, tried) = chosen(asked, host, false);
                    assert_eq!((hvf, tried), (Ok(true), false), "{extra}: {said}");
                    assert!(said.contains("ASPIS_QEMU_EXTRA"), "{said}");
                    let gdb = Asked { gdb: true, ..asked };
                    assert!(chosen(gdb, host, false).1.contains("debug registers"));
                }
            }
        }
        for extra in ["-accel kvm -cpu host", "-enable-kvm"] {
            let (hvf, said, tried) = chosen(Asked { extra, ..WINDOW }, LINUX, true);
            assert_eq!((hvf, tried), (Ok(false), false));
            assert!(
                said.contains("with kvm") && !said.contains("emul"),
                "{said}"
            );
        }
        // Two that contradict each other, or say the same twice.
        for (accel, name) in [(Accel::Tcg, "tcg"), (Accel::Hvf, "hvf")] {
            let asked = Asked {
                accel: Some(accel),
                extra: "-accel hvf",
                ..WINDOW
            };
            let (hvf, said, tried) = chosen(asked, MAC, true);
            assert!(hvf.is_err() && !tried, "{said}");
            assert!(said.starts_with(&format!("--accel {name}: ")), "{said}");
        }
    }

    #[test]
    fn the_first_accelerator_is_qemus() {
        for (extra, is) in [
            ("", None),
            ("-cpu host -machine gic-version=3", None),
            ("-d int -accel", None),
            ("accel hvf", None),
            ("-accel tcg,thread=multi -accel hvf", Some("tcg")),
            ("-accel accel=hvf", Some("hvf")),
            ("-machine gic-version=3 -accel hvf", Some("hvf")),
            ("-machine gic-version=3,accel=kvm:tcg", Some("kvm")),
            ("--enable-kvm", Some("kvm")),
        ] {
            assert_eq!(accelerator(extra), is, "{extra}");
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
