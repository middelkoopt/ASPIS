// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boots of `test`, `boot-test` and `matrix`, each in a process of its own
//! (ADR 0036, rule 5).
//!
//! **The parent** builds everything first, decides each boot's machine
//! (`accel`), and then starts this program again for each boot
//! ([`COMMAND`]). A boot changes the directory of its whole process, and a
//! refusal ends the process, so two boots can't share one.
//!
//! **A boot has passed only if its process says so, twice:** in a file that it
//! writes last ([`Said`]), and by its status, 0. A process that dies, or that
//! ends without the file, has failed. So the number of results is the number of
//! boots.
//!
//! **A log stays whole.** Where boots may run beside each other, all that a boot
//! writes goes into the file `log` in its directory, and is shown once it has
//! ended. If only one can run, its output is shown as it comes.
//!
//! **No boot outlives its parent.** Each has the parent's end of a pipe as its
//! input, and when that ends, it ends its QEMU and itself. The parent does the
//! same for a boot that died. A QEMU that was there before is somebody else's:
//! then nothing starts ([`refuse_a_second`]).

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio, exit};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use crate::accel::{self, Need};
use crate::{Flavor, build_dir, fail, qemu};

/// The command that is one boot: its name, its accelerator, what is built for it
/// ([`BUILT`]), and the file for its result. Nobody types it.
pub const COMMAND: &str = "one-boot";

/// One boot, for the parent.
#[derive(Clone, Debug)]
pub struct Boot {
    /// Its name, by which its process knows what to do. Its directory has it
    /// too ([`dir`]), so no two boots of a command have the same.
    pub name: String,
    /// What it is called in the log.
    pub what: String,
    /// The configuration that it names, and what it needs of its machine.
    pub config: String,
    pub need: Need,
    /// The most cores and MiB of memory that a machine of it has.
    pub cores: u32,
    pub memory_mib: u64,
    /// Whether it boots production's images too, which its command must build
    /// first. A boot that does and doesn't say so fails ([`has_built`]).
    pub ships: bool,
    /// Why it runs with no other beside it, if so: it measures.
    pub alone: Option<&'static str>,
    /// The text that comes before words which must differ among all boots of
    /// the command.
    pub unlike: Option<&'static str>,
}

impl Boot {
    /// The same boot with half of its cores, if it is one for the hypervisor
    /// ([`Limits`]).
    fn weighed(self, on_the_hypervisor: bool) -> Boot {
        let cores = match on_the_hypervisor {
            true => self.cores.div_ceil(2),
            false => self.cores,
        };
        Boot { cores, ..self }
    }

    /// The same boot, which now must run alone.
    fn on_its_own(self) -> Boot {
        Boot {
            alone: self.alone.or(Some("it missed a time limit beside others")),
            ..self
        }
    }
}

/// A size as QEMU has it, such as `1G`, in MiB.
pub fn mib(memory: &str) -> u64 {
    let (number, unit) = memory.split_at(memory.len().saturating_sub(1));
    let number: u64 = number.parse().unwrap_or(0);
    match unit {
        "G" => number << 10,
        "M" => number,
        _ => fail(format!("no size of a memory: {memory}")),
    }
}

/// The directory of the boot `name`: its machine's files, its log and its
/// result.
pub fn dir(name: &str) -> PathBuf {
    build_dir().join(work(name))
}

/// The same for `qemu::Options::work`.
pub fn work(name: &str) -> String {
    format!("boot-test/run-{name}")
}

/// What a boot's process says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// With the words that are compared.
    Passed(Vec<String>),
    /// With the names of what failed in it, and whether a time limit was missed.
    Failed(Vec<String>, bool),
}

/// The line of a result that says so.
const MISSED: &str = "missed a time limit";

/// The last line of a result, so that half a file is none.
const LAST: &str = "that is all";

impl Said {
    fn text(&self) -> String {
        let (first, each, lines) = match self {
            Said::Passed(words) => ("passed", "word ", words),
            Said::Failed(names, false) => ("failed", "name ", names),
            Said::Failed(names, true) => (MISSED, "name ", names),
        };
        let lines = lines.iter().map(|l| format!("{each}{l}\n"));
        format!("{first}\n{}{LAST}\n", lines.collect::<String>())
    }

    fn parse(text: &str) -> Option<Said> {
        let mut lines: Vec<&str> = text.strip_suffix('\n')?.lines().collect();
        if lines.pop() != Some(LAST) || lines.is_empty() {
            return None;
        }
        let first = lines.remove(0);
        let after = |each: &str| -> Option<Vec<String>> {
            let lines = lines.iter().map(|l| l.strip_prefix(each));
            lines.map(|l| l.map(String::from)).collect()
        };
        match first {
            "passed" => after("word ").map(Said::Passed),
            "failed" => after("name ").map(|names| Said::Failed(names, false)),
            MISSED => after("name ").map(|names| Said::Failed(names, true)),
            _ => None,
        }
    }
}

/// What a boot's process came to: what it said, held to its status.
fn judged(status: ExitStatus, result: Option<&str>) -> Result<Said, String> {
    let said = result.and_then(Said::parse);
    match said {
        Some(said) if status.success() == matches!(said, Said::Passed(_)) => Ok(said),
        Some(Said::Passed(_)) => Err(format!("its process said that it passed, and {status}")),
        Some(Said::Failed(..)) => Err(format!("its process said that it failed, and {status}")),
        None => Err(format!("its process ended without a result: {status}")),
    }
}

/// The boot that this process is, if it is one, and whether its parent has built
/// production's images for it.
static ONE_BOOT: OnceLock<(String, bool)> = OnceLock::new();

/// How the parent says that: the test build alone, or production's too.
const BUILT: [&str; 2] = ["test", "both"];

/// Whether this process is one boot of a parent's.
pub fn is_one_boot() -> bool {
    ONE_BOOT.get().is_some()
}

/// The directory of the boot that this process is, as [`work`] names it.
pub fn here() -> Option<String> {
    ONE_BOOT.get().map(|(name, _)| work(name))
}

/// Ends this process if it is one boot, and boots a flavor that its parent didn't
/// build for it ([`Boot::ships`]). What lies there then is from an older build, or
/// nothing.
pub fn has_built(flavor: Flavor) {
    if let Some((name, false)) = ONE_BOOT.get()
        && flavor == Flavor::Production
    {
        fail(format!(
            "{name} boots production's images, and the table of boots doesn't say so \
             (`Boot::ships`)"
        ));
    }
}

/// Ends this process if it is one boot. What is built is shared by all boots, so
/// only the parent builds, before the first of them.
pub fn only_the_parent(does: &str) {
    if is_one_boot() {
        fail(format!("one boot must not {does}: its parent does, before"));
    }
}

/// The command [`COMMAND`]: does `boot`, which gives the words that are compared
/// or the names of what failed.
pub fn one(args: &[String], boot: impl FnOnce(&str) -> Result<Vec<String>, Vec<String>>) -> ! {
    let [name, accel, built, result] = args else {
        fail(format!("{COMMAND} is for xtask itself"));
    };
    ONE_BOOT.get_or_init(|| (name.clone(), built == BUILT[1]));
    accel::only(match accel.as_str() {
        "hvf" => true,
        "tcg" => false,
        _ => fail(format!("{COMMAND}: no accelerator {accel}")),
    });
    let of = dir(name);
    thread::spawn(move || {
        // The parent never writes: this returns when it is gone.
        let _ = std::io::stdin().read(&mut [0; 1]);
        eprintln!("xtask: the parent of this boot is gone, so it ends");
        sweep(&of);
        exit(1);
    });
    let said = match boot(name) {
        Ok(words) => Said::Passed(words),
        Err(names) => Said::Failed(names, qemu::only_missed_a_limit()),
    };
    let new = format!("{result}.new");
    let written = fs::write(&new, said.text()).and_then(|()| fs::rename(&new, result));
    written.unwrap_or_else(|e| fail(format!("{result}: {e}")));
    exit(i32::from(!matches!(said, Said::Passed(_))));
}

/// All processes, with their command lines.
fn processes() -> String {
    let out = Command::new("ps").args(["-axo", "pid=,command="]).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).into_owned()
    })
}

/// Fails if a QEMU runs in the directory of one of these boots, whose files they
/// would share: another command of this worktree makes the same boot now, or one
/// was killed and has left it. Whose it is, only a person knows.
fn refuse_a_second(boots: &[Boot]) {
    let ps = processes();
    for boot in boots {
        let of = dir(&boot.name);
        if let [pid, ..] = &left(&ps, &of)[..] {
            fail(format!(
                "QEMU {pid} runs in {} already. Another command makes this boot, or left it: \
                 wait for it, or end that process",
                of.display()
            ));
        }
    }
}

/// Ends the QEMU of the boot in the directory `of`, whose process has died or is
/// about to end. No other ran there before ([`refuse_a_second`]).
fn sweep(of: &Path) {
    for pid in left(&processes(), of) {
        eprintln!("xtask: ends QEMU {pid}, which was left in {}", of.display());
        let _ = Command::new("kill").args(["-9", &pid]).status();
    }
}

/// The process IDs of the QEMUs in `ps`'s output that run in `of`.
fn left(ps: &str, of: &Path) -> Vec<String> {
    let file = format!("file={}/", of.display());
    let lines = ps.lines().filter_map(|l| l.trim().split_once(' '));
    let theirs = lines.filter(|(_, command)| {
        let program = command.split_whitespace().next().unwrap_or_default();
        program.ends_with("qemu-system-aarch64") && command.contains(&file)
    });
    theirs.map(|(pid, _)| pid.to_string()).collect()
}

/// How many boots may run at once, on this machine.
///
/// **By the cores of their guests,** unless a person says a number: each counts
/// with [`Boot::cores`], and all that run together have at most
/// [`OF_THE_CORES`] of the machine's. On GitHub's four cores that is one boot
/// of four cores alone, or two of one core. **On Apple's hypervisor a boot counts
/// half** ([`Boot::weighed`]), since its cores sleep most of the time: of a
/// change's 66 boots that took over 3 s on a Mac, one kept more than 0.4 cores
/// busy.
///
/// **By memory,** whatever anybody says: the guests' own, and
/// [`BESIDE_THE_GUEST`] for each QEMU, are at most [`OF_THE_MEMORY`] of the
/// machine's.
///
/// **By the load.** Other work may keep the machine busy: no boot starts beside
/// another while as many processes want to run as there are cores.
///
/// One boot always goes. One that measures runs alone ([`Boot::alone`]), after
/// all others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    /// What a person said.
    jobs: Option<usize>,
    /// The machine's.
    cores: u32,
    memory_mib: u64,
}

/// The parts of the machine's cores and memory that boots get, as fractions.
const OF_THE_CORES: (u32, u32) = (2, 3);
const OF_THE_MEMORY: (u64, u64) = (1, 2);
/// What QEMU itself takes beside the guest's memory, in MiB: far more than was
/// seen.
const BESIDE_THE_GUEST: u64 = 512;

/// The variable that does what `--jobs` does.
pub const VARIABLE: &str = "ASPIS_JOBS";

/// What `--jobs` or [`VARIABLE`] said, for the command that runs.
static JOBS: OnceLock<Option<usize>> = OnceLock::new();

/// Takes `--jobs` out of the arguments of `test`, `boot-test` or `matrix`.
pub fn for_all(args: &[String]) -> Vec<String> {
    let variable = std::env::var(VARIABLE).unwrap_or_default();
    let (jobs, rest) = taken(args, &variable).unwrap_or_else(|e| fail(e));
    let _ = JOBS.set(jobs);
    rest
}

/// The number of `--jobs`, else of the variable, whose empty value says nothing,
/// and the other arguments.
fn taken(args: &[String], variable: &str) -> Result<(Option<usize>, Vec<String>), String> {
    let number = |of: &str, n: &str| match n.parse() {
        Ok(n) if n > 0 => Ok(Some(n)),
        _ => Err(format!("bad {of}{n}; it is a number of boots, from 1")),
    };
    let mut jobs = match variable {
        "" => None,
        n => number(&format!("{VARIABLE}="), n)?,
    };
    let mut rest = Vec::new();
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if a != "--jobs" {
            rest.push(a.clone());
            continue;
        }
        jobs = number("--jobs ", args.next().ok_or("--jobs needs a number")?)?;
    }
    Ok((jobs, rest))
}

impl Limits {
    fn of_this_command() -> Limits {
        let cores = thread::available_parallelism().map_or(1, |n| n.get() as u32);
        Limits {
            jobs: JOBS.get().copied().flatten(),
            cores,
            memory_mib: memory_mib().unwrap_or(0),
        }
    }

    /// The line about it at the start of a command.
    fn said(&self) -> String {
        let (part, of) = OF_THE_CORES;
        let by = match self.jobs {
            Some(jobs) => format!("at most {jobs}"),
            None => format!(
                "as many as {} of {} cores take, and one on the hypervisor counts half",
                self.cores * part / of,
                self.cores
            ),
        };
        format!(
            "boots run side by side, {by} (--jobs N or {VARIABLE}=N; 1 is one by one). Each log \
             is shown when its boot has ended, and until then it is {}",
            dir("NAME").join("log").display()
        )
    }

    /// Whether `new` may run beside `running`, the load aside.
    fn let_in(&self, new: &Boot, running: &[&Boot]) -> bool {
        if running.is_empty() {
            return true;
        }
        if new.alone.is_some() || running.iter().any(|b| b.alone.is_some()) {
            return false;
        }
        let all = || running.iter().copied().chain([new]);
        let fits = match self.jobs {
            Some(jobs) => all().count() <= jobs,
            None => {
                let (part, of) = OF_THE_CORES;
                all().map(|b| b.cores).sum::<u32>() * of <= self.cores * part
            }
        };
        let memory: u64 = all().map(|b| b.memory_mib + BESIDE_THE_GUEST).sum();
        let (part, of) = OF_THE_MEMORY;
        fits && memory * of <= self.memory_mib * part
    }

    /// Which of `waiting` may start now beside `running`: the first that fits,
    /// and one that must be alone only when no other waits.
    fn next(&self, waiting: &[&Boot], running: &[&Boot]) -> Option<usize> {
        let others = waiting.iter().position(|b| b.alone.is_none());
        if others.is_none() {
            return (running.is_empty() && !waiting.is_empty()).then_some(0);
        }
        let mut each = waiting.iter();
        each.position(|b| b.alone.is_none() && self.let_in(b, running))
    }

    /// Whether some two of these boots may ever run at once.
    fn any_beside(&self, boots: &[&Boot]) -> bool {
        let pairs = boots.iter().enumerate();
        pairs
            .flat_map(|(n, a)| boots[n + 1..].iter().map(move |b| (a, b)))
            .any(|(a, b)| self.let_in(b, &[a]))
    }
}

/// The machine's memory, in MiB.
fn memory_mib() -> Option<u64> {
    if cfg!(target_os = "macos") {
        return Some(sysctl("hw.memsize")?.trim().parse::<u64>().ok()? >> 20);
    }
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib >> 10)
}

/// The load of the last minute.
fn load() -> Option<f32> {
    let text = match cfg!(target_os = "macos") {
        // `{ 5.31 6.79 7.20 }`
        true => sysctl("vm.loadavg")?,
        false => fs::read_to_string("/proc/loadavg").ok()?,
    };
    first_number(&text)
}

fn first_number(text: &str) -> Option<f32> {
    let mut words = text.split_whitespace();
    // Some languages have a comma there.
    words.find_map(|w| w.replace(',', ".").parse().ok())
}

fn sysctl(name: &str) -> Option<String> {
    let out = Command::new("sysctl").args(["-n", name]).output().ok()?;
    String::from_utf8(out.stdout).ok()
}

/// A boot's process.
struct Running<'b> {
    boot: &'b Boot,
    /// Its place among the boots of the command.
    n: usize,
    child: Child,
    began: Instant,
    result: PathBuf,
    /// Its whole output, if that isn't shown as it comes.
    log: Option<PathBuf>,
    /// Whether another ran at any moment of it.
    beside: bool,
    /// Whether the machine was busy at any moment of it, other boots or not.
    busy: bool,
    /// The processor time that its QEMU had taken when somebody last looked,
    /// and when that was.
    used: Option<(f32, Duration)>,
}

impl<'b> Running<'b> {
    fn start(n: usize, boot: &'b Boot, hvf: bool, live: bool) -> Self {
        let of = dir(&boot.name);
        fs::create_dir_all(&of).unwrap_or_else(|e| fail(format!("{}: {e}", of.display())));
        let result = of.join("result");
        let _ = fs::remove_file(&result);
        let this = std::env::current_exe().unwrap_or_else(|e| fail(format!("xtask: {e}")));
        let mut c = Command::new(this);
        c.args([COMMAND, &boot.name, if hvf { "hvf" } else { "tcg" }]);
        c.arg(BUILT[usize::from(boot.ships)]);
        c.arg(&result).stdin(Stdio::piped());
        let log = (!live).then(|| of.join("log"));
        if let Some(log) = &log {
            let both = fs::File::create(log).and_then(|f| Ok((f.try_clone()?, f)));
            let (out, err) = both.unwrap_or_else(|e| fail(format!("{}: {e}", log.display())));
            c.stdout(out).stderr(err);
        }
        let child = c
            .spawn()
            .unwrap_or_else(|e| fail(format!("{}: {e}", boot.what)));
        Running {
            boot,
            n,
            child,
            began: Instant::now(),
            result,
            log,
            beside: false,
            busy: false,
            used: None,
        }
    }

    /// What came of it, once it has ended.
    fn ended(&mut self) -> Option<Result<Said, String>> {
        let status = match self.child.try_wait() {
            Ok(None) => return None,
            Ok(Some(status)) => status,
            Err(e) => return Some(Err(format!("its process is lost: {e}"))),
        };
        let result = fs::read_to_string(&self.result).ok();
        let judged = judged(status, result.as_deref());
        if judged.is_err() {
            sweep(&dir(&self.boot.name));
        }
        Some(judged)
    }

    /// How many cores its QEMU kept busy, for the line about it.
    fn cores_used(&self) -> String {
        match self.used {
            Some((used, at)) if at > Duration::from_secs(3) => {
                format!(", {:.1} cores busy", used / at.as_secs_f32())
            }
            _ => String::new(),
        }
    }
}

/// Looks up what each QEMU has taken of the processor by now.
fn look_at_use(running: &mut [Running<'_>]) {
    let mut ps = Command::new("ps");
    let Ok(out) = ps.args(["-axo", "ppid=,time=,comm="]).output() else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for r in running {
        if let Some(used) = used_by(&text, r.child.id()) {
            r.used = Some((used, r.began.elapsed()));
        }
    }
}

/// The processor time of the QEMU whose parent is `parent`, in seconds, from
/// `ps`'s output.
fn used_by(ps: &str, parent: u32) -> Option<f32> {
    ps.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let is = words.next()?.parse() == Ok(parent);
        let (time, program) = (words.next()?, words.next()?);
        // Linux cuts the name off.
        let is_qemu = program.ends_with("qemu-system-aarch64") || program == "qemu-system-aar";
        if !(is && is_qemu) {
            return None;
        }
        // `1:02.34`, or on Linux `00:01:02`, after days and a hyphen.
        let time = time.rsplit('-').next()?;
        let parts = time.split(':').map(|p| p.replace(',', ".").parse::<f32>());
        parts
            .into_iter()
            .try_fold(0.0, |sum, p| Some(sum * 60.0 + p.ok()?))
    })
}

/// Where the log of a boot is kept that is made again.
const BESIDE: &str = "log.beside";

/// What decides whether a boot that has ended is made again.
#[derive(Clone, Copy, Debug)]
struct Ended {
    /// It missed a time limit, and nothing else that can be seen was wrong
    /// (`qemu::only_missed_a_limit`).
    only_a_limit: bool,
    /// Another ran at some moment of it.
    beside: bool,
    /// As many processes wanted to run as there are cores, at some moment of it.
    busy: bool,
    /// It was made again already.
    is_second: bool,
}

impl Ended {
    /// Whether it is made again, alone, on GitHub (`on_ci`) or here. **Only a busy
    /// machine explains a missed limit.** On one that had cores to spare, the
    /// kernel or a server hung, and that counts at once. So does everything on
    /// GitHub, as it always did.
    fn is_repeated(self, on_ci: bool) -> bool {
        let Ended {
            only_a_limit,
            beside,
            busy,
            is_second,
        } = self;
        !on_ci && only_a_limit && beside && busy && !is_second
    }
}

/// How often the parent looks whether a boot has ended, and how often at the
/// load and at what the boots take.
const LOOKS_EVERY: Duration = Duration::from_millis(20);
const MEASURES_EVERY: Duration = Duration::from_secs(2);

/// What came of the boots of a command.
#[derive(Debug, Default)]
struct Done {
    failed: Vec<String>,
    /// What passed only when it was made again, alone.
    alone: Vec<String>,
}

/// Does all of these boots, counts them by where they ran, and gives the last line
/// of a command that says that `all` passed ([`last_line`]). It ends this program
/// if a boot failed, or if one wasn't run.
pub fn all_of(boots: &[Boot], all: &str) -> String {
    let done = run(boots);
    accel::counted();
    last_line(all, &done, accel::not_run()).unwrap_or_else(|e| fail(e))
}

/// The last line of a command, with whatever is less than a plain pass: what
/// failed, how many boots were `not_run`, and which passed only at the second try.
/// The first two are errors, since a script reads no more than the status.
fn last_line(all: &str, done: &Done, not_run: usize) -> Result<String, String> {
    if !done.failed.is_empty() {
        return Err(format!("failed: {}", done.failed.join(", ")));
    }
    let alone = match &done.alone[..] {
        [] => String::new(),
        names => format!(
            ", but {} {} only when made again alone, after a missed time limit: {}",
            names.len(),
            if names.len() == 1 { "boot" } else { "boots" },
            names.join(", ")
        ),
    };
    match not_run {
        0 => Ok(format!("{all} passed{alone}")),
        n => Err(format!(
            "{all}: what was run passed{alone}. NOT RUN: {n}, so this is no pass"
        )),
    }
}

/// Does all of these boots, says of each where it runs and how it went, and
/// returns what came of them. Everything that they need is built.
///
/// **A boot that only missed a time limit, beside others and on a busy machine,**
/// is made once more, alone ([`Ended::is_repeated`]). Both results are said, and
/// said again at the end. Anything else that fails counts at once.
fn run(boots: &[Boot]) -> Done {
    crate::grub();
    refuse_a_second(boots);
    let limits = Limits::of_this_command();
    let weighed = |b: &Boot| b.clone().weighed(accel::on_the_hypervisor(b.need));
    let boots: Vec<Boot> = boots.iter().map(weighed).collect();
    let on_ci = std::env::var_os("CI").is_some();
    // Those that must be alone, since they missed a limit beside others.
    let alone: Vec<Boot> = boots.iter().cloned().map(Boot::on_its_own).collect();
    let mut waiting: Vec<(usize, &Boot)> = Vec::new();
    for (n, boot) in boots.iter().enumerate() {
        // It isn't run, and said and counted now.
        if accel::has_no_place(boot.need) {
            accel::begin(&boot.what, &boot.config, boot.need);
        } else {
            waiting.push((n, boot));
        }
    }
    let every: Vec<&Boot> = waiting.iter().map(|(_, b)| *b).collect();
    let live = !limits.any_beside(&every);
    if !live {
        eprintln!("xtask: {}", limits.said());
    }
    let mut running: Vec<Running<'_>> = Vec::new();
    let mut came: Vec<Option<Came>> = boots.iter().map(|_| None).collect();
    let mut again: Vec<String> = Vec::new();
    let mut done = Done::default();
    let mut measured = Instant::now();
    let mut busy = load().is_some_and(|l| l >= limits.cores as f32);
    let mut said_busy = false;
    while !waiting.is_empty() || !running.is_empty() {
        if !live && measured.elapsed() > MEASURES_EVERY {
            look_at_use(&mut running);
            busy = load().is_some_and(|l| l >= limits.cores as f32);
            measured = Instant::now();
        }
        for r in &mut running {
            r.busy |= busy;
        }
        let mut n = 0;
        while n < running.len() {
            let Some(ended) = running[n].ended() else {
                n += 1;
                continue;
            };
            let r = running.remove(n);
            let is_second = came[r.n].is_some();
            let is = judge(&r, ended);
            let ended = Ended {
                only_a_limit: is.missed_a_limit,
                beside: r.beside,
                busy: r.busy,
                is_second,
            };
            if ended.is_repeated(on_ci) {
                eprintln!("xtask: {}: it is made again alone, later", r.boot.what);
                if let Some(log) = &r.log {
                    let _ = fs::rename(log, dir(&r.boot.name).join(BESIDE));
                }
                waiting.push((r.n, &alone[r.n]));
            } else if is_second {
                let how = match is.failed.is_empty() {
                    true => {
                        done.alone.push(r.boot.what.clone());
                        "passed"
                    }
                    false => "FAILED",
                };
                let s = r.began.elapsed().as_secs_f32();
                let line = format!(
                    "{} missed a time limit beside other boots, and {how} alone in {s:.1} s; \
                     the first log is {}",
                    r.boot.what,
                    dir(&r.boot.name).join(BESIDE).display()
                );
                eprintln!("xtask: {line}");
                again.push(line);
            }
            came[r.n] = Some(is);
        }
        let now: Vec<&Boot> = running.iter().map(|r| r.boot).collect();
        let next: Vec<&Boot> = waiting.iter().map(|(_, b)| *b).collect();
        match limits.next(&next, &now) {
            Some(_) if busy && !now.is_empty() => {
                if !std::mem::replace(&mut said_busy, true) {
                    eprintln!("xtask: this machine is busy, so no boot starts beside another now");
                }
            }
            Some(n) => {
                said_busy = false;
                let (n, boot) = waiting.remove(n);
                match came[n] {
                    None => _ = accel::begin(&boot.what, &boot.config, boot.need),
                    Some(_) => accel::begin_again(&boot.what, &boot.config, boot.need),
                }
                running.push(Running::start(n, boot, accel::now(), live));
                let beside = running.len() > 1;
                for r in &mut running {
                    r.beside |= beside;
                }
                // The next one may start at once.
                continue;
            }
            None => {}
        }
        thread::sleep(LOOKS_EVERY);
    }
    for line in again {
        eprintln!("xtask: {line}");
    }
    let failed = &mut done.failed;
    let mut words: Vec<(&str, String)> = Vec::new();
    for (boot, came) in boots.iter().zip(came) {
        let Some(came) = came else { continue };
        failed.extend(came.failed.iter().cloned());
        if let (Some(before), true) = (boot.unlike, came.failed.is_empty())
            && let Err(e) = differ(&mut words, &boot.what, &came.words, before)
        {
            eprintln!("xtask: {}: {e}", boot.what);
            failed.push(boot.what.clone());
        }
    }
    done
}

/// How a boot ended.
struct Came {
    words: Vec<String>,
    /// What failed in it, if it has failed.
    failed: Vec<String>,
    missed_a_limit: bool,
}

/// Shows the log of a boot that has ended, says how it went, and gives that.
fn judge(r: &Running<'_>, ended: Result<Said, String>) -> Came {
    let what = &r.boot.what;
    if let Some(log) = &r.log {
        eprintln!("xtask: the log of {what}:");
        let log = fs::read(log).unwrap_or_else(|e| format!("no log: {e}\n").into_bytes());
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&log).and_then(|()| out.flush());
    }
    let s = r.began.elapsed().as_secs_f32();
    let took = format!("{s:.1} s{}", r.cores_used());
    let came = match ended {
        Ok(Said::Passed(words)) => {
            eprintln!("xtask: {what} passed in {took}");
            return Came {
                words,
                failed: Vec::new(),
                missed_a_limit: false,
            };
        }
        Ok(Said::Failed(failed, missed_a_limit)) => Came {
            words: Vec::new(),
            // It has failed, whether or not it knows of what.
            failed: match failed.is_empty() {
                true => vec![what.clone()],
                false => failed,
            },
            missed_a_limit,
        },
        Err(why) => Came {
            words: Vec::new(),
            failed: vec![format!("{what}: {why}")],
            missed_a_limit: false,
        },
    };
    let beside = if r.beside { ", beside others" } else { "" };
    let busy = if r.busy { " on a busy machine" } else { "" };
    let load = load().map_or(String::new(), |l| format!(", load {l:.0}"));
    eprintln!(
        "xtask: {what} FAILED after {took}{beside}{busy}{load}: {}",
        came.failed.join(", ")
    );
    came
}

/// Whether each of `words`, which followed the text `before` in the boot `name`,
/// is another than all others, those in `known` too, which it joins.
pub fn differ<'r>(
    known: &mut Vec<(&'r str, String)>,
    name: &'r str,
    words: &[String],
    before: &str,
) -> Result<(), String> {
    if words.is_empty() {
        return Err(format!("no word after {before}"));
    }
    for word in words {
        if let Some((of, _)) = known.iter().find(|(_, w)| w == word) {
            return Err(format!("{before}what it was in {of}"));
        }
        known.push((name, word.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    fn passed(words: &[&str]) -> Said {
        Said::Passed(words.iter().map(|w| w.to_string()).collect())
    }

    fn failed(names: &[&str]) -> Said {
        Said::Failed(names.iter().map(|w| w.to_string()).collect(), false)
    }

    #[test]
    fn a_result_comes_back_as_it_was() {
        for said in [
            passed(&[]),
            passed(&["a1", "b2"]),
            failed(&[]),
            failed(&["boot test x: status 124, not 0", "the notice of it"]),
            Said::Failed(vec!["in-QEMU tests on max-v3".into()], true),
        ] {
            let text = said.text();
            assert_eq!(Said::parse(&text), Some(said));
            // Half a file is none, wherever it ends.
            for end in 0..text.len() {
                assert_eq!(Said::parse(&text[..end]), None, "{end} of {text:?}");
            }
        }
        for bad in ["passed\n", "that is all\n", "passed\nx\nthat is all\n"] {
            assert_eq!(Said::parse(bad), None, "{bad:?}");
        }
    }

    /// Only a boot whose file and status both say so has passed.
    #[test]
    fn a_process_that_says_nothing_has_failed() {
        let exited = |code: i32| ExitStatus::from_raw(code << 8);
        let killed = ExitStatus::from_raw(9);
        let (good, bad) = (passed(&[]).text(), failed(&["x"]).text());
        assert_eq!(judged(exited(0), Some(&good)), Ok(passed(&[])));
        assert_eq!(judged(exited(1), Some(&bad)), Ok(failed(&["x"])));
        for (status, result) in [
            (exited(0), None),
            (exited(0), Some("")),
            (exited(0), Some("passed\n")),
            (exited(0), Some(&*bad)),
            (exited(1), None),
            (exited(1), Some(&*good)),
            (exited(101), Some(&*good)),
            (killed, None),
            (killed, Some(&*good)),
        ] {
            assert!(judged(status, result).is_err(), "{status} {result:?}");
        }
    }

    /// Only a boot that a busy machine may have slowed down, and that nothing else
    /// speaks against, gets a second try, and never a third.
    #[test]
    fn what_is_made_again() {
        let slow = Ended {
            only_a_limit: true,
            beside: true,
            busy: true,
            is_second: false,
        };
        assert!(slow.is_repeated(false));
        assert!(!slow.is_repeated(true), "GitHub repeats nothing");
        let but = [
            // A panic, a rejected line, a wrong status, a process that died.
            Ended {
                only_a_limit: false,
                ..slow
            },
            // It had the machine for itself.
            Ended {
                beside: false,
                ..slow
            },
            // Cores were idle, so it hung.
            Ended {
                busy: false,
                ..slow
            },
            Ended {
                is_second: true,
                ..slow
            },
        ];
        for ended in but {
            assert!(
                !ended.is_repeated(false) && !ended.is_repeated(true),
                "{ended:?}"
            );
        }
    }

    /// A command that says that all passed has run all, and says which boot needed
    /// a second try.
    #[test]
    fn the_last_line_says_what_is_less_than_a_pass() {
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let done = |failed: &[&str], alone: &[&str]| Done {
            failed: names(failed),
            alone: names(alone),
        };
        let line =
            |failed: &[&str], alone: &[&str], n| last_line("it all", &done(failed, alone), n);
        assert_eq!(line(&[], &[], 0), Ok("it all passed".into()));
        let twice = line(&[], &["boot test a", "boot test b"], 0).unwrap();
        assert!(twice.starts_with("it all passed, but 2 boots only when made again alone"));
        assert!(twice.ends_with(": boot test a, boot test b"));
        let few = line(&[], &["boot test a"], 1).unwrap_err();
        assert!(
            few.contains("NOT RUN: 1") && few.contains("boot test a"),
            "{few}"
        );
        for n in [0, 3] {
            let bad = line(&["boot test c", "d"], &["boot test a"], n);
            assert_eq!(bad, Err("failed: boot test c, d".into()));
        }
    }

    /// Only this directory's QEMU is ended, never one of another run or
    /// worktree, nor a program that has the name in an argument.
    #[test]
    fn what_is_left_is_known_by_its_directory() {
        let of = Path::new("/w/build/boot-test/run-store");
        let ps = "  17 /opt/bin/qemu-system-aarch64 -drive if=pflash,file=/w/build/boot-test/run-store/vars.fd\n\
                  18 qemu-system-aarch64 -drive if=pflash,file=/w/build/boot-test/run-store-1-core/vars.fd\n\
                  19 qemu-system-aarch64 -drive if=pflash,file=/x/build/boot-test/run-store/vars.fd\n\
                  20 grep qemu-system-aarch64 file=/w/build/boot-test/run-store/\n\
                  21 qemu-system-aarch64 -drive if=none,id=esp,format=raw,file=/w/build/boot-test/run-store/store.img\n\
                  \n22\n";
        assert_eq!(left(ps, of), ["17", "21"]);
        assert!(left("", of).is_empty());
    }

    fn boot(name: &str, cores: u32, memory_mib: u64, alone: bool) -> Boot {
        Boot {
            name: name.into(),
            what: format!("boot test {name}"),
            config: "a72-v2".into(),
            need: Need::Nothing,
            cores,
            memory_mib,
            ships: false,
            alone: alone.then_some("it measures"),
            unlike: None,
        }
    }

    /// GitHub's runner, and a developer's Mac.
    const RUNNER: Limits = Limits {
        jobs: None,
        cores: 4,
        memory_mib: 16 << 10,
    };
    const MAC: Limits = Limits {
        jobs: None,
        cores: 18,
        memory_mib: 128 << 10,
    };

    /// How many of `boots` run at once if all are started that may.
    fn at_once(limits: Limits, boots: &[Boot]) -> Vec<usize> {
        let mut waiting: Vec<&Boot> = boots.iter().collect();
        let mut rounds = Vec::new();
        while !waiting.is_empty() {
            let mut running = Vec::new();
            while let Some(n) = limits.next(&waiting, &running) {
                running.push(waiting.remove(n));
            }
            assert!(!running.is_empty(), "nothing can start");
            rounds.push(running.len());
        }
        rounds
    }

    #[test]
    fn as_many_run_as_the_cores_take() {
        let of = |cores: &[u32]| -> Vec<Boot> {
            let each = cores.iter().map(|&c| boot("x", c, 1024, false));
            each.collect()
        };
        assert_eq!(at_once(RUNNER, &of(&[4, 4, 4])), [1, 1, 1]);
        assert_eq!(at_once(RUNNER, &of(&[8])), [1]);
        // A small one goes past a large one that doesn't fit.
        assert_eq!(at_once(RUNNER, &of(&[1, 4, 1, 1])), [2, 1, 1]);
        assert_eq!(at_once(MAC, &of(&[4, 4, 4, 4])), [3, 1]);
        assert_eq!(at_once(MAC, &of(&[8, 8, 4, 1])), [2, 2]);
        // On the hypervisor they count half.
        let half = of(&[4, 4, 4, 4, 4, 4, 4, 8, 1, 1]).into_iter();
        let half: Vec<Boot> = half.map(|b| b.weighed(true)).collect();
        assert_eq!(at_once(MAC, &half), [6, 4]);
        assert_eq!(boot("x", 4, 1024, false).weighed(false).cores, 4);
        // What a person says comes in place of the cores.
        for jobs in [1, 2, 5] {
            let said = Limits {
                jobs: Some(jobs),
                ..RUNNER
            };
            assert_eq!(at_once(said, &of(&[4; 5]))[0], jobs);
        }
    }

    #[test]
    fn as_many_run_as_the_memory_takes() {
        let large: Vec<Boot> = (0..4).map(|_| boot("x", 1, 3072, false)).collect();
        assert_eq!(at_once(RUNNER, &large), [2, 2]);
        let said = Limits {
            jobs: Some(4),
            ..RUNNER
        };
        assert_eq!(at_once(said, &large), [2, 2]);
        // A machine that doesn't say what it has makes one after the other.
        let unknown = Limits {
            memory_mib: 0,
            ..MAC
        };
        assert_eq!(at_once(unknown, &large), [1; 4]);
    }

    /// One that measures has the machine for itself, after all others.
    #[test]
    fn one_that_measures_runs_alone() {
        let boots = [
            boot("load", 1, 1024, true),
            boot("a", 1, 1024, false),
            boot("b", 1, 1024, false),
            boot("times", 1, 1024, true),
        ];
        assert_eq!(at_once(MAC, &boots), [2, 1, 1]);
        let [load, a, ..] = &boots;
        assert!(!MAC.let_in(a, &[load]) && !MAC.let_in(load, &[a]));
        assert_eq!(MAC.next(&[load, a], &[]), Some(1));
        assert_eq!(MAC.next(&[load], &[a]), None);
        // So does one that missed a limit beside others.
        assert!(boots[1].clone().on_its_own().alone.is_some());
        assert_eq!(boots[0].clone().on_its_own().alone, Some("it measures"));
    }

    /// Where no two boots can meet, their output is shown as it comes.
    #[test]
    fn whether_two_boots_can_meet() {
        let (one, four) = (boot("a", 1, 1024, false), boot("b", 4, 1024, false));
        let alone = boot("c", 1, 1024, true);
        assert!(!RUNNER.any_beside(&[]) && !RUNNER.any_beside(&[&one]));
        assert!(!RUNNER.any_beside(&[&one, &four, &alone]));
        assert!(RUNNER.any_beside(&[&one, &four, &one]));
        assert!(MAC.any_beside(&[&one, &four]));
        let by_one = Limits {
            jobs: Some(1),
            ..MAC
        };
        assert!(!by_one.any_beside(&[&one, &one, &one]));
    }

    #[test]
    fn the_option_and_the_variable_say_how_many() {
        let args = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
        let took = |s: &str, variable: &str| taken(&args(s), variable);
        assert_eq!(took("main", ""), Ok((None, args("main"))));
        assert_eq!(took("main", "3"), Ok((Some(3), args("main"))));
        assert_eq!(took("a --jobs 2 b", "3"), Ok((Some(2), args("a b"))));
        for (s, variable) in [
            ("--jobs", ""),
            ("--jobs 0", ""),
            ("--jobs all", ""),
            ("", "0"),
            ("--jobs 1", "many"),
        ] {
            assert!(took(s, variable).is_err(), "{s} {variable}");
        }
    }

    #[test]
    fn what_a_qemu_takes_is_read_from_ps() {
        let mac = "  1 0:01.00 /sbin/launchd\n 77 1:02.50 /opt/homebrew/bin/qemu-system-aarch64\n \
                   77 0:09.00 /bin/sh\n";
        assert_eq!(used_by(mac, 77), Some(62.5));
        assert_eq!(used_by(mac, 1), None);
        let linux = " 78 00:01:02 qemu-system-aar\n 79 1-00:00:01 qemu-system-aar\n";
        assert_eq!(used_by(linux, 78), Some(62.0));
        assert_eq!(used_by(linux, 79), Some(1.0));
        assert_eq!(used_by("", 78), None);
    }

    #[test]
    fn a_load_and_a_memory_are_read() {
        assert_eq!(first_number("{ 5.31 6.79 7.20 }\n"), Some(5.31));
        assert_eq!(first_number("{ 5,31 6,79 7,20 }\n"), Some(5.31));
        assert_eq!(first_number("0.52 0.58 0.59 1/467 1234\n"), Some(0.52));
        assert_eq!(first_number(""), None);
        assert_eq!([mib("1G"), mib("3G"), mib("512M")], [1024, 3072, 512]);
        // This machine says both.
        assert!(memory_mib().is_some_and(|m| m > 1024) && load().is_some());
    }

    #[test]
    fn words_differ_among_all_boots() {
        let mut known = Vec::new();
        let own = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert!(differ(&mut known, "a", &own(&[]), "digest ").is_err());
        assert_eq!(
            differ(&mut known, "a", &own(&["1", "2"]), "digest "),
            Ok(())
        );
        let again = differ(&mut known, "b", &own(&["3", "2"]), "digest ");
        assert_eq!(again, Err("digest what it was in a".into()));
        assert!(differ(&mut known, "c", &own(&["4", "4"]), "digest ").is_err());
    }
}
