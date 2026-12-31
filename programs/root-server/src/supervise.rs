// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an entry's end means for the boot (ADR 0082), and what the
//! supervision does when the node shuts down.
//!
//! The policy is `aspis_boot::supervise::Supervisor`: an entry that ends
//! starts again, within bounds, and a critical one that can't be kept running
//! is a reason to reboot. B carries that out (`crate::boot`), with
//! [`crate::shutdown::request`], unless the boot is one that may not
//! (`aspis_boot::reboots`).

use core::sync::atomic::{AtomicBool, Ordering::Acquire, Ordering::Release};

use aspis_boot::guard::{Answer, Call, Guard, Next};
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::Outcome;
use aspis_boot::shutdown::Reason;
use aspis_rt::handoff::Handoff;
use aspis_rt::slots::CSlot;

use crate::ask::{self, Ask, Asker, Order};
use crate::boot::{after_ms, now_ms};
use crate::slots::Rows;
use crate::{cells, last_boot};

/// What W has to know of the watchdog.
struct Dog {
    /// Its driver's place in the manifest.
    entry: usize,
    ask: Ask,
    /// The manifest's timeout, times the deadline scale.
    timeout_ms: u64,
    scale: u32,
}

static DOG: Handoff<Dog> = Handoff::new();

/// This boot may have armed the watchdog, and hasn't disarmed it since.
static ARMED: AtomicBool = AtomicBool::new(false);

/// B: tells W of the watchdog, before the first entry starts.
pub fn know(m: &Manifest<'_>, scale: u32) {
    let Some(w) = &m.watchdog else { return };
    let mut all = m.entries.iter().enumerate();
    let Some((entry, e)) = all.find(|(_, e)| *e.name == *w.by) else {
        return;
    };
    let dog = Dog {
        entry,
        ask: Ask::of_watchdog(m, &e),
        timeout_ms: u64::from(w.timeout_ms).saturating_mul(scale.into()),
        scale,
    };
    if DOG.put(dog).is_err() {
        panic!("the shutdown was told of the watchdog twice");
    }
}

/// B: says whether the watchdog may be armed from here on.
pub fn may_be_armed(is: bool) {
    ARMED.store(is, Release);
}

/// W calls this first in a shutdown, which began at `now` and takes `longest_ms`
/// at the most. The boot is none that failed, unless a failure is the reason. It
/// returns W's hold on the watchdog, for [`Watch::before_step`].
///
/// **It isn't called when the power key is pressed once more,** which turns
/// the power off without any of this. P does that, and W's hold is W's alone:
/// P needs nothing of it.
pub fn began(reason: Reason, longest_ms: u64, now: u64) -> Watch {
    last_boot::ends(reason);
    let is_armed = ARMED.load(Acquire);
    let dog = is_armed.then(|| DOG.take()).flatten();
    Watch(dog.map(|dog| {
        let guard = Guard::new(longest_ms, dog.timeout_ms, dog.scale, now);
        (dog, guard)
    }))
}

/// The watchdog in a shutdown. None if nothing is armed, or in a boot that may
/// not restart the node, which never arms it: then nobody is asked.
pub struct Watch(Option<(Dog, Guard)>);

impl Watch {
    /// W, before each step: has the watchdog's driver arm it, if it is time
    /// ([`aspis_boot::guard`]). So it lets the shutdown take its time, and still
    /// resets a node whose shutdown hangs.
    ///
    /// **It waits for one server, the watchdog's driver,** and for 1.5 s at the
    /// most in the whole shutdown, times the deadline scale. That isn't in the
    /// time that the shutdown promises, but within what it may be late.
    pub fn before_step(&mut self, by: &Asker<'_>, rows: &Rows) {
        let Some((dog, guard)) = &mut self.0 else {
            return;
        };
        loop {
            let call = match guard.next(now_ms()) {
                Next::Nothing => return,
                Next::Call(call) => call,
                Next::GivenUp { resets_in_ms } => return given_up(resets_in_ms),
            };
            let Some(offer) = dog.offer() else {
                guard.is_gone();
                continue;
            };
            let answer = dog.arm(by, rows.offer(dog.entry, offer.into()), call);
            // A renewal says nothing: the log takes some 80 lines at once.
            if let Some(ms) = guard.went(call, now_ms(), answer) {
                log!(INFO, "the watchdog is armed for {ms} ms, for the shutdown");
            }
        }
    }
}

/// The driver has ended, or doesn't answer, or not soon enough.
fn given_up(resets_in_ms: Option<u64>) {
    match resets_in_ms {
        Some(ms) => log!(
            ERROR,
            "the watchdog's driver fails, and isn't asked again: the watchdog may reset the \
             node in {ms} ms, if the shutdown isn't over by then"
        ),
        None => log!(
            ERROR,
            "the watchdog isn't armed for the shutdown, and may reset the node in it"
        ),
    }
}

impl Dog {
    /// The place of its driver's session, if the driver has a run that offers
    /// one.
    fn offer(&self) -> Option<u8> {
        self.ask.offer.filter(|&n| {
            let row = cells::TABLE.row(self.entry);
            row.and_then(|r| r.answers(n)).is_some()
        })
    }

    fn arm(&self, by: &Asker<'_>, session: CSlot, call: Call) -> Answer {
        let until = after_ms(call.within_ms);
        match ask::give(by, session, self.ask.at, until, Order::Arm(call.ms)) {
            Outcome::Done => Answer::Armed,
            Outcome::Refused(_) => Answer::Refused,
            _ => Answer::None,
        }
    }
}

/// S: whether a run goes on that the memory server has cut off. Only the boot
/// test ever wants that.
pub fn leaves_cut_off() -> bool {
    #[cfg(aspis_test_build)]
    return testing::leaves_cut_off();
    #[cfg(not(aspis_test_build))]
    false
}

#[cfg(aspis_test_build)]
pub use testing::{ARGUMENTS, arguments};

/// What the boot test asks of the root server with kernel arguments.
#[cfg(aspis_test_build)]
mod testing {
    use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use aspis_boot::shutdown::{Kind, Reason};
    use aspis_rt::time;

    use crate::shutdown;

    /// Asks for a shutdown before any entry has started.
    const EARLY_OFF: &str = "root.early-off";
    /// Leaves the runs that the memory server cuts off as they are, for the
    /// attacks that show what a job without a lender can still do.
    const LEAVE_CUT_OFF: &str = "root.leave-cut-off";
    pub const ARGUMENTS: [&str; 2] = [EARLY_OFF, LEAVE_CUT_OFF];

    /// The marks of a root server that knows [`EARLY_OFF`] and
    /// [`LEAVE_CUT_OFF`], which `cargo xtask check-production` refuses in a
    /// production image. The line that says so begins with it.
    #[used]
    static MARKER: [u8; 15] = *b"ASPIS-EARLY-OFF";
    #[used]
    static LEAVE_MARKER: [u8; 19] = *b"ASPIS-LEAVE-CUT-OFF";

    static LEAVES: AtomicBool = AtomicBool::new(false);

    pub fn leaves_cut_off() -> bool {
        LEAVES.load(Relaxed)
    }

    /// Reads them, before anything else is read. It doesn't return if it
    /// asks for a shutdown.
    pub fn arguments(line: &[u8]) {
        if kargs::lookup(line, LEAVE_CUT_OFF).value.is_some() {
            let marker = core::str::from_utf8(&LEAVE_MARKER).unwrap_or("?");
            log!(NOTICE, "{marker}: a run that is cut off goes on");
            LEAVES.store(true, Relaxed);
        }
        if kargs::lookup(line, EARLY_OFF).value.is_some() {
            let marker = core::str::from_utf8(&MARKER).unwrap_or("?");
            log!(NOTICE, "{marker}: asking for a poweroff before any entry");
            shutdown::request(Kind::Off, Reason::OPERATOR);
            let _ = time::sleep(5_000_000_000);
            panic!("the early shutdown didn't come");
        }
    }
}
