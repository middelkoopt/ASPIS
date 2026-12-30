// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider's log. Its lines are fixed words and integers
//! ([`aspis_log::fixed!`]). **None ever says who:** neither a name nor an
//! object's ID, and nothing that somebody typed. Who changed what in the tree
//! is the audit log's to say. The lines go into the kernel's ring, and nowhere
//! else yet: the log service isn't in any image.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_driver::Process;
use aspis_interfaces::aspis::kernel::log_ring::v1::{Calls as _, types};
use aspis_log::{Kernel, Level, Log, Setup, fixed};
use aspis_provider::outside::{Note, Trouble};
use aspis_rt::{kernel::LogRing, time};
use idl_rt::kernel::Slot;

/// Its entry's name, which its lines begin with.
pub const NAME: &str = "provider";

/// The slot of the kernel's ring, once the process knows it.
static RING: AtomicU64 = AtomicU64::new(0);

/// The kernel's ring.
pub struct Ring;

impl Kernel for Ring {
    fn now(&self) -> u64 {
        time::now().unwrap_or(0)
    }

    fn offer(&self, level: Level, line: &str) -> bool {
        let slot = RING.load(Relaxed);
        let ring = LogRing::from(Slot(slot));
        slot != 0 && ring.write(of(level), line).is_ok()
    }
}

/// The kernel's level for one of `aspis.log`'s, which has others between.
fn of(level: Level) -> types::Level {
    match level.0 {
        n if n >= Level::ERROR.0 => types::Level::ERROR,
        n if n >= Level::WARNING.0 => types::Level::WARNING,
        n if n >= Level::NOTICE.0 => types::Level::NOTICE,
        n if n >= Level::INFO.0 => types::Level::INFO,
        _ => types::Level::DEBUG,
    }
}

type Nothing = [AtomicU64; 0];

pub static LOG: Log<Nothing, Nothing, Ring> = Log::new([], [], Ring);

/// Finds the ring. What is written before goes nowhere.
pub fn start(p: &Process<'_, '_>) {
    RING.store(p.named("log").address, Relaxed);
    LOG.start(&Setup {
        name: NAME,
        run: p.run,
        serial: Level::INFO,
        frequency: p.caller.timing.hz,
    });
}

/// The policy decision point gave no answer to the last question, by the name of
/// its error (`aspis_enforce::client::Client::trouble`).
pub fn no_decision(why: &str) {
    match why {
        "bind_refused" => fixed!(
            LOG,
            WARNING,
            "the policy decision point refuses a session with it"
        ),
        "bad_request" => fixed!(
            LOG,
            WARNING,
            "the policy decision point can't read a question"
        ),
        "tree_too_stale" => fixed!(LOG, WARNING, "the policy decision point's tree is too old"),
        "overloaded" | "resource_limit" => {
            fixed!(LOG, WARNING, "the policy decision point has too much to do");
        }
        "deadline_passed" => fixed!(
            LOG,
            WARNING,
            "the policy decision point didn't answer in time"
        ),
        _ => fixed!(LOG, WARNING, "the policy decision point can't be asked"),
    }
}

/// What the provider did, or what went wrong.
pub fn note(note: Note) {
    match note {
        Note::Serves(people) => {
            fixed!(LOG, INFO, "serves, and knows {} people", people);
        }
        Note::NotFounded => fixed!(
            LOG,
            WARNING,
            "there is nothing to log in with yet, or it can't be read"
        ),
        Note::DamagedSlot(n) => fixed!(LOG, ERROR, "slot {} can't be read", n),
        Note::OldSlot(n) => fixed!(
            LOG,
            NOTICE,
            "slot {} is from before a new code, and is erased",
            n
        ),
        Note::LoggedIn(_, wrong) => fixed!(
            LOG,
            NOTICE,
            "somebody logged in, after {} wrong tries",
            wrong
        ),
        Note::CodeUsed(_, wrong) => fixed!(
            LOG,
            NOTICE,
            "somebody chose a passphrase with their code, after {} wrong tries",
            wrong
        ),
        Note::Wrong(Some(_), n) => fixed!(
            LOG,
            NOTICE,
            "a wrong try, the {}. in a row for this account",
            n
        ),
        Note::Wrong(None, n) => fixed!(
            LOG,
            NOTICE,
            "a wrong try, the {}. in a row with this name, which nobody has",
            n
        ),
        Note::CodeCameAgain(_) => fixed!(LOG, WARNING, "a code came again after its use"),
        Note::PassphraseChanged(_) => fixed!(LOG, NOTICE, "somebody changed their passphrase"),
        Note::CodeMade(..) => fixed!(LOG, NOTICE, "an administrator made a new code"),
        Note::Made(_) => fixed!(LOG, NOTICE, "an account was made"),
        Note::Suspended(_) => fixed!(LOG, NOTICE, "an account was suspended"),
        Note::Resumed(_) => fixed!(LOG, NOTICE, "an account was resumed"),
        Note::Removed(_) => fixed!(LOG, NOTICE, "an account was removed"),
        Note::GroupMade(_) => fixed!(LOG, NOTICE, "a group was made"),
        Note::GroupRemoved(_) => fixed!(LOG, NOTICE, "a group was removed"),
        Note::Joined(..) => fixed!(LOG, NOTICE, "somebody is in a group now"),
        Note::Left(..) => fixed!(LOG, NOTICE, "somebody isn't in a group any more"),
        Note::TimeConfirmed(_, false) => {
            fixed!(LOG, NOTICE, "an administrator confirmed the time");
        }
        Note::TimeConfirmed(_, true) => {
            fixed!(LOG, WARNING, "an administrator put the time back");
        }
        Note::WentBack(by) => fixed!(
            LOG,
            WARNING,
            "the date went back by {} s: tokens wait for another key",
            by
        ),
        Note::NewKey => fixed!(LOG, NOTICE, "the realm has another key for tokens"),
        Note::Trouble(what) => trouble(what),
    }
}

fn trouble(what: Trouble) {
    match what {
        Trouble::Storage => fixed!(LOG, WARNING, "the provider's rows can't be read or stored"),
        Trouble::Authorization => {
            fixed!(LOG, WARNING, "the authorization service doesn't answer");
        }
        Trouble::NoSpace => fixed!(LOG, ERROR, "the tree or its log is full"),
        Trouble::Fault => fixed!(
            LOG,
            ERROR,
            "the authorization service refused a set that was checked here"
        ),
        Trouble::Keys => fixed!(LOG, WARNING, "the key service doesn't sign tokens"),
        Trouble::OtherKey => fixed!(LOG, ERROR, "the key for tokens isn't in the tree"),
        Trouble::NoNewKey => fixed!(LOG, WARNING, "there is no new key for tokens yet"),
        Trouble::Policy => fixed!(LOG, WARNING, "the policy decision point doesn't answer"),
        Trouble::Entropy => fixed!(LOG, WARNING, "there are no random octets"),
        Trouble::TimeService => fixed!(LOG, WARNING, "the time service doesn't answer"),
        Trouble::Memory => {
            fixed!(LOG, ERROR, "there is no memory to check a passphrase with");
        }
        Trouble::Tree => fixed!(LOG, ERROR, "the tree can't be used"),
    }
}
