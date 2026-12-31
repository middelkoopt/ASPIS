// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the realm's provider answers, as the pad takes it. Every error that
//! `aspis.login/1` declares has its own place here, and so has a lost answer.
//! **Whatever else comes is a refusal** ([`No::Odd`]).

use alloc::{boxed::Box, string::String};
use core::fmt;

use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor, Weakness};

/// A person's object ID, in octets.
pub type PersonId = [u8; 32];

/// What the machine's clock said, for a person to compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    /// Seconds since 1970, or None if there is no such clock.
    pub time: Option<i64>,
    /// When it said so, in nanoseconds of the node's running count.
    pub at: u64,
}

impl Clock {
    /// What it says at `now`.
    pub fn time_at(&self, now: u64) -> Option<i64> {
        let since = now.saturating_sub(self.at) / 1_000_000_000;
        self.time.map(|time| time.saturating_add_unsigned(since))
    }
}

/// Somebody made a code for this person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCode {
    /// None if it was the realm's founding.
    pub by: Option<Maker>,
    pub made: Option<i64>,
}

/// Who made a code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Maker {
    /// None if they are gone, or have no name.
    pub name: Option<String>,
}

/// A login has begun.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    /// Its number, for all calls about it.
    pub login: u64,
    pub person: PersonId,
    pub name: String,
    pub wrong_tries: u32,
    pub new_code: Option<NewCode>,
    /// The node has no date, so there are no tokens yet.
    pub no_date: bool,
    /// The person may confirm a date.
    pub ask: Option<Clock>,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened").finish_non_exhaustive()
    }
}

/// Why something wasn't done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    // Those that the interface declares.
    NotNow(WaitsFor),
    /// The seconds until the next try is checked.
    Wrong(u32),
    /// This one wasn't checked.
    Wait(u32),
    Suspended,
    Restored,
    BadPassphrase(Weakness),
    CodeUsed,
    CodeEnded,
    Ended(Ending),
    NoDate,
    NotAdministrator,
    BeforeBuild(i64),
    /// The date that the node has had already.
    BeforeFloor(i64),
    ClockMoved(Clock),
    BadScopes,
    BadKey,
    NotAProgram,
    /// Nobody knows what became of it.
    Unfinished,

    // What comes of the calls themselves.
    /// The run of the provider that the session was with is over, or nobody
    /// serves.
    Gone,
    /// The provider gave no answer in time, and did nothing.
    Late,
    /// There is no answer, and it may have been done.
    Lost,
    /// Something that nobody here knows.
    Odd,
}

/// The answer to one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    Opened(Box<Opened>),
    /// What was asked for is done, and there is nothing to tell.
    Done,
    No(No),
}

/// Why nobody can say any more that the person is logged in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The provider has ended, or knows nothing of this login.
    Gone,
    /// The passphrase was typed 24 hours ago.
    TooOld,
    /// There is a new passphrase, or a code for one.
    Replaced,
    /// The node was restored.
    Restored,
    /// The last token has ended, and no new one came.
    NoToken,
    /// The person was suspended or removed. **This one is a logout.**
    Person,
}

impl Over {
    /// What this says of a login, if it says that it is over.
    pub fn of(no: &No) -> Option<Over> {
        Some(match no {
            No::Ended(Ending::TOO_OLD) => Over::TooOld,
            No::Ended(Ending::REPLACED) => Over::Replaced,
            No::Ended(Ending::PERSON) => Over::Person,
            // One that nobody knows is over as well.
            No::Ended(_) | No::Gone => Over::Gone,
            No::Restored => Over::Restored,
            _ => return None,
        })
    }
}
