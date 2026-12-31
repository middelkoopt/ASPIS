// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog in an orderly shutdown (ADR 0081, Consequences; ADR 0082, rule
//! 7; C72, C73): when its driver is asked to arm it, and for how long.
//!
//! [`Guard`] says what to ask next. It has no clock and calls nobody, as
//! [`crate::shutdown::Order`]: whoever runs the shutdown asks it before each
//! step ([`Guard::next`]), makes the call, and says how it went.
//!
//! - **The end is fixed when the shutdown begins:** the longest that it may
//!   take, and [`SPARE_MS`] more. A shutdown that hangs is reset there, on any
//!   hardware that takes the usual time below.
//! - **The hardware waits for two of the times that it is armed with,** and then
//!   resets the node. So the first call arms it for half of what is left to the
//!   end. Once it takes that, nobody asks it again.
//! - **Hardware that can't count so far** refuses. A generic watchdog of
//!   revision 0 counts 32 bits, 68 s at 62.5 MHz. Then it is armed for its usual
//!   time, the manifest's, and armed anew before a step once a quarter of that has
//!   passed. As soon as half of what is left to the end is no longer than the
//!   usual time, it is armed for that half, and nobody asks it again.
//! - **Hardware that refuses its usual time too is off in the whole boot,** the
//!   shutdown included: it was disarmed when the node started
//!   ([`crate::watchdog`]), and nobody asks it here. So it is with production's
//!   60 s where 32 bits are 4 s, at 1 GHz, or where the deadline scale makes 120 s
//!   of them. On such a node nothing resets a shutdown that hangs.
//! - **Every call is `arm`, and none is `pet`,** which would start the usual time
//!   again. So a hung shutdown ends no later on this hardware than on the other.
//! - **A bad driver costs [`CALLS_MS`] in all,** however it is bad. At first it is
//!   asked up to [`TRIES`] times. Once it has armed the watchdog, one call that it
//!   doesn't answer in time is the last. So is the one that uses up the time of
//!   all calls, since a slow answer counts too. The hardware goes on from the last
//!   call that was answered, and may reset the node two of its times after that.
//!   The shutdown goes on, and is orderly if it is over before.
//!
//! **What a slow driver costs the promise.** With a usual time of 60 s and the
//! longest shutdown that there may be, the renewals and the two first calls are
//! some a dozen. So a driver whose answers take over 100 ms each, times the
//! deadline scale, may use up [`CALLS_MS`] before the end.
//!
//! **No step may take longer than the hardware waits** ([`longest_step_ms`]). The
//! manifest's checks hold each question's deadline to that, and what the clear of
//! an entry's memory should take at the most
//! ([`slow_clear_ms`](crate::shutdown::slow_clear_ms)). The latter comes from
//! measurements and proves nothing: the kernel's end of a job has no deadline.
//!
//! All times are milliseconds. The constants are before the deadline scale.

use crate::watchdog::PETS;

/// How much longer than a shutdown's longest the hardware waits.
pub const SPARE_MS: u64 = 30_000;
/// How long one call to the driver may take.
pub const CALL_MS: u64 = 500;
/// How long all calls of one shutdown may take together.
pub const CALLS_MS: u64 = 1_500;
/// How often the driver is asked at first.
pub const TRIES: u8 = 3;
/// What a step may take beside the time that the checks know of: the call after a
/// question's deadline, and a log line.
pub const MARGIN_MS: u64 = 1_000;

// The first calls may take all of the time. And they delay a shutdown by far
// less than the hardware waits after its longest time.
const _: () = assert!(CALL_MS * TRIES as u64 == CALLS_MS && 4 * CALLS_MS <= SPARE_MS);

/// The longest that one step of a shutdown may take on a node whose watchdog has
/// this usual time. A step begins a quarter of that after the last answered call
/// at the latest, and the hardware waits for two of them.
pub fn longest_step_ms(timeout_ms: u32) -> u64 {
    let usual = u64::from(timeout_ms);
    (2 * usual - usual / PETS).saturating_sub(CALL_MS + MARGIN_MS)
}

/// A call to the driver: `arm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// The time that the watchdog is to be armed with.
    pub ms: u32,
    /// How long the call may take.
    pub within_ms: u64,
    at: u64,
    /// Two times of this one reach to the end.
    to_the_end: bool,
}

/// What to do before a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Take the step.
    Nothing,
    /// Make this call, say how it went ([`Guard::went`]), and ask again.
    Call(Call),
    /// Nobody asks the driver again. It is said once, for the log. The hardware
    /// may reset the node so many milliseconds from now. None if no call of this
    /// shutdown was answered: then it goes on from the boot's last pet.
    GivenUp { resets_in_ms: Option<u64> },
}

/// How a call went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Armed,
    /// The hardware can't count so far.
    Refused,
    /// Not in time, or with something else.
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Asks,
    /// Nobody asks again, and the log hasn't it yet.
    GivesUp,
    /// Nobody asks again.
    Over,
}

/// The watchdog of one shutdown (module docs).
#[derive(Clone, Debug)]
pub struct Guard {
    /// When a hung shutdown is reset.
    end: u64,
    usual: u64,
    /// The longest time that the hardware may take, for all that is known.
    most: u64,
    /// How long one call may take, and what is left for all of them.
    call: u64,
    left: u64,
    calls: u8,
    /// When the last answered call was made, and the time that it armed with.
    armed: Option<(u64, u64)>,
    state: State,
}

impl Guard {
    /// That of a shutdown which begins at `now` and takes `longest_ms` at the
    /// most ([`crate::shutdown::Order::longest_ms`]). `usual_ms` is the
    /// manifest's timeout, and both are scaled already.
    pub fn new(longest_ms: u64, usual_ms: u64, scale: u32, now: u64) -> Guard {
        let scaled = |ms: u64| ms.saturating_mul(scale.max(1).into());
        Guard {
            end: now
                .saturating_add(longest_ms)
                .saturating_add(scaled(SPARE_MS)),
            usual: usual_ms,
            most: u32::MAX.into(),
            call: scaled(CALL_MS),
            left: scaled(CALLS_MS),
            calls: 0,
            armed: None,
            state: State::Asks,
        }
    }

    /// What to do at `now`, before the next step.
    pub fn next(&mut self, now: u64) -> Next {
        match self.state {
            State::Over => return Next::Nothing,
            State::GivesUp => return self.give_up(now),
            State::Asks => {}
        }
        // The hardware counts from a moment in the call.
        let is_early = |(at, ms): (u64, u64)| now < at.saturating_add((ms / PETS).max(1));
        if self.armed.is_some_and(is_early) {
            return Next::Nothing;
        }
        let half = self.end.saturating_sub(now) / 2;
        let ms = u32::try_from(half.min(self.most)).unwrap_or(u32::MAX);
        // After the end nobody is asked.
        if ms == 0 {
            return Next::Nothing;
        }
        if self.left == 0 {
            return self.give_up(now);
        }
        Next::Call(Call {
            ms,
            within_ms: self.call.min(self.left),
            at: now,
            to_the_end: u64::from(ms) == half,
        })
    }

    fn give_up(&mut self, now: u64) -> Next {
        self.state = State::Over;
        let resets_at = |(at, ms): (u64, u64)| at.saturating_add(ms.saturating_mul(2));
        Next::GivenUp {
            resets_in_ms: self.armed.map(|a| resets_at(a).saturating_sub(now)),
        }
    }

    /// The call that [`Guard::next`] gave last went so, and is over at `now`. It
    /// returns the time that the watchdog is armed with, for the log, if this is
    /// the first call that armed it.
    pub fn went(&mut self, call: Call, now: u64, answer: Answer) -> Option<u32> {
        self.left = self.left.saturating_sub(now.saturating_sub(call.at));
        self.calls = self.calls.saturating_add(1);
        let ms = u64::from(call.ms);
        let goes_on = match answer {
            Answer::Armed => {
                let first = self.armed.replace((call.at, ms)).is_none();
                if call.to_the_end {
                    self.state = State::Over;
                }
                return first.then_some(call.ms);
            }
            // Its usual time it took when the node started. If it didn't, the boot
            // may not have disarmed it yet: then this ends the asking.
            Answer::Refused => {
                self.most = self.usual;
                ms > self.usual
            }
            Answer::None => self.armed.is_none(),
        };
        if !goes_on || self.armed.is_none() && self.calls >= TRIES {
            self.state = State::GivesUp;
        }
        None
    }

    /// The driver has no run, and nobody starts another in a shutdown.
    pub fn is_gone(&mut self) {
        if self.state == State::Asks {
            self.state = State::GivesUp;
        }
    }
}
