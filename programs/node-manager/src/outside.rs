// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's log ring, which the node manager reads for people, and in
//! which it writes who did what. And the date for the check, which is asked for
//! anew once somebody has set the clock.

use alloc::rc::Rc;
use core::cell::Cell;

use aspis_driver::Log;
use aspis_enforce::{Node, client};
use aspis_interfaces::aspis::kernel::log_ring::v1::Calls as _;
use aspis_node_manager::{
    Told,
    logs::{Record, Ring, Unreadable},
    serve::{Did, Outside},
};
use aspis_rt::kernel::LogRing;
use aspis_session::Rt;
use aspis_token::Now;

pub struct Rings {
    /// The capability to read, which only this program and the log's store have.
    pub to_read: LogRing,
    pub log: Log,
    /// Set when somebody has set the clock ([`Clock`]).
    pub is_set: Rc<Cell<bool>>,
}

impl Ring for Rings {
    fn read(
        &mut self,
        after: Option<u64>,
        each: &mut dyn FnMut(&Record<'_>) -> bool,
    ) -> Result<(), Unreadable> {
        let mut records = self.to_read.read(after).map_err(|_| Unreadable)?;
        while let Some(r) = records.try_next().map_err(|_| Unreadable)? {
            let record = Record {
                position: r.position,
                number: r.value.sequence,
                at: r.value.ticks,
                level: r.value.level,
                tag: r.value.tag.as_str(),
                text: r.value.text.as_str(),
            };
            if !each(&record) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(aspis_test_build)]
impl Rings {
    /// The node's count, for the boot test: whoever asks for a shutdown is
    /// stopped before they can say how long the answer took.
    fn when(&self) {
        use aspis_rt::time::{frequency, now};
        if let (Ok(now), Ok(hz)) = (now(), frequency()) {
            self.log
                .say(format_args!("that was at {} ms", now * 1_000 / hz));
        }
    }
}

impl Outside for Rings {
    /// It tries for a while if the ring is busy: this line is all that says who
    /// shut the node down.
    fn tell(&mut self, told: &Told) {
        self.log.say(format_args!("{told}"));
        #[cfg(aspis_test_build)]
        self.when();
        // Without an answer it may have been set too.
        if matches!(told.did, Did::SetTime { .. }) {
            self.is_set.set(true);
        }
    }
}

/// The date that the check relies on, which it otherwise has for some seconds
/// before it asks again. **Whoever has just set the clock shows tokens with the
/// new date,** and would be refused until then.
pub struct Clock<'p, R> {
    pub clock: client::Clock<'p, Rt, R>,
    pub is_set: Rc<Cell<bool>>,
}

impl<R: FnMut() -> Option<[u8; 16]>> Node for Clock<'_, R> {
    fn now(&self) -> u64 {
        self.clock.now()
    }

    fn date(&mut self) -> Option<Now> {
        if self.is_set.take() {
            self.clock.forget();
        }
        self.clock.date()
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.clock.random()
    }
}
