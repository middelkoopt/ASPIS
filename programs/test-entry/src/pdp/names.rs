// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service's part toward the policy decision point, in a realm of the
//! real authorization service ([`crate::chain`]): which box is in which, and
//! how new the decision point's tree is. `c_buys` has it, and the program that
//! logs people in (`crate::login`).

use aspis_interfaces::aspis::pdp::v1::methods as m;
use idl_rt::{channel::CallOptions, error::RpcError, rpc::v1::types::SessionEnd};

use super::{
    Asker, By, WAIT_MS,
    p_buys::{options, places, u},
};
use crate::{Process, chain::Cast, sleep_ms, until_ms};

/// How long a call to a decision point may take that may have ended.
const ENDED_MS: u64 = 2_000;

/// Whether a session ended as one does whose right is gone. **Who comes after
/// the manager ended it hears no reason:** the capability went with it, and the
/// kernel can't say why. Only a call that the manager still took hears it.
pub fn is_revoked(why: SessionEnd) -> bool {
    matches!(why, SessionEnd::REVOKED | SessionEnd::UNKNOWN)
}

pub struct Names<'p> {
    asker: Asker<'p>,
    cast: Cast,
}

impl<'p> Names<'p> {
    /// With the grant `names`, and no session yet.
    pub fn new(p: &mut Process<'p, '_>, cast: Cast) -> Self {
        Self {
            asker: Asker::new(p, ("names", &["follow", "place"])),
            cast,
        }
    }

    /// The epoch of the decision point's tree, if it says one now.
    pub fn epoch(&mut self, p: &Process<'p, '_>) -> Option<u64> {
        self.asker.bind(p).ok()?;
        let session = self.asker.session.as_mut()?;
        let is_gone = match session.newest(&options(), m::newest::Request { unknown_: u() }) {
            Ok(newest) => return Some(newest.epoch),
            Err(e) => e.rpc().is_some_and(is_over),
        };
        if is_gone {
            // The next look makes a new one.
            self.asker.forget();
        }
        None
    }

    /// Waits until the decision point has a tree as new as this, and says
    /// again which box is in which: a new run of it knows of none.
    pub fn has(&mut self, p: &Process<'p, '_>, epoch: u64) {
        let by = By::ms(WAIT_MS);
        while !by.is_over() {
            if self.epoch(p).is_some_and(|newest| newest >= epoch) {
                return places(&mut self.asker, self.cast.near, self.cast.far);
            }
            sleep_ms(100);
        }
        panic!("the decision point never has epoch {epoch}");
    }

    /// Waits until another run of the decision point answers than the one that
    /// this client has a session with. **No answer in time says nothing:** the
    /// run may be slow, or there may be none now.
    pub fn sees_a_new_run(&mut self) {
        let by = By::ms(WAIT_MS);
        while !self.is_a_new_run() {
            assert!(!by.is_over(), "no other run of the decision point answers");
            sleep_ms(200);
        }
    }

    /// Asks once whether another run answers, for somebody who does something
    /// else in between. After a yes this client has no session any more.
    pub fn is_a_new_run(&mut self) -> bool {
        let Some(session) = &mut self.asker.session else {
            panic!("no session with the decision point");
        };
        let options = CallOptions::new(until_ms(ENDED_MS).deadline());
        let newest = m::newest::Request { unknown_: u() };
        let answer = session.newest(&options, newest);
        let is_new = answer.is_err_and(|e| e.rpc().is_some_and(is_another_run));
        if is_new {
            self.asker.forget();
        }
        is_new
    }
}

/// Whether an error is the word of a run that doesn't know the session.
fn is_another_run(e: &RpcError<'_>) -> bool {
    matches!(e, RpcError::SessionEnded(_) | RpcError::NoSuchObject(_))
}

/// Whether the session's server may have ended, so that it is worth a new one.
fn is_over(e: &RpcError<'_>) -> bool {
    is_another_run(e) || matches!(e, RpcError::Indeterminate(_) | RpcError::DeadlinePassed(_))
}
