// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A test build's kernel for the second thread: the real one, but for one call
//! of a command's, which goes wrong as `test-call` says ([`crate::seam`]). A
//! server can't bring that about at one exact call, and on the host the fake
//! kernel does.
//!
//! **Only a command's calls count.** The shell calls dm while nobody may cancel,
//! so those are left out.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};

use aspis_call::client::Stopped;
use aspis_rt::ipc::Delivered;
use aspis_rt::slots::CSlot;
use aspis_rt::window::CopyError;
use aspis_session::kernel::{Caps, RecvError, ReplyError, WaitError};
use aspis_session::space::Three;
use aspis_session::{Kernel, Rt};
use idl_rt::cap::Rights;
use idl_rt::error::LocalError;
use idl_rt::meta::Identity;

use crate::seam;
use crate::shared::BETWEEN;

/// How long the call waits for the person who stops it. It is less than a line's
/// time.
const STOPPED_NS: u64 = 8_000_000_000;

/// How many calls come before it, and one more. 0 is no call.
static CALL: AtomicU64 = AtomicU64::new(0);
static HOW: AtomicU8 = AtomicU8::new(0);

/// The last one goes as it goes. The test hears that it begins.
const WAYS: [&str; 6] = [
    "unanswered",
    "ends",
    "unreadable",
    "stop",
    "stop-before",
    "tells",
];

/// `test-call`'s words: how many calls come before, and what happens. False if
/// they make no sense.
pub fn arrange(words: &str) -> bool {
    let Some((after, how)) = words.split_once(' ') else {
        return false;
    };
    let how = WAYS.iter().position(|way| *way == how);
    let (Ok(after), Some(how)) = (after.parse::<u64>(), how) else {
        return false;
    };
    HOW.store(how as u8, Relaxed);
    CALL.store(after.saturating_add(1), Relaxed);
    true
}

/// What happens to this call, if it is the one.
fn way() -> Option<&'static str> {
    let left = CALL.load(Relaxed);
    if left == 0 || !BETWEEN.is_open() {
        return None;
    }
    CALL.store(left - 1, Relaxed);
    let way = WAYS.get(usize::from(HOW.load(Relaxed)));
    way.copied().filter(|_| left == 1)
}

#[derive(Clone)]
pub struct Spoiled(Rt);

impl Spoiled {
    pub fn new() -> Option<Self> {
        Rt::new().map(Spoiled)
    }

    /// The person stops the line: the first thread cancels this wait.
    fn is_stopped(&self) {
        seam::tells(seam::IN_A_CALL);
        let counts = aspis_rt::time::to_counts(STOPPED_NS).unwrap_or(0);
        let until = self.0.now().saturating_add(counts);
        assert!(!self.0.sleep_until(until), "nobody stops the line");
    }
}

impl Kernel for Spoiled {
    type Serving = <Rt as Kernel>::Serving;
    type Copier = <Rt as Kernel>::Copier;
    type Window = <Rt as Kernel>::Window;

    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        let way = way();
        if way == Some("stop-before") {
            self.is_stopped();
            return Err(Stopped::CanceledBefore);
        }
        if way == Some("tells") {
            seam::tells(seam::IN_A_CALL);
        }
        let is_commands = BETWEEN.is_open();
        let answer = self.0.call(on, message, caps, receive, deadline);
        if is_commands {
            seam::called();
        }
        let answer = answer?;
        let lost = match way {
            None | Some("tells") => return Ok(answer),
            // Its capabilities stay where they are, as the trait says.
            Some("unreadable") => return Ok(Delivered::default()),
            Some("unanswered") => Stopped::TimedOutAfter,
            Some("ends") => Stopped::ServerExited,
            Some(_) => {
                self.is_stopped();
                Stopped::CanceledAfter
            }
        };
        // No answer came, so nothing came with it.
        for slot in receive {
            self.0.delete(*slot);
        }
        Err(lost)
    }

    fn now(&self) -> u64 {
        self.0.now()
    }
    fn sleep_until(&self, count: u64) -> bool {
        self.0.sleep_until(count)
    }
    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        self.0.send(on, message, caps, deadline)
    }
    fn nb_send(&self, on: CSlot, message: &[u8]) {
        self.0.nb_send(on, message);
    }
    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError> {
        self.0.recv(on, reply, receive, deadline)
    }
    fn reply(&self, reply: CSlot, message: &[u8], caps: &Caps) -> Result<(), ReplyError> {
        self.0.reply(reply, message, caps)
    }
    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError> {
        self.0.reply_recv(on, reply, message, caps, receive)
    }
    fn calls_only(&self, on: CSlot) -> Option<bool> {
        self.0.calls_only(on)
    }
    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        self.0.mint(from, to, badge)
    }
    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        self.0.copy(from, to, rights)
    }
    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        self.0.move_to(from, to)
    }
    fn revoke(&self, slot: CSlot) -> bool {
        self.0.revoke(slot)
    }
    fn delete(&self, slot: CSlot) -> bool {
        self.0.delete(slot)
    }
    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        self.0.cancel_badged_sends(on)
    }
    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        self.0.identify(slot)
    }
    fn advance(&self, eventcount: CSlot) -> bool {
        self.0.advance(eventcount)
    }
    fn count(&self, eventcount: CSlot) -> Option<u64> {
        self.0.count(eventcount)
    }
    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        self.0.wait_count(eventcount, target, deadline)
    }
    fn served_deadline(&self) -> Option<u64> {
        self.0.served_deadline()
    }
    fn serve(&self, deadline: Option<u64>) -> Self::Serving {
        self.0.serve(deadline)
    }
    fn copy_out(
        &self,
        copier: &mut Self::Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        self.0.copy_out(copier, from, offset, out, go_on)
    }
    fn longest(&self, copier: &Self::Copier) -> u64 {
        self.0.longest(copier)
    }
    fn write(&self, window: &Self::Window, offset: u64, data: &[u8]) -> bool {
        self.0.write(window, offset, data)
    }
    fn read(&self, window: &Self::Window, offset: u64, out: &mut [u8]) -> bool {
        self.0.read(window, offset, out)
    }
    fn window_len(&self, window: &Self::Window) -> u64 {
        self.0.window_len(window)
    }
}
