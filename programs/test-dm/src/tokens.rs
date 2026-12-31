// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's second thread at the real node manager (C39a), which takes nobody
//! without tokens. The provider that issues them, and the service that has a
//! program's key, aren't there yet. So this signs all of them itself, with keys
//! that everybody can read (`programs/test-tree`), and no image that ships may
//! have it.
//!
//! The people are those of the realm that the ceremony founds, and the program
//! that the tokens name is the shell (`aspis_test_tree::founded`).

use aspis_call::limits::Timing;
use aspis_dm::errands::Cause;
use aspis_driver::{
    Calls, Process,
    worker::{Budget, Share},
};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Area, Copier, Rw},
};
use aspis_session::{
    Buffer, Kernel as _, Long, Rt, Session, TokenBinder, Until, Want,
    shown::{BODY_LEN, NotShown},
};
use aspis_test_tree::{
    founded::{ADMINISTRATOR, GUEST, SCOPES, SHELL},
    papers::DOMAIN,
    tokens::{Program, Signer},
};
use aspis_time::client::Time;
use idl_rt::kernel::Slot;

use crate::errands::Who;

/// 15% of a core, half of it for signatures: they are the slowest thing here.
/// It isn't what dm will have.
pub const SHARE: Share = Share {
    core: 0,
    whole: Budget {
        budget_us: 3_000,
        period_us: 20_000,
    },
    priority: 110,
};
pub const SIGNING: Budget = Budget {
    budget_us: 1_400,
    period_us: 20_000,
};

/// The authority of every test build's node
/// (`aspis_storage::test_start::AUTHORITY`).
const NODE: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");
/// How long a person's token holds, in seconds: as long as one may.
const LIFE: u64 = 600;
/// How often it comes again, as long as it is told to.
const TRIES: usize = 8;
const PAGES: u64 = BODY_LEN.div_ceil(4_096) as u64;

/// What the first thread makes for it.
pub struct Made {
    time: CSlot,
    /// For the requests, which don't fit in a message.
    memory: CSlot,
    window: Area,
    copier: Area,
}

impl Made {
    pub fn new(p: &mut Process<'_, '_>) -> Self {
        let memory = p.slot();
        if let Err(e) = p.start.untyped.make_memory(PAGES, &memory) {
            panic!("no memory for tokens: {e:?}");
        }
        Self {
            time: p.named("time"),
            memory,
            window: p.addresses(PAGES),
            copier: p.addresses(PAGES + 1),
        }
    }
}

/// Binds the node manager for whoever is logged in.
pub struct Shows<'s> {
    kernel: Rt,
    timing: Timing,
    binder: TokenBinder<'s, Rt>,
    time: Time<'s, Rt>,
    node: [u8; 32],
    /// The tokens of both, made anew before they are too old, and when.
    people: [Option<(Program, u64)>; 2],
    /// Tells the names of what each signs apart.
    signers: u64,
}

impl<'s> Shows<'s> {
    pub fn new(caller: &Calls<'s>, grant: CSlot, made: Made) -> Self {
        let Made {
            time,
            memory,
            window,
            copier,
        } = made;
        let window = match Rw::map_in(window, Memory::from(Slot(memory.address)), 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the tokens: {e:?}"),
        };
        let out = match Buffer::new(&caller.kernel, caller.space, memory, window) {
            Ok(out) => out,
            Err(e) => panic!("no buffer: {e:?}"),
        };
        // No answer is long.
        let long = Long {
            copier: Copier::new(copier),
            answer: &mut [],
            out: Some(out),
        };
        let Some(node) = well_known::node_object(NODE) else {
            panic!("no node");
        };
        Self {
            kernel: caller.kernel,
            timing: caller.timing,
            binder: TokenBinder::new(caller, grant, long),
            time: Time::new(caller, time),
            node: node.octets(),
            people: [None, None],
            signers: 0,
        }
    }

    /// The date, in seconds since 1970.
    fn date(&mut self, until: u64) -> Option<u64> {
        let now = self.time.now(until).ok()?;
        u64::try_from(now.time.seconds()).ok()
    }

    /// New tokens for whoever uses the shell.
    fn tokens(&mut self, person: ObjectId, now: u64) -> Program {
        let Some(signer) = Signer::committed(DOMAIN) else {
            panic!("no keys");
        };
        let mut signer = signer.with_scopes(&SCOPES);
        self.signers += 1;
        signer.count_from(self.signers << 32);
        match Program::new(signer, SHELL, Some(person), now, LIFE) {
            Ok(program) => program,
            Err(failed) => panic!("it can't make {}", failed.0),
        }
    }

    /// A session for this person, or why there is none.
    pub fn binds(
        &mut self,
        want: &Want<'_>,
        who: Who,
        until: u64,
    ) -> Result<Session<'s, Rt>, Cause> {
        let want = Want {
            // The shell doesn't know the node's authority.
            object: want.object.or(Some(self.node)),
            ..*want
        };
        let (place, person) = match who {
            Who::Guest => (1, GUEST),
            Who::Administrator | Who::WithoutNames => (0, ADMINISTRATOR),
        };
        for _ in 0..TRIES {
            let date = self.date(until).ok_or(Cause::NoAnswer)?;
            let (mut by, made) = match self.people[place].take() {
                Some((by, made)) if date < made + LIFE / 2 => (by, made),
                _ => (self.tokens(person, date), date),
            };
            by.now = date;
            let bound = self.binder.bind(&want, &mut by, Until::At(until));
            self.people[place] = Some((by, made));
            let wait = match bound {
                Ok(bound) => return Ok(bound.session),
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) => ns.clamp(10_000_000, 1_000_000_000),
                Err(why) => return Err(cause(&why)),
            };
            if self.kernel.now().saturating_add(self.timing.counts(wait)) >= until {
                break;
            }
            aspis_driver::sleep_ms(wait / 1_000_000);
        }
        Err(Cause::NoAnswer)
    }
}

/// As dm tells a program why there is no session.
fn cause(why: &NotShown) -> Cause {
    let NotShown::Call { error, .. } = why else {
        return Cause::NotServed;
    };
    match *error {
        "bind_refused" | "token_rejected" => Cause::Denied,
        "no_such_object" => Cause::NoSuchObject,
        "no_such_interface" | "method_not_granted" => Cause::NotServed,
        "deadline_passed" | "unreachable" => Cause::NoAnswer,
        _ => Cause::Failed,
    }
}
