// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Who is at the screen: whoever has logged in.** The pad and what it asks are
//! `aspis-login`'s, and this gives them what a process has: the grants, room for
//! long messages, and which node this is. The binder's thread owns all of it.
//!
//! The provider checks what was typed, and the key service signs. So this program
//! has no list of people and no key. It has the login's tokens, for ten minutes
//! each, and nothing once the login is over.
//!
//! **The pad is there before the provider is,** and says what it waits for.

#[cfg(aspis_test_build)]
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_dm::dm::Dm;
use aspis_dm::screen::Display;
use aspis_driver::{Calls, Log, Process};
use aspis_interfaces::aspis::{directory::v1 as directory, node::v1 as node, people::v1 as people};
use aspis_login::client::{ANSWER, REQUEST};
use aspis_login::pad::Call;
#[cfg(aspis_test_build)]
use aspis_login::pad::What;
use aspis_login::said::{Over, Said};
use aspis_login::tokens::ROOM;
use aspis_login::work::{self, Work};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_rt::handoff::InPlace;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Copier};
use aspis_session::{Long, Prover, Rt};

use crate::shared::{PAGE, Room, buffer, room};

/// The binder's stack. Every page of it is there from the start. Each call of the
/// provider overwrites 96 KiB of it (`aspis_login::client::WIPED`).
pub const STACK: u64 = 512 << 10;

/// Room for the long answers: the provider's have tokens in them, and are wiped
/// after each call.
static ANSWERS: InPlace<[u8; ANSWER]> = InPlace::new([0; ANSWER]);
static SIGNED: InPlace<[u8; ROOM]> = InPlace::new([0; ROOM]);

/// What an image has in which an argument says which node this is.
/// `check-production` looks for it.
#[cfg(aspis_test_build)]
#[used]
static MARKER: [u8; 19] = *b"ASPIS-TEST-DM-NODE!";

pub fn begins(_: &Log) {
    #[cfg(aspis_test_build)]
    crate::planted::keep();
}

#[inline(never)]
pub fn dm(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Dm {
    #[cfg_attr(not(aspis_test_build), expect(unused_mut))]
    let mut dm = Dm::new(display, screen, console);
    #[cfg(aspis_test_build)]
    match LOCKS_AFTER_S.load(Relaxed) {
        0 => {}
        seconds => dm.set_locks_after(seconds.saturating_mul(1_000_000_000)),
    }
    dm
}

/// After how many seconds without anybody the screen locks, if the kernel's
/// argument `root.dm.locks-after-s` says so. A production build doesn't read it.
#[cfg(aspis_test_build)]
static LOCKS_AFTER_S: AtomicU64 = AtomicU64::new(0);

/// What the binder's thread gets for this, which the process's first thread
/// makes.
pub struct Given {
    login: CSlot,
    key: CSlot,
    asks: Room,
    /// The addresses at which the long answers of each lie for a moment.
    answers: [Area; 2],
    node: Option<Uuid>,
}

impl Given {
    pub fn new(p: &mut Process<'_, '_>) -> Given {
        #[cfg(aspis_test_build)]
        LOCKS_AFTER_S.store(p.text("locks-after-s").parse().unwrap_or(0), Relaxed);
        let pages = |octets: usize| (octets as u64).div_ceil(PAGE) + 1;
        Given {
            login: p.named("login"),
            key: p.named("key"),
            asks: room(p, REQUEST as u64),
            answers: [ANSWER, ROOM].map(|octets| p.addresses(pages(octets))),
            node: which_node(p),
        }
    }
}

/// Which node this is, for whoever names no object: a shell means this node and
/// its root directory then. **This is the only place that says where that comes
/// from.** The key service knows it (ADR 0086), and its client takes this place
/// once production has one. Until then `root.dm.test-node` says it, and a
/// production build doesn't read that. Without it nothing on the node can be
/// asked, and people can log in all the same.
#[cfg(aspis_test_build)]
fn which_node(p: &Process<'_, '_>) -> Option<Uuid> {
    let text = p.text("test-node");
    (!text.is_empty()).then(|| match text.parse::<Uuid>() {
        Ok(node) if node.is_v8() => node,
        _ => panic!("test-node is no authority"),
    })
}

#[cfg(not(aspis_test_build))]
const fn which_node(_: &Process<'_, '_>) -> Option<Uuid> {
    None
}

pub struct Person<'s> {
    work: Work<'s, Rt>,
    node: Option<ObjectId>,
    root: Option<ObjectId>,
}

impl<'s> Person<'s> {
    #[inline(never)]
    pub fn new(caller: &Calls<'s>, given: Given, _: u64) -> Self {
        let Given {
            login,
            key,
            asks,
            answers: [of_login, of_key],
            node,
        } = given;
        let (Some(answers), Some(signed)) = (ANSWERS.take(), SIGNED.take()) else {
            panic!("another thread logs people in");
        };
        let long = |area, answer, out| Long {
            copier: Copier::new(area),
            answer,
            out,
        };
        let given = work::Given {
            login: (
                login,
                long(of_login, &mut answers[..], Some(buffer(caller, asks))),
            ),
            key: (key, long(of_key, &mut signed[..], None)),
        };
        Person {
            work: Work::new(caller, given),
            node: node.and_then(well_known::node_object),
            root: node.and_then(well_known::root_directory),
        }
    }

    /// The object that somebody means who names none.
    pub fn object(&self, interface: &[u8; 32]) -> Option<[u8; ObjectId::LEN]> {
        let object = match *interface {
            node::ID => self.node,
            directory::ID => self.root,
            people::ID => Some(well_known::people_type()),
            _ => None,
        };
        object.map(|o| o.octets())
    }

    /// Makes a call of the pad's. What was typed is gone after it.
    pub fn does(&mut self, call: Call) -> Option<(u64, Said)> {
        #[cfg(aspis_test_build)]
        if crate::planted::leaves() {
            keeps(&call.what);
        }
        self.work.does(call)
    }

    /// When [`Person::turn`] has something to do.
    pub fn next(&self) -> Option<u64> {
        self.work.next()
    }

    /// Asks for new tokens, or whether the login still stands. Something is given
    /// back once if it is over.
    pub fn turn(&mut self, date: impl FnOnce() -> Option<i64>) -> Option<(u64, Over)> {
        self.work.turn(date)
    }

    /// What shows who is logged in, at this date.
    pub fn shows(&mut self, date: i64) -> Option<&mut dyn Prover> {
        self.work.shows(date)
    }

    /// Somebody confirmed the date only just now, so a manager may say that an
    /// object isn't there.
    pub fn date_is_new(&self) -> bool {
        self.work.date_is_new()
    }
}

/// Leaves a copy of what was typed in memory for good, as a dm would that doesn't
/// wipe it: for the run that shows that the search finds it.
#[cfg(aspis_test_build)]
fn keeps(what: &What) {
    if let What::LogIn { phrase, .. } | What::First { phrase, .. } = what
        && let Some(typed) = phrase.as_bytes()
    {
        alloc::vec::Vec::leak(typed.to_vec());
    }
}
