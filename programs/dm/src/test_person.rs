// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Who is at the screen of a test image: whoever sits there.** Nobody logs in.
//! The shells run as the first administrator of a realm whose keys everybody can
//! read (`programs/test-tree`), and this signs that person's tokens itself. It is
//! the only place in dm that knows of it, and no build that ships has it.
//!
//! dm's own words say it on the screen, on the pad and in each first pad
//! (`Dm::trial`).

use alloc::boxed::Box;

use aspis_dm::dm::Dm;
use aspis_dm::screen::Display;
use aspis_driver::Log;
use aspis_interfaces::aspis::{directory::v1 as directory, node::v1 as node};
use aspis_log::fixed;
use aspis_object_id::{ObjectId, well_known};
use aspis_session::Prover;
use aspis_test_tree::founded::{ADMINISTRATOR, SCOPES, SHELL, founder};
use aspis_test_tree::papers::DOMAIN;
use aspis_test_tree::tokens::{Program, Signer};

#[cfg(not(feature = "test-person"))]
compile_error!("a test build of dm has the feature `test-person`: `cargo xtask` turns it on");

/// How long a token holds, in seconds: as long as one may. A new one is made once
/// half of that is over.
const LIFE: u64 = 600;

/// The press of a key that no run types, in each form that an event has on its
/// way, and letters that no run types. The run that searches the memory must find
/// them, or its search is no good (`xtask/src/typed.rs`).
#[rustfmt::skip]
static PLANTED: [&[u8]; 9] = [
    &[0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    &[0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x00, 0x20],
    &[0x70, 0x00, 0x07, 0x00, 0x20, 0x01, 0x00],
    &[0x70, 0x00, 0x07, 0x00, 0x01, 0x20],
    &[0x00, 0x07, 0x00, 0x70, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01],
    b"7@planted",
];
static PLANTED_CHARS: [char; 9] = ['7', '@', 'p', 'l', 'a', 'n', 't', 'e', 'd'];

/// `cargo xtask check-production` looks for these words in what ships.
pub fn begins(log: &Log) {
    // It reads them, so that they stay in the program. The first says that it
    // has the keys that everybody has.
    core::hint::black_box((&aspis_test_tree::MARKER, &PLANTED, &PLANTED_CHARS));
    fixed!(
        log,
        NOTICE,
        "ASPIS-TEST-DM-PERSON!: nobody logs in, and whoever sits here is an administrator"
    );
}

/// The windows, which open without a passphrase.
#[inline(never)]
pub fn dm(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Dm {
    let mut dm = Dm::trial(display, screen, console);
    dm.set_place(DOMAIN);
    dm
}

pub struct Person {
    /// The tokens, and when they were made, in seconds since 1970.
    has: Option<Box<(Program, u64)>>,
    /// Tells the names of what each signs apart, also those of another run.
    made: u64,
    /// The node's own object, and its root directory.
    node: Option<ObjectId>,
    root: Option<ObjectId>,
}

impl Person {
    /// The keys are large, and are moved over the stack. So this is no part of the
    /// thread's own frame, and neither is the next one that makes some.
    #[inline(never)]
    pub fn new(run: u64) -> Person {
        let authority = founder().ok().map(|node| node.authority());
        Person {
            has: None,
            made: run << 24,
            node: authority.and_then(well_known::node_object),
            root: authority.and_then(well_known::root_directory),
        }
    }

    /// The object that somebody means who names none.
    pub fn object(&self, interface: &[u8; 32]) -> Option<[u8; ObjectId::LEN]> {
        let object = match *interface {
            node::ID => self.node,
            directory::ID => self.root,
            _ => None,
        };
        object.map(|o| o.octets())
    }

    /// What shows who somebody is, at this date.
    #[inline(never)]
    pub fn shows(&mut self, date: i64) -> Option<&mut dyn Prover> {
        let now = u64::try_from(date).ok()?;
        let holds = |made: u64| (made..made.saturating_add(LIFE / 2)).contains(&now);
        if !self.has.as_ref().is_some_and(|has| holds(has.1)) {
            self.made += 1;
            let mut signer = Signer::committed(DOMAIN)?.with_scopes(&SCOPES);
            signer.count_from(self.made << 32);
            let program = Program::new(signer, SHELL, Some(ADMINISTRATOR), now, LIFE).ok()?;
            self.has = Some(Box::new((program, now)));
        }
        let program = &mut self.has.as_mut()?.0;
        program.now = now;
        Some(program)
    }
}
