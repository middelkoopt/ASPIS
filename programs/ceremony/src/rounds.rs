// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The runs of one boot, and the wait for a person's answers between them.
//!
//! A run asks all that it can ask and ends. It has changed nothing then. The
//! person's machine reads the questions from the log and writes the answers
//! onto the second disk while this node runs. So the program **looks at that
//! part of the disk until its octets are others** and hold whole answers, and
//! starts another run, which begins with a new look at the node. The fourth
//! and fifth question of a founding name the realm, so they can only be asked
//! once the second has its answer, and there is more than one round.
//!
//! **What is half written is no answer.** The other machine clears the header
//! first and writes it last, and `aspis_ceremony::disk` checks the octets
//! against it.
//!
//! **Every wait has an end** ([`PATIENCE`], [`ROUNDS`]). When it is over, there
//! is no realm, and nothing was changed.
//!
//! **Each step of a run is done in frames below one**, and the stack there is
//! cleared after it ([`WIPED`]).

use aspis_ceremony::{
    disk::{self, Area},
    run::{End, Next, Run, Settings, Stop},
    world::{Clock as _, Drive as _, DriveError, SECOND, Time},
};
use aspis_crypto::stack;
use aspis_driver::Process;
use aspis_x509::EnterpriseNumber;

use crate::{link, node::Node};

/// What a build without an enterprise number says.
pub const NO_NUMBER: &str = "This build can't found a realm. Every realm's certificates have \
     fields under the enterprise number of whoever makes the system, and ASPIS has none of its \
     own yet. Nothing was changed.";

/// How many runs a boot has at most. Two are enough for a person who has every
/// answer ready.
const ROUNDS: u32 = 16;
/// How long the program waits for answers after it has asked.
const PATIENCE: u64 = 10 * 60 * SECOND;
/// How often it looks.
const LOOK: u64 = SECOND;
/// How long one look may take.
const CALL: u64 = 60 * SECOND;

/// How much of the stack is cleared after each step.
const WIPED: usize = 512 << 10;
/// How deep a step with a secret goes: the one that makes the keys, in a test
/// build (`measure`). Those with X-Wing and the first login's hash go 95,360.
/// The step after them hands in the first tree, 869,176 octets deep. It has no
/// secret any more, and what it leaves deeper than [`WIPED`] is public.
pub const DEEPEST: usize = 111_912;
const _: () = assert!(WIPED >= DEEPEST + DEEPEST / 4);

/// Which octets the answers' sectors had.
type Seen = Option<[u8; 32]>;

/// Founds a realm, if a person answers.
pub fn found(p: &mut Process<'_, '_>, number: EnterpriseNumber) {
    let mut node = Node::new(p);
    let mut round = 0;
    #[cfg(aspis_test_build)]
    let mut depth = crate::measure::Depth::new();
    let why = loop {
        let Some(seen) = digest(&mut node) else {
            break "The ceremony's disk can't be read. Nothing was changed.";
        };
        let end;
        (node, end) = run(node, number, || {
            #[cfg(aspis_test_build)]
            depth.look();
        });
        #[cfg(aspis_test_build)]
        depth.tell(&p.log());
        // A run that asks has changed nothing, and one that can't read the
        // answers neither: somebody may be writing them.
        let is_waiting = matches!(
            end,
            End::Open(_)
                | End::Stopped {
                    why: Stop::Answers(_),
                    ..
                }
        );
        if !is_waiting {
            return;
        }
        round += 1;
        if round == ROUNDS {
            break "Too many rounds of questions. There is no realm, and nothing was changed.";
        }
        if !answered(&mut node, seen) {
            break "Nobody answered. There is no realm, and nothing was changed.";
        }
    };
    crate::log::line(&p.log(), why);
}

/// One run, from its look at the node to its end. `after` is called after each
/// step, before the stack is cleared.
fn run(node: Node<'_>, number: EnterpriseNumber, mut after: impl FnMut()) -> (Node<'_>, End) {
    let mut run = Run::new(node, Settings::new(number));
    loop {
        let next = stack::wiped::<WIPED, _>(|| {
            let next = run.step();
            after();
            next
        });
        if let Next::Over(end) = next {
            return (run.into_world(), end);
        }
    }
}

/// Waits until the answers' sectors have other octets than those seen, and
/// hold whole answers. False if that takes too long.
fn answered(node: &mut Node<'_>, seen: Seen) -> bool {
    let end = node.now().after(PATIENCE);
    while node.now() < end {
        node.rest(LOOK);
        if digest(node).is_some_and(|now| now != seen) && is_whole(node) {
            return true;
        }
    }
    false
}

fn digest(node: &mut Node<'_>) -> Option<Seen> {
    disk::digest(&mut Sectors::of(node), Area::Answers).ok()
}

fn is_whole(node: &mut Node<'_>) -> bool {
    matches!(
        disk::read(&mut Sectors::of(node), Area::Answers),
        Ok(Some(_))
    )
}

/// The second disk, for one look.
struct Sectors<'n, 'p> {
    node: &'n mut Node<'p>,
    until: Time,
}

impl<'n, 'p> Sectors<'n, 'p> {
    fn of(node: &'n mut Node<'p>) -> Self {
        let until = node.now().after(CALL);
        Sectors { node, until }
    }
}

impl disk::Disk for Sectors<'_, '_> {
    type Error = DriveError;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), DriveError> {
        self.node.read_sectors(first, to, self.until)
    }

    /// Looking at the answers writes nothing.
    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), DriveError> {
        Err(DriveError)
    }
}

impl Node<'_> {
    /// Waits for so many nanoseconds.
    fn rest(&mut self, nanos: u64) {
        let until = self.now().after(nanos);
        link::sleep(self.caller(), until);
    }
}
