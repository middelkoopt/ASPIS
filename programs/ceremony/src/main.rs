// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm ceremony's program (ADR 0029; C36): it founds a realm on the node
//! that it runs on. What a run does is `crates/ceremony`'s, which is tested on
//! the host over a modeled node. Here are the real servers ([`node`]), the wait
//! for a person's answers ([`rounds`]), the memory and the log.
//!
//! **The boot manifest that starts it is no everyday one.** The program is in
//! the image with which `cargo xtask found` founds a realm, and in no other.
//! Its grants are the ceremony's alone: the root key, the keys of the realm's
//! certificate authorities (CAs), the first tree, and the provider's first
//! object. It serves nobody. It runs to its end, once in a boot.
//!
//! **Secrets.** The recovery key and the first administrator's code are in this
//! process from the moment that they are made until they are encrypted to the
//! person's key, and the code until its hash is stored:
//!
//! - the heap clears every block that is freed;
//! - the stack is cleared after each step of a run ([`rounds`]);
//! - the messages with the recovery key are cleared after the call
//!   ([`node`]);
//! - no line of the log, no driver and no disk has either in the open.
//!
//! When the process ends the kernel clears its memory, and its entry is
//! `never_debug`.
//!
//! **ASPIS has no enterprise number yet** (ADR 0083, rule 9), without which no
//! realm can be founded. So a production build says that, and ends. A build for
//! tests has the number for documentation, and the realm is a test realm for
//! good.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's programs.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod link;
mod log;
#[cfg(aspis_test_build)]
mod measure;
mod node;
mod rounds;

use aspis_driver::with;
use aspis_rt::heap::{Arenas, ThreadPointer};
use aspis_rt::start::Start;
use aspis_x509::EnterpriseNumber;

/// Its entry's name, which its lines begin with.
const NAME: &str = "founding";

/// The heap. Half of what it takes is for the first tree while it is written.
const HEAP_OCTETS: usize = 1_536 << 10;

type Arena = Arenas<ThreadPointer, HEAP_OCTETS, 0>;

#[cfg(not(aspis_test_build))]
#[global_allocator]
static HEAP: aspis_rt::heap::Clearing<Arena> = aspis_rt::heap::Clearing::new(Arenas::new());

/// A test build counts what the heap has.
#[cfg(aspis_test_build)]
#[global_allocator]
static HEAP: aspis_rt::heap::Clearing<aspis_rt::heap::Counted<Arena>> =
    aspis_rt::heap::Clearing::new(aspis_rt::heap::Counted::new(Arenas::new()));

/// The number under which the realm's certificates have their own fields, if
/// this build has one (module docs).
fn number() -> Option<EnterpriseNumber> {
    #[cfg(feature = "example-number")]
    return Some(EnterpriseNumber::example());
    #[cfg(not(feature = "example-number"))]
    None
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, NAME, |p| {
        p.ready();
        match number() {
            Some(number) => rounds::found(p, number),
            None => log::line(&p.log(), rounds::NO_NUMBER),
        }
        0
    })
}

aspis_rt::entry!(main);
