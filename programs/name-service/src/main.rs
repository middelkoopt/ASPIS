// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service (ADR 0078): the node's directories, as
//! `aspis.directory/1` and `aspis.collection/1` serve them.
//!
//! It has one thread, and once it is ready it calls nobody but the servers of
//! stored directories. What it does is `aspis-names`', tested on the host. This
//! program gives that a process:
//!
//! 1. The tree is in a static that takes no room in the file. It starts at the
//!    node's virtual count, so every position is above those of the last run.
//! 2. All the readiness eventcounts of watched directories are made now, and
//!    never deleted: a process's untyped memory doesn't come back.
//! 3. The root server gets its grant minter and a session to ask whether it
//!    still takes calls (ADR 0082, rule 7). Then it serves for good.
//!
//! **Nothing is stored in a production build** (ADR 0078, rule 11): every name
//! is gone with the process. A test build has the stored form too, in `kept`.
//!
//! **With the feature `people` it checks who asks,** and has a heap for it. That
//! is a program of its own to the boot test, `name-service-people`.
//!
//! **It logs its start and its end, and nothing that a client causes.** A
//! client could fill the log otherwise, and take the time of all the others.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

#[cfg(feature = "people")]
extern crate alloc;

#[cfg(all(feature = "people", not(aspis_test_build)))]
compile_error!("only a test build knows which node it is, and has its directories stored");

#[cfg(aspis_test_build)]
mod authority;
#[cfg(aspis_test_build)]
mod kept;
#[cfg(all(not(feature = "people"), aspis_test_build))]
mod meter;
#[cfg(all(feature = "people", aspis_test_build))]
mod people;

#[cfg(not(feature = "people"))]
mod volatile;

use aspis_driver::with;
use aspis_names::tree::Tree;
use aspis_rt::handoff::InPlace;
use aspis_rt::start::Start;

/// The endpoint that it serves on, by its name in the boot manifest.
const ENDPOINT: &str = "names";

/// It is most of what the main thread's stack would hold.
static TREE: InPlace<Tree> = InPlace::new(Tree::VACANT);

fn main(start: &mut Start<'_>) -> u64 {
    #[cfg(all(feature = "people", aspis_test_build))]
    with(start, "names", people::serve);
    #[cfg(not(feature = "people"))]
    with(start, "names", |p| {
        #[cfg(aspis_test_build)]
        if kept::is_given(p) {
            return kept::serve(p);
        }
        let why = volatile::serve(p);
        aspis_driver::say!(p, "the server stopped: {why:?}");
    });
    // It was to serve for good, or it ended itself.
    1
}

aspis_rt::entry!(main);
