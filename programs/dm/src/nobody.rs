// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who is at the screen in a build that knows no way to log in yet: nobody. The
//! screen says so, no window opens, and no manager is asked for anything.
//!
//! **The login takes this module's place** (L9 of C46), with the names that
//! `test_person.rs` has too.

use aspis_dm::dm::Dm;
use aspis_dm::screen::Display;
use aspis_driver::Log;
use aspis_object_id::ObjectId;
use aspis_session::Prover;

pub fn begins(_: &Log) {}

#[inline(never)]
pub fn dm(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Dm {
    Dm::closed(display, screen, console)
}

pub struct Person;

impl Person {
    pub const fn new(_: u64) -> Person {
        Person
    }

    pub const fn object(&self, _: &[u8; 32]) -> Option<[u8; ObjectId::LEN]> {
        None
    }

    pub fn shows(&mut self, _: i64) -> Option<&mut dyn Prover> {
        None
    }
}
