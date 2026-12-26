// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm of the service's own tests: their papers and their records.
#![allow(dead_code)] // These tests use a part of them.

pub mod model {
    pub use authz_replay::world::KEYS;
}
#[path = "../../../../crates/authz/tests/common/papers.rs"]
pub mod papers;
#[path = "../../../../crates/authz/tests/common/records.rs"]
pub mod records;
