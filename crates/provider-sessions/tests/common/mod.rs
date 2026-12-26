// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: every server that the provider asks, each on the same
//! fake kernel, and the provider's process ([`town`]).

// Each test binary uses a part of it.
#![allow(dead_code)]

#[path = "../../../authz/tests/common/mod.rs"]
pub mod authz_model;
pub mod clock;
pub mod desk;
#[path = "../../../random/tests/common/mod.rs"]
pub mod entropy;
pub mod keys;
// It and `outside` each have aspis-crypto's test reader.
#[allow(clippy::duplicate_mod)]
#[path = "../../../enforce/tests/common/mod.rs"]
pub mod manager;
/// The realm of the provider's own tests.
#[allow(clippy::duplicate_mod)]
#[path = "../../../provider/tests/world/outside.rs"]
pub mod outside;
pub mod pdp;
pub mod serving;
#[path = "../../../storage/tests/common/site.rs"]
pub mod site;
pub mod stage;
pub mod store;
pub mod town;
pub mod wrong;
