// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.

// Each test binary uses a part of it.
#![allow(dead_code)]

pub mod keys;
#[path = "../../../storage/tests/common/site.rs"]
pub mod site;
pub mod store;
