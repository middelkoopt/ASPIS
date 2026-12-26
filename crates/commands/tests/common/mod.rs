// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.

#[allow(dead_code, reason = "a test of names uses more of it")]
#[path = "../../../names/tests/common/place.rs"]
pub mod place;
pub mod stand_in;
#[allow(dead_code, reason = "each test uses a part")]
pub mod town;
