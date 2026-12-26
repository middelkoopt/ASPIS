// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which node this is. **This is the only place that says where that comes
//! from.** A test build has the storage server's test authority, as the time
//! service has. A production build has none yet: the key service knows it (ADR
//! 0086), and its client takes this place once the node manager is an entry of
//! production's.

use aspis_object_id::{ObjectId, Uuid, well_known};

/// The storage server's own of test builds
/// (`aspis_storage::test_start::AUTHORITY`). A test of that crate compares
/// the two.
#[cfg(aspis_test_build)]
const NODE: Option<Uuid> = Some(Uuid::from_octets(*b"aspis-\x80t\x80est-aut"));
#[cfg(not(aspis_test_build))]
const NODE: Option<Uuid> = None;

/// The object that this node is.
pub fn node() -> Option<ObjectId> {
    well_known::node_object(NODE?)
}
