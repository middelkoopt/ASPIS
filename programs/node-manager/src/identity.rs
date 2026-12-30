// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which node this is. **This is the only place that says where that comes
//! from.** A test build's environment says it, with [`TEST_NODE`], and otherwise
//! it has the storage server's test authority, as the time service has. A
//! production build has none yet: the key service knows it (ADR 0086), and its
//! client takes this place once the node manager is an entry of production's.

use aspis_driver::Process;
use aspis_object_id::{ObjectId, Uuid, well_known};

/// The storage server's own of test builds
/// (`aspis_storage::test_start::AUTHORITY`). A test of that crate compares
/// the two.
#[cfg(aspis_test_build)]
const NODE: Option<Uuid> = Some(Uuid::from_octets(*b"aspis-\x80t\x80est-aut"));
#[cfg(not(aspis_test_build))]
const NODE: Option<Uuid> = None;

/// The variable with another authority, a UUID in its text form: in a table
/// whose name service has the directories of the realm's founder, the node
/// manager has to be the founder's too. **A production build doesn't read it.**
#[cfg(aspis_test_build)]
const TEST_NODE: &str = "test-node";

/// The object that this node is.
pub fn node(p: &Process<'_, '_>) -> Option<ObjectId> {
    well_known::node_object(said(p).or(NODE)?)
}

/// What the environment says. A mistake there ends the program: with the
/// fallback the boot would go on, and every bind would be refused.
#[cfg(aspis_test_build)]
fn said(p: &Process<'_, '_>) -> Option<Uuid> {
    let text = p.text(TEST_NODE);
    (!text.is_empty()).then(|| match text.parse::<Uuid>() {
        Ok(node) if node.is_v8() => node,
        _ => panic!("test-node is no authority"),
    })
}

#[cfg(not(aspis_test_build))]
const fn said(_: &Process<'_, '_>) -> Option<Uuid> {
    None
}
