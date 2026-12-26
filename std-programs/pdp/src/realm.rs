// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build knows of the realm that `programs/test-tree` makes: the
//! enterprise number of its certificates, and the roles of the clients that the
//! boot tests have. Of these roles only the node manager's and the name
//! service's ship.

use aspis_object_id::well_known;
use aspis_policy::roles::{Managed, NAME_SERVICE, NODE_MANAGER, Role, Roles};
use aspis_test_tree::{largest, who};
use aspis_x509::EnterpriseNumber;

/// In every program that has this realm. `check-production` refuses an image
/// that holds it.
static MARKER: [u8; 20] = *b"ASPIS-PDP-TEST-REALM";

const ITEMS: &[Managed<'static>] = &[
    Managed {
        name: who::ITEM,
        id: Some(who::ITEM_TYPE),
    },
    Managed {
        name: largest::THING,
        id: Some(who::THING_TYPE),
    },
];

/// The things of a manager that checks tokens, and what they are in.
const BOXES: &[Managed<'static>] = &[
    Managed {
        name: who::ITEM,
        id: Some(who::ITEM_TYPE),
    },
    Managed {
        name: who::CASE,
        id: Some(who::CASE_TYPE),
    },
];

/// The node manager's, as its row has it that ships.
const NODES: &[Managed<'static>] = &[Managed {
    name: "aspis.node",
    id: Some(well_known::node_type()),
}];

/// The name service's, the same way.
const DIRECTORIES: &[Managed<'static>] = &[Managed {
    name: "aspis.directory",
    id: Some(well_known::directory_type()),
}];

static ROLES: [Role<'static>; 5] = [
    Role {
        number: NAME_SERVICE,
        types: DIRECTORIES,
        may_search: false,
        may_place: true,
    },
    Role {
        number: NODE_MANAGER,
        types: NODES,
        may_search: false,
        may_place: false,
    },
    Role {
        number: who::MAY_SEARCH,
        types: ITEMS,
        may_search: true,
        may_place: true,
    },
    Role {
        number: who::MAY_NOT_SEARCH,
        types: ITEMS,
        may_search: false,
        may_place: false,
    },
    Role {
        number: who::MAY_PLACE,
        types: BOXES,
        may_search: false,
        may_place: true,
    },
];

pub fn roles() -> Roles<'static> {
    core::hint::black_box(&MARKER);
    Roles::new(&ROLES).expect("the roles")
}

pub fn number() -> Option<EnterpriseNumber> {
    Some(EnterpriseNumber::example())
}
