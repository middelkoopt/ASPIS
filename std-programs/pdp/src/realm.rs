// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build knows of the realm that `programs/test-tree` makes: the
//! enterprise number of its certificates, and the roles of the clients that the
//! boot tests have, after those that ship. None of these roles ships.

use std::sync::LazyLock;

use aspis_policy::roles::{Managed, Role, Roles, SHIPPED};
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

static TESTS: [Role<'static>; 3] = [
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

/// All of them. The realm's own services have theirs in these boots too.
static ROLES: LazyLock<Vec<Role<'static>>> = LazyLock::new(|| {
    let ships = SHIPPED.rows().iter().copied();
    ships.chain(TESTS).collect()
});

pub fn roles() -> Roles<'static> {
    core::hint::black_box(&MARKER);
    Roles::new(&ROLES).expect("the roles")
}

pub fn number() -> Option<EnterpriseNumber> {
    Some(EnterpriseNumber::example())
}
