// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the founder of `login` does besides (`crate::authz::founder`). The
//! ceremony does the first two on a real node.
//!
//! - The key service makes the realm's key for tokens and the one for the
//!   sessions of the program that logs people in. The first goes into the tree.
//! - The provider's object gets its first contents: the administrator with
//!   their code.
//! - The realm gets the policies for its people that ship and that the first
//!   tree of this version doesn't have yet.
//! - Later it suspends the administrator, as a person with the provider's role
//!   could.

use super::alloc::{string::ToString, vec::Vec};

use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::keys::manage::v1::types::Purpose;
use aspis_object_id::{ObjectId, well_known};
use aspis_provider::rows::{OBJECT, first_contents};
use aspis_tree::{
    Key, hash,
    record::{self, Entry, PrincipalRecord, PrincipalState, StaticPolicy},
};
use idl_rt::view::Unknown;

use super::{code, of};
use crate::{
    PAGE, Process,
    authz::{
        founding::Keys,
        hex,
        papers::need,
        sets::{self, Change, encoded},
    },
    stored::Stored,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The secret of the row for all tries together. The ceremony draws it.
const PAD_KEY: [u8; 32] = [0x5e; 32];

/// The policies, by their names. The last is this test's: **the two that ship
/// let nobody find the realm's people,** and a bind asks for that first.
const POLICIES: [(&str, &str); 3] = [
    (
        "people-me",
        include_str!("../../../../crates/ceremony/policies/people-me.cedar"),
    ),
    (
        "administrators-people",
        include_str!("../../../../crates/ceremony/policies/administrators-people.cedar"),
    ),
    (
        "test-people-are-found",
        "permit (principal, action == aspis::Action::\"aspis.catalog/1/discover\", resource is \
         aspis::people) when { principal.kind == \"person\" };",
    ),
];

pub fn policies(realm: &ObjectId) -> impl Iterator<Item = Change> {
    let administrators = of(realm).administrators.to_string();
    POLICIES.into_iter().map(move |(name, text)| {
        let text = text.replace("{{administrators}}", &administrators);
        let record = encoded(&Entry::Policy(StaticPolicy {
            name: name.into(),
            text: text.as_str().into(),
            unknown_: u(),
        }));
        Change::Put(Key::policy(name).path(), record)
    })
}

/// Has the key service make both keys, and gives the record of the first.
pub fn token_key(p: &mut Process<'_, '_>) -> Change {
    let mut keys = Keys::new(p);
    keys.make(Purpose::SESSION);
    let token = keys.make(Purpose::TOKEN);
    let key = keys.public(Some(token)).to_bytes();
    // `login-memory` looks for its private half.
    say!(p, "the token key is {}", hex(&sha3_256(&key[..])));
    sets::token_key(&key[..])
}

/// Stores the provider's first contents. Nobody opens the object at the same
/// time: until it is there the provider finds none, and it is closed after.
pub fn store_first_contents(p: &mut Process<'_, '_>, realm: &ObjectId) {
    let pages = (OBJECT as u64).div_ceil(PAGE);
    let first = first_contents(&of(realm).administrator, &code(), None, &PAD_KEY);
    let (Some(first), Some(id)) = (first, well_known::provider_state(realm.authority())) else {
        panic!("no first contents");
    };
    let size = first.len() as u64;
    let mut stored = Stored::new(p, pages);
    let object = need("the provider's object", {
        stored.create(id.octets(), size, size)
    });
    assert!(stored.with(&object, pages, |window| window.write(0, &first)));
    stored.commit(&[object.id]);
    stored.close(object);
}

/// The administrator's record that says that they are suspended, in the place
/// of this one.
pub fn suspend(realm: &ObjectId, before: &[u8]) -> Vec<Change> {
    let Ok(Entry::Principal(is)) = record::decode(before) else {
        panic!("no record of a person");
    };
    let after = encoded(&Entry::Principal(PrincipalRecord {
        state: PrincipalState::SUSPENDED,
        ..is
    }));
    let path = Key::Principal(of(realm).administrator).path();
    [Change::Replace(path, after, hash::record(before).octets())].into()
}
