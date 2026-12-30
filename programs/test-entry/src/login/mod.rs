// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What only the boot test `login` has (C38; ADR 0099, proposed): a program
//! that logs people in at the real provider, and what its realm needs besides
//! that of the boot test `chain`. No program holds a realm's ceremony in an image
//! yet, so the founder does here what that is to do.
//!
//! - [`founding`]: the provider's key, its first contents, and a few records.
//! - [`user`]: the program, and all that happens.
//! - [`pad`]: a session of `aspis.login/1`.
//! - [`people`]: what a person sees at `aspis.people/1`.
//! - [`secret`]: what people type.
//! - [`tokens`]: the tokens that it gives, with proofs by the program's key,
//!   which the key service has.
//!
//! **Every name, code and passphrase here is public,** and no image that ships
//! may have this program (`aspis_test_tree::MARKER`).

pub mod founding;
pub mod pad;
pub mod people;
pub mod secret;
pub mod tokens;
pub mod user;

extern crate alloc;

use aspis_ceremony::{code::Code, ids::Ids};
use aspis_object_id::{Class, ObjectId, Random};

use crate::{authz::founding::ids, chain::Cast};

/// The first administrator, whose name the test's genesis has.
pub const NAME: &str = "test-administrator";

/// Where the program's principal is among the realm's objects: right after
/// those that a founding makes, as the window manager's is to be. The
/// provider's row has the same place (`tools/boot-manifest/src/test_login.rs`).
const PLACE: u64 = 7;

/// The administrator's code.
pub fn code() -> Code {
    match secret::CODE.with(|text| Code::read(text.as_bytes())) {
        Some(code) => code,
        None => panic!("no code"),
    }
}

/// The IDs of the realm that `founder` makes on this node.
pub fn of(realm: &ObjectId) -> Ids {
    ids(realm.authority())
}

/// Who and what is in the realm. Ann is the administrator, the one person who
/// can log in.
pub fn cast(realm: &ObjectId, chains: Cast) -> Cast {
    let random = Random::from_octets([7; Random::LEN]);
    let sequence = realm.sequence() + PLACE;
    let version = ObjectId::VERSION_1;
    let program = ObjectId::from_parts(
        realm.authority(),
        sequence,
        version,
        Class::PRINCIPAL,
        random,
    );
    Cast {
        ann: of(realm).administrator,
        program,
        ..chains
    }
}
