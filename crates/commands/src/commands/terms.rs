// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interfaces' own words for their values, which a table shows. A test holds
//! them to what the bindings write. A value that an interface got later is shown
//! by its number.

use alloc::string::String;

use aspis_object_id::{Class, ObjectId, well_known};
use aspis_words::{NoMemory, pipe::Field};
use idl_rt::wire::Id;

use crate::text::add;

/// The words of an enumeration, each with its value.
pub type Terms = &'static [(u8, &'static str)];

pub const MEMBER_KIND: Terms = &[
    (1, "object"),
    (2, "collection"),
    (3, "symbolic_link"),
    (4, "variant_link"),
];
pub const SERVER_STATE: Terms = &[
    (1, "not_started"),
    (2, "waiting"),
    (3, "starting"),
    (4, "running"),
    (5, "ending"),
    (6, "ended"),
    (7, "failed"),
];
pub const SERVER_KIND: Terms = &[(1, "server"), (2, "program")];
pub const ADDRESS_STATE: Terms = &[
    (1, "tentative"),
    (2, "preferred"),
    (3, "deprecated"),
    (4, "failed"),
];
pub const LEVEL: Terms = &[
    (5, "debug"),
    (9, "info"),
    (10, "notice"),
    (13, "warning"),
    (17, "error"),
    (21, "panic"),
];
pub const ACCOUNT_STATE: Terms = &[(1, "active"), (2, "suspended"), (3, "waiting")];

/// All of them, by what they are called where they are declared.
pub const ALL: &[(&str, Terms)] = &[
    ("aspis.collection/1.member_kind", MEMBER_KIND),
    ("aspis.status/1.server_state", SERVER_STATE),
    ("aspis.status/1.server_kind", SERVER_KIND),
    ("aspis.net.udp/1.address_state", ADDRESS_STATE),
    ("aspis.log/1.level", LEVEL),
    ("aspis.people/1.account_state", ACCOUNT_STATE),
];

/// The word for a value, or its number.
pub fn field(terms: Terms, value: u8) -> Field<'static> {
    let mut all = terms.iter();
    match all.find(|(of, _)| *of == value) {
        Some((_, word)) => Field::Word(word),
        None => Field::Number(value.into()),
    }
}

/// The value of a word.
pub fn value(terms: Terms, word: &str) -> Option<u8> {
    let mut all = terms.iter();
    all.find(|(_, of)| *of == word).map(|(value, _)| *value)
}

/// The types that this ASPIS has for objects with a manager of their own, each
/// by the name of the interface that comes with it.
const TYPES: &[(u16, &str)] = &[
    (well_known::DIRECTORY_TYPE, "aspis.directory"),
    (well_known::POLICY_TYPE, "aspis.policy"),
    (well_known::CA_TYPE, "aspis.ca"),
    (well_known::REGISTRY_TYPE, "aspis.registry"),
];

/// An object's type by its name, or by its ID.
pub fn type_of(id: Id) -> Field<'static> {
    let mut all = TYPES.iter();
    let is = |n: u16| well_known::reserved(n).is_some_and(|of| of.octets() == id);
    match all.find(|(n, _)| is(*n)) {
        Some((_, name)) => Field::Word(name),
        None => Field::Id(ObjectId::from_octets(id)),
    }
}

/// Adds an interface with its version, by its name or by its ID.
pub fn interface(to: &mut String, id: Id, major: u16, minor: u16) -> Result<(), NoMemory> {
    let id = ObjectId::from_octets(id);
    let is_known = id.is_well_known()
        && id.authority() == well_known::RESERVED_AUTHORITY
        && id.class() == Class::INTERFACE;
    let number = u16::try_from(id.sequence()).ok().filter(|_| is_known);
    match number.and_then(well_known::name_of) {
        Some(name) => add(to, format_args!("{name}/{major}.{minor}")),
        None => add(to, format_args!("{id}/{major}.{minor}")),
    }
}
