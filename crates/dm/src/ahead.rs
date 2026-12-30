// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sessions that dm binds as soon as the windows open, before a shell asks
//! for them ([`Errands::expect`]). A bind takes up to a second, nearly all of it
//! for a signature, and with these a person's first commands don't wait for it.
//!
//! They are what `ld`, `pst` and `netstat` ask for, exactly: a session with other
//! groups would be another one. A test in `crates/shell` compares them with what
//! the commands ask.

use aspis_interfaces::aspis::{directory::v1 as directory, node::v1 as node};
use idl_rt::meta::InterfaceMeta;

#[cfg(doc)]
use crate::errands::Errands;
use crate::errands::{Groups, Wanted};

const ALL: [(&InterfaceMeta, &[&str]); 4] = [
    (&directory::META, &["lookup", "list"]),
    (&node::META, &["servers"]),
    // Since when a server runs.
    (&node::META, &["time"]),
    (&node::META, &["network"]),
];

/// Each of them, in the order in which they are bound.
pub fn all() -> impl Iterator<Item = Wanted> {
    ALL.into_iter().map(|(interface, groups)| Wanted {
        object: None,
        interface: interface.id,
        major: interface.major,
        minimum_minor: 0,
        groups: Groups::new(groups.iter().copied()),
    })
}
