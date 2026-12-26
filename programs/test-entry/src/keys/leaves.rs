// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that has the service make a realm's root key, and then does nothing
//! more (C35). The script of the boot test `keys-root` stops it while it holds
//! the key, so it gets no chance to end its session. The key must go all the
//! same, and `roots` looks whether it does.

use aspis_crypto::hash::sha3_256;

use super::root_key::{RootKey, realm};
use super::{Changes, Room, hex, manager, until};
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut room = Room::new(p, 2);
    // Nothing in the boot waits for a key.
    p.ready();
    let mut manager = manager(p, &mut room);
    let changes = Changes::of(p.caller, &mut manager);
    let spare = changes.and_then(|c| until(&mut manager, &c, "a spare key", |s| s.spare));
    assert!(spare.is_some(), "the service ended");
    let mut root = RootKey::bind(p, &mut room);
    let is = match root.make(realm(1), 1) {
        Ok(is) => is,
        Err(e) => panic!("no root key: {e:?}"),
    };
    say!(p, "its root key is {}", hex(&sha3_256(&is.key)));
    say!(p, "has a root key, and keeps it");
    stay();
}
