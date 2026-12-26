// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm of the boot test of a manager's check (`aspis-enforce`, C39a). It
//! has a key for tokens ([`tokens`](crate::tokens)), and people with a program
//! who may look at a thing by a right on a box two levels above it.
//!
//! | Epoch | What it changes |
//! |---|---|
//! | 1, [`BEGUN`] | The realm begins. Ann and Bob each have a right on [`FAR`] |
//! | [`NEWCOMER`] | Somebody whom no session is about |
//! | [`JOINED`] | Bob is in a group, which gives him nothing |
//! | [`ENDED`] | Ann's right is gone |
//! | [`RULED`] | One more policy, which forbids nothing |

use alloc::{string::String, vec, vec::Vec};

use aspis_object_id::ObjectId;
use aspis_policy::shipped::TOKEN_CEILING;
use aspis_tree::{
    Key,
    key::TokenSlot,
    record::{Entry, TokenKey},
};
use idl_rt::view::{Bytes, Unknown};

use crate::{
    papers::{DOMAIN, Failed, Keys},
    realm::{
        Change, Epoch, FRAGMENTS, follow, fragment, grant, grant_path, group, head, policy,
        principal, realm, record, template,
    },
    tokens::{Signer, discoverable},
    who::{ANN, BOB, CASE_TYPE, READ, READERS, STAFF, object, person},
};

pub const BEGUN: u64 = 1;
pub const NEWCOMER: u64 = 2;
pub const JOINED: u64 = 3;
pub const ENDED: u64 = 4;
/// It is the last.
pub const RULED: u64 = 5;

/// The program that both use.
pub const PROGRAM: ObjectId = person(50);

/// What the sessions are about. It is in [`NEAR`], and that in [`FAR`]. No
/// record names the first two: the manager and the name service say so. (The
/// decision point of the tests has objects with low numbers in its table as it
/// starts: `largest::folder`.)
pub const THING: ObjectId = object(110);
pub const NEAR: ObjectId = object(111);
pub const FAR: ObjectId = object(112);

/// Whoever has it may be told of what is in the box, however deep, and may
/// read it.
pub fn below() -> String {
    alloc::format!(
        "permit (principal in ?principal, action in \
         [aspis::Action::\"{DISCOVER}\", aspis::Action::\"{READ}\"], resource in ?resource);"
    )
}
/// The action by which somebody is told of an object.
pub const DISCOVER: &str = "aspis.catalog/1/discover";

fn token_key() -> Result<Change, Failed> {
    let signer = Signer::committed(DOMAIN).ok_or(Failed("the keys"))?;
    let key = signer.provider_key();
    let slot = TokenSlot::new(1).ok_or(Failed("a key's slot"))?;
    let entry = Entry::TokenKey(TokenKey {
        slot: 1,
        key: Bytes::from(&key[..]),
        unknown_: Unknown::default(),
    });
    record(Key::TokenKey(slot).path(), &entry)
}

fn changes(epoch: u64) -> Result<Vec<Change>, Failed> {
    Ok(match epoch {
        BEGUN => {
            let (at, right, hash) = template(&[DISCOVER, READ], &below())?;
            let mut all = vec![
                realm()?,
                token_key()?,
                principal(ANN, &[])?,
                principal(BOB, &[])?,
                principal(PROGRAM, &[])?,
                group(READERS, "readers", &[])?,
                group(STAFF, "staff", &[])?,
                policy(TOKEN_CEILING.name, &TOKEN_CEILING.text(&STAFF))?,
                (at, Some(right)),
                head(FAR, CASE_TYPE)?,
                grant(FAR, 1, ANN, &hash)?,
                grant(FAR, 2, BOB, &hash)?,
            ];
            for (n, text) in FRAGMENTS.into_iter().enumerate() {
                all.push(fragment(n, &discoverable(text))?);
            }
            all
        }
        NEWCOMER => vec![principal(person(9), &[])?],
        JOINED => vec![principal(BOB, &[READERS])?],
        ENDED => vec![(grant_path(FAR, 1)?, None)],
        RULED => vec![policy(
            "nothing",
            "forbid (principal, action, resource) when { false };",
        )?],
        _ => return Err(Failed("an epoch")),
    })
}

/// Every epoch, from 1 on.
pub fn epochs(keys: &Keys) -> Result<Vec<Epoch>, Failed> {
    follow(keys, RULED, changes)
}
