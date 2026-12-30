// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm that is changed again and again, for a loss of power at any of the
//! disk's writes (the boot test's run `authz-power`). After each answer it
//! says which body the epoch has. `tools/authz-replay` cuts the power at every
//! write of the whole run, starts the service's own library on what is left,
//! and holds that to these lines.
//!
//! The changes are of every kind that makes a commit of its own: persons,
//! grants, the revocation of a grant, after which the service clears away what
//! was beneath and writes that into its log, and one newer revocation list.

use super::alloc::vec;

use aspis_interfaces::aspis::authz::v1::{errors::Error, methods::set_crl};
use idl_rt::view::Bytes;

use super::{
    Client, LOOK_MS, LOOKS, SET, again, client, opts, papers,
    reads::Copy,
    realm::{object, person},
    sets::{self, submit},
    u,
};
use crate::{Process, randomness, sleep_ms, stay};

/// How often it does all of them.
const ROUNDS: u64 = 6;
/// The round after which the new revocation list comes.
const LIST: u64 = 3;
/// The longest request with that list.
const PAPER: usize = 16_384;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.ready();
    let again::New { ids, today, .. } = again::found(p);
    let (mut registry, mut policy) = (client(p, "registry"), client(p, "policy"));
    let mut copy = Copy::new(p, ids.realm);
    let mut epoch = 1;
    say!(p, "the realm's ID is {}", again::hex(ids.realm.as_octets()));
    told(p, &mut copy, epoch);
    for round in 0..ROUNDS {
        let new = [1, 2].map(|n| sets::principal(&person(&ids.realm, 10 * round + n), None));
        epoch += 1;
        assert_eq!(submit::<SET>(&mut registry, new.into(), None), Ok(epoch));
        told(p, &mut copy, epoch);

        let (what, whom) = (object(&ids.realm, 100 + round), person(&ids.realm, 1));
        epoch += 1;
        let mut shared = sets::shared(&what, &ids.administrator, &whom, epoch);
        if round > 0 {
            // The template is there already.
            shared.remove(0);
        }
        assert_eq!(submit::<SET>(&mut policy, shared, Some(epoch)), Ok(epoch));
        told(p, &mut copy, epoch);

        if round == LIST {
            epoch += 1;
            newer_list(p, today, epoch);
            told(p, &mut copy, epoch);
        }
        epoch += 1;
        let (_, unshare) = sets::unshare(&what);
        assert_eq!(submit(&mut policy, vec![unshare], None), Ok(epoch));
        told(p, &mut copy, epoch);
    }
    say!(p, "epoch {epoch} is the last");
    stay()
}

/// What `tools/authz-replay` reads.
fn told(p: &Process<'_, '_>, copy: &mut Copy<'_>, epoch: u64) {
    let is = again::Known::newest(copy);
    assert_eq!(is.epoch, epoch);
    say!(p, "epoch {epoch} has the body {}", again::hex(&is.hash));
}

/// The realm's root signs a list with the next number.
#[inline(never)]
fn newer_list(p: &mut Process<'_, '_>, today: i64, epoch: u64) {
    let list = papers::list(today, 2);
    let mut ceremony: Client<'_, PAPER> = client(p, "ceremony");
    let mut options = opts();
    for _ in 0..LOOKS {
        let req = set_crl::Request {
            crl: Bytes::from(list.as_der()),
            unknown_: u(),
        };
        let e = match ceremony.set_crl(&options, req) {
            Ok(r) => {
                assert_eq!(r.epoch, epoch);
                return;
            }
            Err(e) => e,
        };
        match e.app() {
            None => options = randomness::again(&e),
            Some(Error::NotNow(_)) => {
                sleep_ms(LOOK_MS);
                options = opts();
            }
            _ => panic!("no new list: {e:?}"),
        }
    }
    panic!("the service takes no new list");
}
