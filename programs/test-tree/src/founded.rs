// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm of the boot tests in which people use what a node has (C39a):
//! **its first tree is the one that the ceremony writes,** by the ceremony's
//! own code (`aspis_ceremony::genesis::build`), and nothing is added to that.
//! So a person may do there what the policies that ship say, and no more.
//!
//! | Epoch | What it changes |
//! |---|---|
//! | 1, [`BEGUN`] | The ceremony's tree, with [`ADMINISTRATOR`] in [`ADMINISTRATORS`] and the key for the realm's tokens |
//! | 2, [`PEOPLED`] | What the realm's provider does: [`GUEST`], who is in no group, and [`SHELL`], the program that both use |
//! | 3, [`DISMISSED`] | [`ADMINISTRATOR`] is in no group any more |
//!
//! **The certificates are the committed ones** of `crates/x509/tests/data`,
//! which are about other objects than this realm's. The tree has their hashes
//! and their dates alone, and nothing here asks for a certificate.
//!
//! **The node that founded it isn't the one that a boot test runs on,** which
//! has the authority of the test builds' storage server. The policies on nodes are
//! about every one of the realm. **The one on directories names the founder's
//! root directory,** so the boot test of the name service has the founder's
//! authority ([`founder`]).

use alloc::{vec, vec::Vec};

use aspis_ceremony::{
    genesis::{Material, build},
    ids::Ids,
};
use aspis_object_id::{ObjectId, authority, well_known};
use aspis_tree::Path;
use aspis_x509::{Certificate, Crl, RealmDomain, Request};

use crate::{
    papers::{DOMAIN, Failed, Keys, ROOT, key, need},
    realm::{Change, Epoch, follow, principal},
    tokens::Signer,
    who::{REALM, group, object, person},
};

pub const BEGUN: u64 = 1;
pub const PEOPLED: u64 = 2;
/// It is the last.
pub const DISMISSED: u64 = 3;

/// The first administrator, whom the ceremony makes.
pub const ADMINISTRATOR: ObjectId = person(1);
pub const ADMINISTRATORS: ObjectId = group(1);
/// Somebody without any right of their own.
pub const GUEST: ObjectId = person(2);
/// The program that both use.
pub const SHELL: ObjectId = person(50);
/// What their tokens let it do: all that the node manager and the name service
/// have, and to be told of an object ([`SCOPES`](crate::tokens::SCOPES)).
pub const SCOPES: [&str; 5] = [
    "aspis.catalog/1/discover",
    "aspis.node/1/*",
    "aspis.directory/1/*",
    "aspis.collection/1/*",
    "aspis.base/1/*",
];

const RPC_CA: &[u8] = include_bytes!("../../../crates/x509/tests/data/rpc-ca.cer");
const HTTPS_CA: &[u8] = include_bytes!("../../../crates/x509/tests/data/https-ca.cer");
const TREE: &[u8] = include_bytes!("../../../crates/x509/tests/data/tree.cer");
const FOUNDER: &[u8] = include_bytes!("../../../crates/x509/tests/data/genesis.cer");
const CRL: &[u8] = include_bytes!("../../../crates/x509/tests/data/root-empty.crl");
const RPC_REQUEST: &[u8] = include_bytes!("../../../crates/x509/tests/data/rpc-ca.csr");
const HTTPS_REQUEST: &[u8] = include_bytes!("../../../crates/x509/tests/data/https-ca.csr");

/// The length of an emergency key. Nobody has this one's secret.
const EMERGENCY: usize = 1_216;

/// The node that founded the realm, as the tree's rules have it: its key says
/// which one it is.
pub fn founder() -> Result<ObjectId, Failed> {
    let genesis_key = key("genesis").ok_or(Failed("a key"))?;
    let authority = authority::node(&genesis_key.verifying_key().to_bytes());
    well_known::node_object(authority).ok_or(Failed("the node"))
}

/// The ceremony's records.
fn founding() -> Result<Vec<Change>, Failed> {
    let certificate = |octets| need("a certificate", Certificate::decode(octets));
    let request = |octets| need("a request", Request::decode(octets));
    let genesis_key = key("genesis").ok_or(Failed("a key"))?;
    let ids = Ids {
        realm: REALM,
        rpc_ca: object(201),
        https_ca: object(202),
        administrator: ADMINISTRATOR,
        administrators: ADMINISTRATORS,
        service: person(51),
        registry: person(52),
        dm: person(53),
        node: founder()?,
    };
    let token_key = Signer::committed(DOMAIN)
        .ok_or(Failed("the keys"))?
        .provider_key();
    let material = Material {
        domain: &need("the domain", RealmDomain::parse(DOMAIN))?,
        ids: &ids,
        administrator_name: "administrator",
        genesis_key: genesis_key.verifying_key(),
        root: &certificate(ROOT)?,
        rpc_ca: &certificate(RPC_CA)?,
        https_ca: &certificate(HTTPS_CA)?,
        tree: &certificate(TREE)?,
        node: &certificate(FOUNDER)?,
        crl: &need("a list", Crl::decode(CRL))?,
        rpc_request: &request(RPC_REQUEST)?,
        https_request: &request(HTTPS_REQUEST)?,
        token_key: &need("the key for tokens", token_key[..].try_into())?,
        emergency_key: &[0xe5; EMERGENCY],
    };
    let genesis = need("the first tree", build(&material))?;
    let mut rest = &genesis.records[..];
    let one = |put: &aspis_ceremony::genesis::Put| -> Result<(Path, Option<Vec<u8>>), Failed> {
        let length = put.length as usize;
        let (record, after) = rest.split_at_checked(length).ok_or(Failed("a record"))?;
        rest = after;
        Ok((put.path, Some(record.to_vec())))
    };
    genesis.changes.iter().map(one).collect()
}

fn changes(epoch: u64) -> Result<Vec<Change>, Failed> {
    Ok(match epoch {
        BEGUN => founding()?,
        PEOPLED => vec![principal(GUEST, &[])?, principal(SHELL, &[])?],
        DISMISSED => vec![principal(ADMINISTRATOR, &[])?],
        _ => return Err(Failed("an epoch")),
    })
}

/// Every epoch, from 1 on.
pub fn epochs(keys: &Keys) -> Result<Vec<Epoch>, Failed> {
    follow(keys, DISMISSED, changes)
}
