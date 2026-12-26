// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's certificates. The root's and the CAs' are the committed ones of
//! aspis-x509's tests, and so is a peer's, whose status the test asks for.
//! **The tree's certificate and the revocation list are signed here,** by the
//! committed test root, since the key service makes the tree's key in this very
//! boot. `programs/test-tree/src/papers.rs` does the same for its realm.

use super::alloc::{format, vec::Vec};

use aspis_crypto::{
    composite::{CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN, RANDOMNESS_LEN},
    hash::sha3_256,
};
use aspis_x509::{
    CaName, Certificate, Crl, EnterpriseNumber, RealmDomain, Request, Role, Serial, TrustAnchor,
    UnixTime, Validity,
    crl::CrlSpec,
    issue::{Signable, TreeSpec, Unsigned},
    path::{NeedsTree, Purpose, validate},
    time::life::DAY,
};

macro_rules! committed {
    ($name:literal) => {
        include_bytes!(concat!("../../../../crates/x509/tests/data/", $name))
    };
}

/// The realm's name in the committed certificates.
pub const DOMAIN: &str = "realm.test";
/// The root's certificate, which holds until 2046.
pub const ROOT: &[u8] = committed!("root.cer");
/// 2027-02-01, on which the committed certificates are good. A node whose
/// build is later takes that date.
pub const EARLIEST: i64 = 1_801_440_000;
/// How long the two papers hold. No boot test takes a day.
const DAYS: i64 = 90;

/// Every key of aspis-x509's tests, and what each is for.
const KEYS: &str = include_str!("../../../../crates/x509/tests/data/keys.json");

/// What `made` has, or an end of the test that says which step failed.
pub fn need<T, E: core::fmt::Debug>(step: &str, made: Result<T, E>) -> T {
    match made {
        Ok(made) => made,
        Err(e) => panic!("{step}: {e:?}"),
    }
}

/// The octets of a key of this name: its private or its public half.
fn field(name: &str, half: &str) -> Vec<u8> {
    let of_key = KEYS.split_once(&format!("\"name\": \"{name}\""));
    let value = of_key.and_then(|(_, rest)| rest.split_once(&format!("\"{half}\": \"")));
    let Some(hex) = value.and_then(|(_, rest)| rest.split('"').next()) else {
        panic!("no test key {name}");
    };
    let digit = |octet: &u8| char::from(*octet).to_digit(16).unwrap_or(0) as u8;
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let octets = pairs
        .iter()
        .map(|[high, low]| digit(high) * 16 + digit(low));
    octets.collect()
}

/// The public half of the test key of this name.
pub fn public(name: &str) -> CompositeVerifyingKey {
    need(
        name,
        CompositeVerifyingKey::from_bytes(&field(name, "public")),
    )
}

fn root_key() -> CompositeSigningKey {
    let private: Result<[u8; PRIVATE_KEY_LEN], _> = field("root", "private").try_into();
    let private = need("the root's key", private);
    need(
        "the root's key",
        CompositeSigningKey::from_bytes(&private, &public("root")),
    )
}

fn sign<T: Signable>(what: &str, unsigned: &Unsigned<T>, by: &CompositeSigningKey) -> T {
    let random = [7; RANDOMNESS_LEN];
    let signature = need(what, by.sign_prehashed(&unsigned.prehash(), b"", &random));
    need(what, unsigned.finish(&signature))
}

/// The realm's papers but for the founding node's certificate.
pub struct Papers {
    pub domain: RealmDomain,
    pub root: Certificate,
    pub rpc_ca: Certificate,
    pub https_ca: Certificate,
    pub rpc_request: Request,
    pub https_request: Request,
    pub tree: Certificate,
    pub crl: Crl,
}

impl Papers {
    /// Signs the certificate of the tree's key and an empty list, on this day:
    /// the first of either, or those of this number.
    pub fn signed(tree: &CompositeVerifyingKey, now: i64, number: u32) -> Self {
        let certificate = |of: &[u8]| need("a certificate", Certificate::decode(of));
        let request = |of: &[u8]| need("a request", Request::decode(of));
        let domain = need("the domain", RealmDomain::parse(DOMAIN));
        let root = certificate(ROOT);
        let anchor = need("the anchor", TrustAnchor::from_root(&root, &domain));
        let date = need("the date", UnixTime::new(now));
        let validity = need("the validity", Validity::issued(date, DAYS * DAY));
        let by = root_key();

        let spec = TreeSpec {
            anchor: &anchor,
            name: &need("the name", CaName::new(domain.clone(), Role::Tree, number)),
            key: tree,
            number: EnterpriseNumber::example(),
            validity,
        };
        let random = sha3_256(&tree.to_bytes());
        let Some((random, _)) = random.split_first_chunk() else {
            panic!("no random number");
        };
        let serial = need("the serial number", Serial::from_random(random));
        let unsigned = need("the tree's certificate", spec.unsigned(serial));
        let tree = sign("the tree's certificate", &unsigned, &by);
        Self {
            rpc_ca: certificate(committed!("rpc-ca.cer")),
            https_ca: certificate(committed!("https-ca.cer")),
            rpc_request: request(committed!("rpc-ca.csr")),
            https_request: request(committed!("https-ca.csr")),
            crl: list(now, number.into()),
            domain,
            root,
            tree,
        }
    }
}

/// Signs an empty revocation list with this number, on this day.
pub fn list(now: i64, number: u64) -> Crl {
    let domain = need("the domain", RealmDomain::parse(DOMAIN));
    let root = need("the root's certificate", Certificate::decode(ROOT));
    let date = need("the date", UnixTime::new(now));
    let spec = CrlSpec {
        anchor: &need("the anchor", TrustAnchor::from_root(&root, &domain)),
        number,
        updates: need("the validity", Validity::issued(date, DAYS * DAY)),
        revocations: &[],
    };
    let unsigned = need("the revocation list", spec.unsigned());
    sign("the revocation list", &unsigned, &root_key())
}

/// Another node of the realm, whose genesis key is the test key `genesis`: its
/// certificate, which the CA for calls between nodes signed, and what the
/// certificates leave open. A program that is called by that node asks the tree
/// for it.
pub struct Peer {
    pub certificate: Certificate,
    pub path: NeedsTree,
}

impl Peer {
    pub fn new(papers: &Papers) -> Self {
        let leaf = Certificate::decode(committed!("node.cer"));
        let certificate = need("the peer's certificate", leaf);
        let anchor = TrustAnchor::from_root(&papers.root, &papers.domain);
        let anchor = need("the anchor", anchor);
        // On its first day. It ends long before the CA's.
        let on = certificate.validity().not_before();
        let cas = [papers.rpc_ca.as_der()];
        let path = validate(
            &certificate,
            &cas,
            &anchor,
            &papers.domain,
            Purpose::RpcNode,
            on,
        );
        let path = need("the peer's path", path);
        Self { certificate, path }
    }
}
