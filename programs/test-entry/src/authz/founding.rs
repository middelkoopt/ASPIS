// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm ceremony's part: the tree's key at the key service, the founding
//! node's certificate, and the genesis, which the ceremony's own library
//! writes. The program that founds a realm with a person before it isn't built
//! yet, and neither the root's key nor the CAs' are made here: the test realm
//! has the committed ones.

use super::alloc::{vec, vec::Vec};

use aspis_ceremony::{
    genesis::{self, Genesis, Material},
    ids::{IDS, Ids},
};
use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_interfaces::aspis::{
    authz::v1::{
        errors::Error,
        methods::found,
        types::{File, Phase, u1},
    },
    keys::manage::v1::{
        self as manage,
        errors::Error as Refused,
        methods as managing,
        types::{KeyState, Purpose, Which, u2},
    },
};
use aspis_object_id::{Counter, Uuid};
use aspis_rt::window::Copier;
use aspis_session::{Binder, Long, Rt, Session, Want};
use aspis_x509::Certificate;
use idl_rt::{
    view::{Bytes, Seq, Str},
    wire::Id,
};

use super::{
    ANSWER, LOOK_MS, LOOKS, PAGE, client, opts,
    papers::{DOMAIN, Papers, need},
    sets::Change,
    u, until,
};
use crate::{Process, limit, randomness::again, sleep_ms};

/// The longest request: the genesis with its files.
const FOUND: usize = 131_072;

/// The groups of the test's one grant for the key service's management.
pub const MANAGES: [&str; 4] = ["watch", "make", "certify", "confirm"];

/// The key service's management, by that grant.
pub struct Keys<'p>(manage::Client<Session<'p, Rt>>);

impl<'p> Keys<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("keys"));
        let groups = MANAGES.map(Str::Borrowed);
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&manage::META, "whoever")
        };
        let mut channel = need("no session with the key service", {
            binder.bind(&want, limit())
        });
        let long = Long {
            copier: Copier::new(p.addresses((ANSWER / PAGE + 1) as u64)),
            answer: vec![0; ANSWER].leak(),
            out: None,
        };
        assert!(channel.set_long(Some(long)).is_none(), "it had one");
        Self(manage::Client { channel })
    }

    /// The node's authority, once it has one.
    pub fn node(&mut self) -> Uuid {
        for _ in 0..LOOKS {
            let req = managing::status::Request { unknown_: u() };
            let status = need("the key service's status", self.0.status(&opts(), req));
            if let Some(node) = status.node {
                assert!(!status.lost_slot, "a new disk lost no slot");
                return Uuid::from_octets(node);
            }
            sleep_ms(LOOK_MS);
        }
        panic!("the node has no identity");
    }

    /// Makes the key that signs the tree.
    pub fn make_tree(&mut self) -> Id {
        self.make(Purpose::TREE)
    }

    /// Makes the key for this purpose, as soon as the service has found one.
    pub fn make(&mut self, purpose: Purpose) -> Id {
        for _ in 0..LOOKS {
            let req = managing::create::Request {
                purpose,
                unknown_: u(),
            };
            match self.0.create(&opts(), req) {
                Ok(made) => return made.key,
                Err(e) => match e.app() {
                    Some(Refused::NotNow(_) | Refused::NoSpare(_)) => sleep_ms(LOOK_MS),
                    _ => panic!("no key for {purpose:?}: {e:?}"),
                },
            }
        }
        panic!("the key service finds no key");
    }

    /// A key's public half, or the genesis key's.
    pub fn public(&mut self, key: Option<Id>) -> CompositeVerifyingKey {
        let req = managing::public_key::Request { key, unknown_: u() };
        let got = need("a public key", self.0.public_key(&opts(), req));
        need(
            "a public key",
            CompositeVerifyingKey::from_bytes(&got.public_key),
        )
    }

    /// The tree's key of a node that this machine was before, which signs
    /// nothing here.
    pub fn locked_tree(&mut self) -> Id {
        let req = managing::list::Request { unknown_: u() };
        let keys = need("the keys", self.0.list(&opts(), req));
        let mut locked = keys
            .rows
            .iter()
            .filter(|row| row.purpose == Some(Purpose::TREE) && row.state == KeyState::LOCKED);
        match locked.next().and_then(|row| row.key) {
            Some(key) => key,
            None => panic!("no locked key of the tree"),
        }
    }

    /// A person says that the key is this node's too.
    pub fn confirm(&mut self, key: Id) {
        let req = managing::confirm::Request { key, unknown_: u() };
        need("a key is confirmed", self.0.confirm(&opts(), req));
    }

    pub fn destroy(&mut self, key: Id) {
        let req = managing::destroy::Request { key, unknown_: u() };
        need("a key is destroyed", self.0.destroy(&opts(), req));
    }

    /// The founding node's certificate, by its genesis key.
    pub fn certify(&mut self, now: i64) -> Certificate {
        let at = u2::Date {
            seconds: now,
            nanos: 0,
        };
        let req = managing::certify_node::Request {
            realm: Str::Borrowed(DOMAIN),
            at,
            emergency: None,
            which: Which::OPERATIONAL,
            unknown_: u(),
        };
        let made = need("the node's certificate", self.0.certify_node(&opts(), req));
        need(
            "the node's certificate",
            Certificate::decode(&made.certificate),
        )
    }
}

/// The new realm's IDs. A real founding takes the numbers from the storage
/// server and the random parts from the entropy service.
pub fn ids(node: Uuid) -> Ids {
    let mut counter = Counter::new();
    let mut block = need("a block", counter.reserve(64)).recorded();
    let random: [_; IDS] = core::array::from_fn(|i| [i as u8 + 1; 5]);
    match Ids::make(node, &mut block, &random) {
        Some(ids) => ids,
        None => panic!("no IDs"),
    }
}

/// The first change of the tree.
pub fn genesis(papers: &Papers, ids: &Ids, keys: &mut Keys<'_>, now: i64) -> Genesis {
    let genesis_key = keys.public(None);
    let node = keys.certify(now);
    // Whoever crashes in this test leaves no copy of its memory, so nobody
    // needs the secret of this one.
    let emergency_key = [0xe5; 1_216];
    // Where nobody signs a token, any key will do.
    #[cfg(not(feature = "chain"))]
    let token_key = genesis_key.to_bytes();
    #[cfg(all(feature = "chain", not(feature = "login")))]
    let token_key = super::founder::token_key();
    #[cfg(feature = "login")]
    let token_key = crate::login::founding::token_key(keys);
    let material = Material {
        domain: &papers.domain,
        ids,
        administrator_name: "test-administrator",
        genesis_key: &genesis_key,
        root: &papers.root,
        rpc_ca: &papers.rpc_ca,
        https_ca: &papers.https_ca,
        tree: &papers.tree,
        node: &node,
        crl: &papers.crl,
        rpc_request: &papers.rpc_request,
        https_request: &papers.https_request,
        token_key: need("the key for tokens", token_key[..].try_into()),
        emergency_key: &emergency_key,
    };
    need("the genesis", genesis::build(&material))
}

/// What the first change has under this key.
#[cfg(feature = "login")]
pub fn record(genesis: &Genesis, key: &aspis_tree::Key) -> Vec<u8> {
    let path = key.path();
    let mut records = &genesis.records[..];
    for change in &genesis.changes {
        let Some((record, rest)) = records.split_at_checked(change.length as usize) else {
            break;
        };
        if change.path == path {
            return record.to_vec();
        }
        records = rest;
    }
    panic!("the genesis has no record of {key:?}");
}

/// Sends it, and returns the epoch, which is signed by then. The session goes
/// with this function's frame, whose size is that of the request.
#[inline(never)]
pub fn found(p: &mut Process<'_, '_>, ids: &Ids, genesis: &Genesis) -> u64 {
    let mut ceremony = client::<FOUND>(p, "ceremony");
    let paths: Vec<_> = genesis.changes.iter().map(|c| c.path.octets()).collect();
    let changes: Vec<_> = genesis
        .changes
        .iter()
        .zip(&paths)
        .map(|(c, path)| Change::as_type(path, c.length as usize))
        .collect();
    let files = genesis.files.iter().map(|f| File {
        kind: u1::FileKind(f.kind.0),
        length: f.length,
    });
    let files: Vec<_> = files.collect();
    let mut options = opts();
    for _ in 0..LOOKS {
        let req = found::Request {
            realm: ids.realm.octets(),
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&genesis.records[..]),
            files: Seq::from(&files[..]),
            octets: Bytes::from(&genesis.octets[..]),
            actor: Some(ids.administrator.octets()),
            unknown_: u(),
        };
        let e = match ceremony.found(&options, req) {
            Ok(r) => return r.epoch,
            Err(e) => e,
        };
        match e.app() {
            None => options = again(&e),
            Some(Error::NotNow(_)) => {
                sleep_ms(LOOK_MS);
                options = opts();
            }
            Some(Error::Unsigned(d)) => {
                let epoch = d.epoch;
                until(&mut ceremony, "signed", |s| {
                    s.phase == Phase::SERVING && s.signed >= epoch
                });
                return epoch;
            }
            _ => panic!("no realm: {e:?}"),
        }
    }
    panic!("the service founds no realm");
}
