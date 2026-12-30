// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tokens of a login with the program's key, for `aspis-session`'s binder.
//! **The key service has the key,** and signs each proof, as for the window
//! manager on a real node. Whoever steals the tokens has no use of them: a
//! [`Thief`] signs with another key.

use super::alloc::{
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::cell::RefCell;

use aspis_crypto::{
    composite::{CompositeSignature, CompositeVerifyingKey},
    hash::sha3_256,
};
use aspis_interfaces::aspis::keys::v1::{self as keys, methods as signing};
use aspis_object_id::ObjectId;
use aspis_rt::window::Copier;
use aspis_session::{
    Long, Prover, Rt, Session,
    shown::{Ask, Purpose, Shown},
};
use aspis_test_tree::{papers::DOMAIN, tokens::Signer};
use aspis_token::{Bind, ProofSpec, Request, TokenHash, TokenId, Word};
use idl_rt::view::{Array, Seq, Str, Unknown};

use crate::{Process, authz::papers::need, opts, pdp::shows::Dated, randomness::bound};

/// How long a proof holds, in seconds.
const PROOF_S: u64 = 60;
/// The longest answer of the key service has a signature.
const ANSWER: usize = 8_192;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The program's key.
pub struct Key<'p> {
    client: keys::Client<Session<'p, Rt>>,
    public: CompositeVerifyingKey,
    /// How many proofs it has signed. Their names differ from boot to boot
    /// too.
    made: u64,
}

impl<'p> Key<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Rc<RefCell<Self>> {
        let mut channel = bound(p, "key", &keys::META, None);
        let long = Long {
            copier: Copier::new(p.addresses(ANSWER as u64 / 4_096 + 1)),
            answer: vec![0; ANSWER].leak(),
            out: None,
        };
        assert!(channel.set_long(Some(long)).is_none(), "it had one");
        let mut client = keys::Client { channel };
        let req = signing::public_key::Request { unknown_: u() };
        let public = need("the program's key", client.public_key(&opts(), req));
        let public = CompositeVerifyingKey::from_bytes(&public.key);
        let key = Self {
            client,
            public: need("the program's key", public),
            made: aspis_rt::time::now().unwrap_or(0),
        };
        Rc::new(RefCell::new(key))
    }

    pub fn public(&self) -> Vec<u8> {
        self.public.to_bytes().to_vec()
    }

    fn proof(&mut self, request: &Request, tokens: &Tokens<'_>) -> String {
        self.made += 1;
        let hash = sha3_256(&self.made.to_be_bytes());
        let mut id = [0; 16];
        id.iter_mut().zip(hash).for_each(|(to, octet)| *to = octet);
        let spec = ProofSpec {
            request,
            workload_token: TokenHash::of(tokens.program.as_bytes()),
            access_token: Some(TokenHash::of(tokens.access.as_bytes())),
            issued: tokens.now,
            life: PROOF_S,
            id: TokenId::from_random(id),
        };
        let unsigned = need("a proof", spec.unsigned(&self.public));
        let req = signing::sign::Request {
            digest: Array(Seq::Slice(&unsigned.prehash())),
            unknown_: u(),
        };
        let signed = need("a proof's signature", self.client.sign(&opts(), req));
        let signature = CompositeSignature::from_bytes(&signed.signature);
        let signature = need("a proof's signature", signature);
        need("a proof", unsigned.finish(&signature)).into_string()
    }
}

/// Both tokens of a login.
#[derive(Clone)]
pub struct Tokens<'p> {
    pub access: String,
    pub program: String,
    pub key: Rc<RefCell<Key<'p>>>,
    /// The date of the next proof.
    now: u64,
    proof: String,
}

impl<'p> Tokens<'p> {
    pub const fn new(access: String, program: String, key: Rc<RefCell<Key<'p>>>) -> Self {
        Self {
            access,
            program,
            key,
            now: 0,
            proof: String::new(),
        }
    }

    fn show(&self) -> Shown<'_> {
        Shown {
            access: Some(&self.access),
            wit: &self.program,
            proof: &self.proof,
        }
    }
}

/// What a proof is about.
fn request(ask: &Ask<'_>) -> Option<Request> {
    // The test binds nothing whose object isn't named.
    let object = ObjectId::from_octets(ask.object?);
    let interface = ObjectId::from_octets(ask.interface.id);
    let bind = Bind::new(object, interface, ask.interface.major, 0)?;
    let word = Word::from_random(*ask.word);
    match ask.purpose {
        Purpose::Bind { groups, label } => {
            let groups: Option<Vec<&str>> =
                groups.map(|all: &[Str<'_>]| all.iter().map(|group| &**group).collect());
            Request::bind(bind, word, groups.as_deref(), label)
        }
        Purpose::Renew { session } => Some(Request::renew(bind, word, session)),
    }
}

impl Prover for Tokens<'_> {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        let request = request(ask)?;
        let proof = self.key.borrow_mut().proof(&request, self);
        self.proof = proof;
        Some(Tokens::show(self))
    }
}

impl Dated for Tokens<'_> {
    fn at(&mut self, now: u64) {
        self.now = now;
    }
}

/// Somebody who has the tokens, and not the program's key.
pub struct Thief<'t, 'p> {
    pub tokens: &'t mut Tokens<'p>,
}

impl Prover for Thief<'_, '_> {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        let request = request(ask)?;
        let mut signer = Signer::committed(DOMAIN)?;
        signer.count_from(self.tokens.now);
        let (wit, access) = (&self.tokens.program, &self.tokens.access);
        let proof = signer.proof(&request, wit, Some(access), self.tokens.now);
        self.tokens.proof = proof.ok()?.to_string();
        Some(Tokens::show(self.tokens))
    }
}

impl Dated for Thief<'_, '_> {
    fn at(&mut self, now: u64) {
        self.tokens.now = now;
    }
}
