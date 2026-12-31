// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tokens of one login, and the proof that goes with each bind. **The
//! program has no private key:** the key service signs, with the key for
//! `session`. So whoever steals the tokens has no use of them.

use alloc::{string::String, vec::Vec};

use aspis_crypto::{
    composite::{CompositeSignature, CompositeVerifyingKey, PREHASH_LEN},
    hash::sha3_256,
};
use aspis_interfaces::aspis::keys::v1::{self as keys, errors::Error, methods as signing};
use aspis_object_id::ObjectId;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Caller, Kernel, Long, Session, Want,
    shown::{Ask, Purpose, Shown},
};
use aspis_token::{Bind, ProofSpec, Request, TokenHash, TokenId, Word};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, ErrorKind, Outcome, RpcError},
    view::{Array, Seq, Str, Unknown},
};
use zeroize::Zeroizing;

use crate::{
    client::{Token, longest, within},
    taste::{CALL, LONGEST_LIFE_S, PROOF_S, RENEW_LEAST},
};

const SECOND: u64 = 1_000_000_000;

/// The room for the key service's long answers, in octets.
pub const ROOM: usize = longest(&keys::META);

/// The most that the program may do for the person, in the form of a token's
/// scopes: what the shell's commands and the window manager bind. Policy decides
/// each time whether the person may.
pub const SCOPES: &str = "aspis.base/1/* aspis.catalog/1/discover aspis.collection/1/* \
                          aspis.directory/1/* aspis.node/1/* aspis.people/1/*";

// ---- The key --------------------------------------------------------------

type With<'a, K> = keys::Client<Session<'a, K>>;

/// The program's key, which the key service has.
pub struct Key<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    long: Option<Long<'a, K>>,
    /// The session is one of one key, and this is its public half.
    has: Option<(With<'a, K>, CompositeVerifyingKey)>,
}

/// There is no key now, or no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoKey;

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// Whether the session is good for another call.
fn goes_on(e: &CallError<'_, Error<'_>>) -> bool {
    match &e.kind {
        ErrorKind::App(own) => !matches!(own, Error::NoKey(_)),
        ErrorKind::Rpc(RpcError::SessionEnded(_)) => false,
        ErrorKind::Rpc(_) => e.outcome != Outcome::Indeterminate,
        _ => false,
    }
}

impl<'a, K: Kernel> Key<'a, K> {
    /// Over the bind grant in this slot, which stays the caller's. `long` has
    /// [`ROOM`] octets for answers, and needs no buffer.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        Key {
            caller: caller.clone(),
            grant,
            long: Some(long),
            has: None,
        }
    }

    fn options(&self) -> CallOptions {
        CallOptions::new(within(&self.caller, CALL).deadline())
    }

    /// Lets go of the session. The next one may be of another key.
    pub fn forget(&mut self) {
        self.has = None;
    }

    /// The public half. It is asked for once for each session.
    pub fn public(&mut self) -> Result<&CompositeVerifyingKey, NoKey> {
        if self.has.is_none() {
            let mut binder = Binder::new(&self.caller, self.grant);
            let want = Want::all(&keys::META, "dm");
            let bound = binder.bind(&want, within(&self.caller, CALL));
            let mut with = keys::Client {
                channel: bound.map_err(|_| NoKey)?,
            };
            with.channel.set_long(self.long.take());
            let request = signing::public_key::Request { unknown_: u() };
            let public = with.public_key(&self.options(), request);
            let public = public
                .ok()
                .map(|r| CompositeVerifyingKey::from_bytes(&r.key));
            self.long = with.channel.set_long(None);
            let Some(Ok(public)) = public else {
                return Err(NoKey);
            };
            self.has = Some((with, public));
        }
        self.has.as_ref().map(|(_, public)| public).ok_or(NoKey)
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Result<CompositeSignature, NoKey> {
        let options = self.options();
        let (mut with, public) = self.has.take().ok_or(NoKey)?;
        with.channel.set_long(self.long.take());
        let request = signing::sign::Request {
            digest: Array(Seq::Slice(digest)),
            unknown_: u(),
        };
        let (signature, goes_on) = match with.sign(&options, request) {
            Ok(r) => (CompositeSignature::from_bytes(&r.signature).ok(), true),
            Err(e) => (None, goes_on(&e)),
        };
        with.channel.clear_messages();
        self.long = with.channel.set_long(None);
        if goes_on {
            self.has = Some((with, public));
        }
        signature.ok_or(NoKey)
    }
}

// ---- The tokens -----------------------------------------------------------

/// One of them, with its times.
struct Holds {
    text: Zeroizing<String>,
    /// The dates between which it is as good as new, and when it ends.
    since: i64,
    half: i64,
    ends: i64,
    /// The same by the node's running count, in nanoseconds.
    half_at: u64,
    over_at: u64,
}

impl Holds {
    fn of(token: Token, date: i64, now: u64) -> Holds {
        let life = token.ends.saturating_sub(date).max(0).cast_unsigned();
        let life = life.min(LONGEST_LIFE_S);
        let half = (life * SECOND / 2).max(RENEW_LEAST);
        Holds {
            text: token.text,
            since: date,
            half: date.saturating_add_unsigned(life / 2),
            ends: date.saturating_add_unsigned(life),
            half_at: now.saturating_add(half),
            over_at: now.saturating_add(life * SECOND),
        }
    }
}

/// Both tokens of a login, and the last proof. All of it is wiped with it.
pub struct Tokens {
    access: Holds,
    program: Holds,
    /// They are for this key.
    key: Vec<u8>,
    proof: Zeroizing<String>,
    made: u64,
}

impl Tokens {
    /// As they came at this date and this count.
    pub fn new(access: Token, program: Token, key: Vec<u8>, date: i64, now: u64) -> Tokens {
        Tokens {
            access: Holds::of(access, date, now),
            program: Holds::of(program, date, now),
            key,
            proof: Zeroizing::new(String::new()),
            made: 0,
        }
    }

    fn both(&self) -> [&Holds; 2] {
        [&self.access, &self.program]
    }

    /// When half of a token's life is over.
    pub fn half(&self) -> u64 {
        self.access.half_at.min(self.program.half_at)
    }

    /// When the first of the two ends.
    pub fn over(&self) -> u64 {
        self.access.over_at.min(self.program.over_at)
    }

    /// Whether new ones are due at this date, also because it was changed.
    pub fn are_old(&self, date: i64) -> bool {
        let is_new = |t: &Holds| (t.since..t.half.max(t.since + 1)).contains(&date);
        !self.both().into_iter().all(is_new)
    }

    /// Whether a manager would take them at this date and this count.
    pub fn hold(&self, date: i64, now: u64) -> bool {
        let holds = |t: &Holds| (t.since..t.ends).contains(&date) && now < t.over_at;
        self.both().into_iter().all(holds)
    }

    /// The tokens for this request, with a proof that is made at this date.
    pub fn show<K: Kernel>(
        &mut self,
        ask: &Ask<'_>,
        key: &mut Key<'_, K>,
        date: i64,
        now: u64,
    ) -> Option<Shown<'_>> {
        let request = request(ask)?;
        // If the key service has another key now, the tokens are of no use.
        let public = key.public().ok()?;
        if public.to_bytes()[..] != self.key[..] {
            return None;
        }
        let access = TokenHash::of(self.access.text.as_bytes());
        self.made += 1;
        let spec = ProofSpec {
            request: &request,
            workload_token: TokenHash::of(self.program.text.as_bytes()),
            access_token: Some(access),
            issued: u64::try_from(date).ok()?,
            life: PROOF_S,
            id: self.id(now),
        };
        let unsigned = spec.unsigned(public).ok()?;
        let digest = unsigned.prehash();
        let signature = match key.sign(&digest) {
            Ok(signature) => signature,
            // The key service may have started again, and the session is gone with the
            // old one. Nobody has seen a proof, so it is asked once more, if it has the
            // same key.
            Err(NoKey) if key.public().ok()?.to_bytes()[..] == self.key[..] => {
                key.sign(&digest).ok()?
            }
            Err(NoKey) => return None,
        };
        self.proof = Zeroizing::new(unsigned.finish(&signature).ok()?.into_string());
        Some(Shown {
            access: Some(&self.access.text),
            wit: &self.program.text,
            proof: &self.proof,
        })
    }

    /// A name for a proof that no other has, and that nobody can tell before:
    /// nobody else has the token.
    fn id(&self, now: u64) -> TokenId {
        let mut of = Zeroizing::new(Vec::with_capacity(self.access.text.len() + 16));
        of.extend_from_slice(&self.made.to_be_bytes());
        of.extend_from_slice(&now.to_be_bytes());
        of.extend_from_slice(self.access.text.as_bytes());
        let mut id = [0; 16];
        id.iter_mut()
            .zip(sha3_256(&of))
            .for_each(|(to, octet)| *to = octet);
        TokenId::from_random(id)
    }
}

/// What a proof is about. None if the bind names no object: then only its grant
/// knows which one it is, and the program has to say it.
fn request(ask: &Ask<'_>) -> Option<Request> {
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
