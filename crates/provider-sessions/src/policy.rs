// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point (PDP), as the provider uses it. **One session is
//! for two:** for the enforcer, which decides whether a session of
//! `aspis.people` is opened and goes on, and for the provider's own question
//! before each of its methods.
//!
//! **The provider asks for whoever is served now, with their token.** The
//! realm's ceiling denies what comes without one (ADR 0085, rule 9). So what
//! the session was bound with is kept while its request runs ([`Whose`]).

use alloc::{string::String, vec::Vec};
use core::cell::RefCell;
use core::num::NonZeroU64;

use aspis_authzen::{
    Channel, Context, Decision, MAX_TEXT, Principal, Resource, Semantic, Token, TreeKey, decisions,
    evaluations,
};
use aspis_enforce::{Away, Bearer, Fates, Heard, Newest, Pdp, Realm, client::Client, limits};
use aspis_interfaces::aspis::people::v1 as people;
use aspis_object_id::{ObjectId, well_known};
use aspis_provider::outside::{NoAnswer, Question};
use aspis_session::Kernel;
use aspis_tree_replica::Time;

/// The realm's one object for its people. It has no attribute, and is in
/// nothing.
#[derive(Clone, Copy, Debug)]
pub struct People;

impl Resource for People {
    fn kind(&self) -> &str {
        people::NAME
    }

    fn id(&self) -> ObjectId {
        well_known::people_type()
    }
}

/// The enforcer's objects: that one.
impl aspis_enforce::Things for People {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        let is_it = *object == well_known::people_type();
        if is_it {
            see(self);
        }
        is_it
    }
}

/// Whom the request that is served now is from, by the token that their
/// session was bound with. **What it says never reaches a log.**
#[derive(Clone)]
pub struct Whose {
    /// The person, or the program if it acts for itself.
    pub subject: ObjectId,
    /// The person's token.
    token: Option<Claims>,
}

#[derive(Clone)]
struct Claims {
    issuer: String,
    scopes: String,
    ends: u64,
    how: &'static str,
    when: u64,
}

impl core::fmt::Debug for Whose {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Whose({}, ..)", self.subject)
    }
}

impl From<Bearer<'_>> for Whose {
    fn from(bearer: Bearer<'_>) -> Self {
        Whose {
            subject: bearer.subject,
            token: bearer.token.map(|token| Claims {
                issuer: bearer.issuer.into(),
                scopes: token.scopes().as_str().into(),
                ends: token.end(),
                how: token.login().text(),
                when: token.authenticated(),
            }),
        }
    }
}

/// The session with the PDP, for the enforcer (module docs).
#[derive(Debug)]
pub struct Shared<'c, 'a, K: Kernel> {
    client: &'c RefCell<Client<'a, K>>,
    /// The last answer, since the other's is gone with its borrow.
    answer: String,
}

impl<'c, 'a, K: Kernel> Shared<'c, 'a, K> {
    /// The enforcer's end of it.
    pub const fn new(client: &'c RefCell<Client<'a, K>>) -> Self {
        Shared {
            client,
            answer: String::new(),
        }
    }
}

impl<K: Kernel> Pdp for Shared<'_, '_, K> {
    fn heard(&self) -> Option<Heard> {
        self.client.borrow().heard()
    }

    fn connect(&mut self) -> Result<(), Away> {
        crate::clean_stack();
        self.client.borrow_mut().connect()
    }

    fn newest(&mut self) -> Result<Newest, Away> {
        self.client.borrow_mut().newest()
    }

    fn realm(&mut self) -> Result<Realm, Away> {
        self.client.borrow_mut().realm()
    }

    fn fates(&mut self, since: u64, paths: &[TreeKey]) -> Result<Fates, Away> {
        self.client.borrow_mut().fates(since, paths)
    }

    fn evaluations(&mut self, request: &str) -> Result<&str, Away> {
        self.answer.clear();
        let mut client = self.client.borrow_mut();
        self.answer.push_str(client.evaluations(request)?);
        Ok(&self.answer)
    }
}

/// Asks whether policy allows it, by `until`. **Anything but a clear yes or no
/// is no answer:** a tree that is older than the question's, and an answer that
/// can't be read, too. `now` is the time.
pub(crate) fn may(
    client: &mut impl Pdp,
    question: &Question,
    whose: Option<&Whose>,
    until: Time,
    now: impl Fn() -> Time,
) -> Result<bool, NoAnswer> {
    let min_epoch = Some(NonZeroU64::new(question.min_epoch).ok_or(NoAnswer)?);
    // Nobody's token is shown for somebody else.
    let whose = whose.filter(|whose| whose.subject == question.who);
    let claims = whose.and_then(|whose| whose.token.as_ref());
    let scopes = claims.map_or("", |claims| claims.scopes.as_str());
    let scopes: Vec<&str> = scopes.split(' ').filter(|s| !s.is_empty()).collect();
    let context = Context {
        token: claims.map(|claims| Token {
            iss: &claims.issuer,
            scopes: &scopes,
            exp: claims.ends,
            acr: Some(claims.how),
            auth_time: Some(claims.when),
        }),
        // The enforcer lets no session of another node's in.
        channel: Channel::Local,
        min_epoch,
    };
    let semantic = Semantic::DenyOnFirstDeny;
    let mut room = alloc::vec![0; MAX_TEXT];
    let who = Principal(question.who);
    let asked = [(question.action, &People as &dyn Resource)];
    let text = evaluations(&mut room, who, &context, semantic, &asked).map_err(|_| NoAnswer)?;
    // Neither call takes a limit. So each is only begun if there is time for
    // the longest that it may take.
    let has_time = |long| now().after(long) <= until;
    if client.heard().is_none() {
        if !has_time(limits::CONNECT + limits::CALL) {
            return Err(NoAnswer);
        }
        crate::clean_stack();
        client.connect().map_err(|_| NoAnswer)?;
    }
    if !has_time(limits::CALL) {
        return Err(NoAnswer);
    }
    let answer = client.evaluations(text).map_err(|_| NoAnswer)?;
    let answers = decisions(answer, &context.asked(), asked.len(), semantic);
    match answers.map_err(|_| NoAnswer)?.next() {
        Some(Decision::Permit(_)) => Ok(true),
        Some(Decision::Deny(_)) => Ok(false),
        None => Err(NoAnswer),
    }
}
