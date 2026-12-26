// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Enforcer`] (crate docs).
//!
//! **What makes a session usable** is in [`Row::is_clear`] and
//! [`Enforcer::is_heard`], and nowhere else. All other code only moves a
//! session towards that, or ends it.

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::{cell::Cell, num::NonZeroU64};

use aspis_authzen::TreeKey;
use aspis_call::{
    authorize::{Authorizer, Bootstrap, Decision, Denied, GoesOn, Objects, WORD_LEN},
    grants::Grant,
    limits::{Served, Timing},
    session::{MethodSet, Object, Of, Session, SessionId},
};
use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_interfaces::aspis::{
    bind::v1::{
        methods::bind,
        types::{Credentials, Tokens as Shown},
    },
    pdp::v1::{consts::MAX_PATHS, types::Fate},
};
use aspis_object_id::ObjectId;
use aspis_token::{AccessToken, Bind, Checker, Now, Request, Thumbprint, TokenHash, WorkloadToken};
use aspis_x509::RealmDomain;
use idl_rt::{
    error::RpcError,
    meta::InterfaceMeta,
    rpc::v1::{
        errors::detail,
        types::{LimitKind, SessionEnd, TokenProblem},
    },
    view::Unknown,
};

use crate::{
    ask::{No, Question, Who, Yes},
    limits::{
        AFTER_EXPIRY, AGAIN, ANSWER, BIND, Bounds, CALLS, FOR_OTHERS, LISTEN, LONGEST_PAUSE,
        LONGEST_WAIT, REFRESH, SECOND, SHORTEST_WAIT, USE,
    },
    paths::{Paths, Place, principal},
    pdp::{Away, Heard, Newest, Node, Pdp, Realm, Things},
    tokens::{NotTaken, Tokens},
};

/// What an [`Enforcer`] is told once.
#[derive(Clone, Debug)]
pub struct Config {
    /// How often the node counts in a second.
    pub timing: Timing,
    /// The principal of the node that the manager runs on.
    pub node: ObjectId,
    /// The roles whose clients are below the bootstrap line: they bind without
    /// credentials, and nobody is asked about them. Empty for most servers.
    pub trusted: Vec<u32>,
    pub bounds: Bounds,
}

/// How often something happened since the start, for a log and for tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Calls to the policy decision point: batches of questions, questions
    /// about paths, and all others.
    pub batches: u64,
    pub looks: u64,
    pub calls: u64,
    /// Sessions that were opened, renewed, and kept after a second question.
    pub opened: u64,
    pub renewed: u64,
    pub kept: u64,
    /// Sessions that ended because of a path that was revoked, because the
    /// policy decision point said no, because there was no room for what its
    /// yes rests on, because a key of the realm's is gone, and because a time
    /// was over.
    pub revoked: u64,
    pub denied: u64,
    pub no_room: u64,
    /// Its person had more than one may have.
    pub made_room: u64,
    pub unsigned: u64,
    pub late: u64,
    /// Another word was drawn, because the date had stepped back.
    pub words: u64,
}

/// Who a session is for: what its tokens said. The sessions that its methods
/// made are for the same one.
#[derive(Debug)]
struct Login {
    /// The person, or None if the program acts for itself.
    person: Option<Arc<AccessToken>>,
    program: ObjectId,
    /// The realm's keys that signed the tokens.
    signers: [Option<Thumbprint>; 2],
    /// The count at which the first of the tokens ends.
    ends: u64,
}

impl Login {
    fn subject(&self) -> ObjectId {
        self.person.as_ref().map_or(self.program, |t| *t.person())
    }
}

/// Whom a session is for, by the tokens that it was bound or last renewed with.
#[derive(Clone, Copy, Debug)]
pub struct Bearer<'e> {
    /// The person, or the program if it acts for itself.
    pub subject: ObjectId,
    /// The person's token, or None if the program acts for itself.
    pub token: Option<&'e AccessToken>,
    /// The realm that issued it, as a URL.
    pub issuer: &'e str,
}

/// What a session may do, and on what.
#[derive(Clone, Copy, Debug)]
struct What {
    object: ObjectId,
    meta: &'static InterfaceMeta,
    granted: MethodSet,
}

/// The bind that a session came of, for its renewal.
#[derive(Clone, Copy, Debug)]
struct Came {
    grant: u32,
    bind: Bind,
}

/// One session.
#[derive(Debug)]
struct Row {
    id: SessionId,
    /// Which of [`Enforcer::logins`].
    login: u64,
    /// The session's number. None until it is known, for one that a method
    /// made and nobody has used.
    number: Option<u64>,
    /// None for a session that a method made.
    came: Option<Came>,
    /// None as long as `number` is.
    what: Option<What>,
    /// The paths that it rests on: its subject's, its program's, then all
    /// others.
    tags: Vec<Place>,
    /// Those of `tags`, after the first two, that belong to a principal whom an
    /// attribute named, by their place in `tags`.
    named: Vec<bool>,
    /// The epoch at which all of `tags` were good.
    at: u64,
    /// Which tree `tags` were looked up in, by [`Enforcer::tree_number`].
    seen: u64,
    /// How many of `tags` were looked up already for the next tree.
    looked: usize,
    /// It has to be asked about again.
    ask: bool,
    /// Its own subject or program changed, so it comes first.
    first: bool,
    /// Since when it may do nothing.
    since: Option<u64>,
    question: Option<Question>,
    /// The count at which its permit ends by itself.
    expires: Option<u64>,
    /// It is over, and whether the server was told.
    over: Option<(SessionEnd, bool)>,
    /// When it was opened or last used: [`Enforcer::uses`] then.
    used: u64,
}

/// Its subject and its program are its first two tags.
const OWN: usize = 2;
const PROGRAM: usize = 1;

impl Row {
    /// Whether its own state lets it be used, at this tree and this count.
    fn is_clear(&self, tree: u64, now: u64) -> bool {
        self.over.is_none()
            && self.seen == tree
            && !self.ask
            && self.what.is_some()
            && self.expires.is_none_or(|e| now < e)
    }

    /// It has to be asked about again, anew, and does nothing since `since`.
    fn mark(&mut self, since: u64) {
        self.ask = true;
        self.question = None;
        self.since.get_or_insert(since);
    }

    fn end(&mut self, why: SessionEnd) -> bool {
        let is_new = self.over.is_none();
        self.over.get_or_insert((why, false));
        self.question = None;
        is_new
    }

    /// Whether there is work for it that waits for the policy decision point.
    fn waits(&self, tree: u64) -> bool {
        self.over.is_none() && (self.seen != tree || (self.ask && self.what.is_some()))
    }
}

/// The tree that the manager knows of.
#[derive(Clone, Copy, Debug)]
struct Tree {
    epoch: NonZeroU64,
    root: [u8; 32],
    moves: u64,
    /// The eventcount's value just before the tree was asked for.
    heard: Heard,
    /// The count at which it is too long ago that somebody confirmed it.
    stale: u64,
    /// When it is asked for again, at the latest.
    refresh: u64,
}

/// What the last yes was for.
#[derive(Debug)]
enum Coming {
    Trusted,
    Bound(Box<(Login, Came, What, Yes)>),
}

/// The policy enforcement point of one server (crate docs).
#[derive(Debug)]
pub struct Enforcer<N, P, T> {
    config: Config,
    node: N,
    pdp: P,
    things: T,
    tokens: Tokens,
    /// The realm, as it was when `checker` was made of it.
    realm: Option<Realm>,
    /// None while the realm has no key that signs tokens.
    checker: Option<Checker>,
    /// Who issues the realm's tokens.
    issuer: String,
    tree: Option<Tree>,
    /// Counts the trees, as they come. 0 before the first.
    tree_number: u64,
    /// The tree, by its number, that `realm` was asked for after.
    realm_seen: u64,
    /// Since when a newer tree may be there: the eventcount advanced, or two
    /// answers were from different trees. Nothing goes on until the manager has
    /// asked, and everything ends if it gets no answer in time.
    news: Option<u64>,
    rows: Vec<Row>,
    trusted: Vec<SessionId>,
    /// What only the server itself gives a session of ([`Enforcer::keep`]).
    kept: Option<u8>,
    logins: BTreeMap<u64, Login>,
    next_login: u64,
    paths: Paths,
    /// What the server serves, for the sessions that methods make.
    served: Vec<Served>,
    coming: Option<Coming>,
    /// Nothing is asked before this count, and why.
    not_before: Option<(u64, Away)>,
    /// When an idle manager last looked at the eventcount.
    listened: u64,
    /// Counts the uses of all sessions, for their order.
    uses: u64,
    /// For the text of one question.
    room: Vec<u8>,
    counts: Counts,
}

fn refused(max_age: Option<u64>) -> Denied {
    Denied::Error(RpcError::BindRefused(detail::BindRefused {
        acr_values: None,
        max_age,
        unknown_: Unknown::default(),
    }))
}

fn rejected(reason: TokenProblem) -> Denied {
    Denied::Error(RpcError::TokenRejected(detail::TokenRejected {
        reason,
        unknown_: Unknown::default(),
    }))
}

fn token(e: aspis_token::Refused) -> Denied {
    rejected(TokenProblem(e.problem() as u8))
}

fn no_such_object() -> Denied {
    Denied::Error(RpcError::NoSuchObject(detail::NoSuchObject {
        unknown_: Unknown::default(),
    }))
}

fn full(maximum: usize) -> Denied {
    Denied::Error(RpcError::ResourceLimit(detail::ResourceLimit {
        limit: LimitKind::SESSIONS,
        maximum: u32::try_from(maximum).unwrap_or(u32::MAX),
        unknown_: Unknown::default(),
    }))
}

fn no(e: No) -> Denied {
    match e {
        No::Hidden => no_such_object(),
        No::Denied(max_age) => refused(max_age),
        No::Unclear => refused(None),
    }
}

/// What to tell a client whose bind nobody can decide now.
fn later(why: Away, wait: u64) -> Denied {
    let error = match why {
        Away::Stale(_) => RpcError::TreeTooStale(detail::TreeTooStale {
            unknown_: Unknown::default(),
        }),
        _ => RpcError::Overloaded(detail::Overloaded {
            unknown_: Unknown::default(),
        }),
    };
    Denied::Later(error, wait)
}

/// The server's objects, for whoever checks the grant first: it is told that
/// each object is there, and this remembers whether that is so.
struct Hiding<'a> {
    objects: &'a dyn Objects,
    is_there: Cell<bool>,
}

impl Objects for Hiding<'_> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let found = self.objects.resolve(object);
        self.is_there.set(found.is_some());
        found.or_else(|| Some(object.map_or(Object::Unnamed, |id| Object::Id(*id))))
    }
}

impl<N: Node, P: Pdp, T: Things> Enforcer<N, P, T> {
    /// None if the node has no random octets yet, for the manager's word.
    pub fn new(config: Config, mut node: N, pdp: P, things: T) -> Option<Self> {
        let word = node.random()?;
        let bounds = config.bounds;
        let listened = node.now();
        Some(Self {
            config,
            node,
            pdp,
            things,
            tokens: Tokens::new(word, &bounds),
            realm: None,
            checker: None,
            issuer: String::new(),
            tree: None,
            tree_number: 0,
            realm_seen: 0,
            news: None,
            rows: Vec::new(),
            trusted: Vec::new(),
            kept: None,
            logins: BTreeMap::new(),
            next_login: 0,
            paths: Paths::new(bounds.paths, bounds.tags),
            served: Vec::new(),
            coming: None,
            not_before: None,
            listened,
            uses: 0,
            room: alloc::vec![0; aspis_authzen::MAX_TEXT],
            counts: Counts::default(),
        })
    }

    /// Says that the server itself gives out the sessions of what it serves at
    /// this place, by `aspis_call::server::Core::issue`, such as the root
    /// server's of `aspis.lifecycle`. **No bind gives one then,** to nobody, so
    /// whoever has one was given it, and nothing is asked about it.
    pub const fn keep(&mut self, place: u8) {
        self.kept = Some(place);
    }

    pub const fn counts(&self) -> Counts {
        self.counts
    }

    /// How many sessions there are that were bound with tokens or come of
    /// one, different paths that they rest on, those paths counted for each
    /// session, and used proofs that are remembered.
    pub fn sizes(&self) -> [usize; 4] {
        let (paths, tags) = self.paths.len();
        [self.rows.len(), paths, tags, self.tokens.used.len()]
    }

    /// Whom a session is for, for a server that asks a question of its own about
    /// them. **It says nothing of whether the session may be used now:** only
    /// [`goes_on`](Authorizer::goes_on) does. None for a session that this
    /// enforcer doesn't know, or that came without tokens.
    pub fn bearer(&self, id: SessionId) -> Option<Bearer<'_>> {
        let row = self.rows.get(self.row(id)?)?;
        let login = self.logins.get(&row.login)?;
        Some(Bearer {
            subject: login.subject(),
            token: login.person.as_deref(),
            issuer: &self.issuer,
        })
    }

    pub const fn pdp(&self) -> &P {
        &self.pdp
    }

    pub const fn things_mut(&mut self) -> &mut T {
        &mut self.things
    }

    /// The manager calls this when an attribute of an object changed, or what
    /// the object is in. All sessions on it are asked about again.
    ///
    /// Whoever moves a directory tells the policy decision point first, and
    /// then the sessions on what is in it are asked about without this.
    pub fn changed(&mut self, object: &ObjectId) {
        let now = self.node.now();
        for row in &mut self.rows {
            if row.over.is_none() && row.what.is_some_and(|w| w.object == *object) {
                row.mark(now);
            }
        }
    }

    // ---- Time.

    fn after(&self, now: u64, nanoseconds: u64) -> u64 {
        now.saturating_add(self.config.timing.counts(nanoseconds))
    }

    /// Notes that nobody may ask for a while after a call that began at this
    /// count. If the caller has waited long for nothing, it is a longer while
    /// ([`FOR_OTHERS`]).
    fn put_off(&mut self, away: Away, began: u64) {
        if away == Away::OtherTree {
            self.other_tree();
        }
        let now = self.node.now();
        let wait = match away {
            Away::Stale(wait) | Away::Overloaded(wait) => wait.clamp(SHORTEST_WAIT, LONGEST_WAIT),
            Away::OtherTree | Away::Limit | Away::Refused | Away::Gone => {
                let took = self.config.timing.nanoseconds(now.saturating_sub(began));
                took.saturating_mul(FOR_OTHERS).clamp(AGAIN, LONGEST_PAUSE)
            }
        };
        self.not_before = Some((self.after(now, wait), away));
    }

    /// The wait until somebody may ask, in nanoseconds, and why.
    fn wait(&self, now: u64) -> Option<(u64, Away)> {
        let (until, why) = self.not_before?;
        let left = until.checked_sub(now).filter(|left| *left > 0)?;
        Some((self.config.timing.nanoseconds(left), why))
    }

    /// The count at which a date comes.
    fn count_at(&mut self, now: u64, date: u64) -> u64 {
        match self.node.date() {
            Some(today) => {
                let left = date.saturating_sub(today.seconds());
                // Not at once again, should the date have come already.
                self.after(now, left.saturating_mul(SECOND).max(SECOND))
            }
            None => self.after(now, AFTER_EXPIRY),
        }
    }

    // ---- The tree.

    /// The policy decision point has another tree than it said a moment ago.
    fn other_tree(&mut self) {
        let now = self.node.now();
        self.news.get_or_insert(now);
    }

    /// Takes what the manager itself has changed. That is no call.
    fn take_changes(&mut self) {
        while let Some(object) = self.things.changed() {
            self.changed(&object);
        }
    }

    /// Looks whether the eventcount advanced, and what the manager itself has
    /// changed. That is no call.
    fn listen(&mut self, now: u64) {
        self.take_changes();
        let heard = self.pdp.heard();
        if let (Some(heard), Some(tree)) = (heard, &self.tree)
            && heard.link == tree.heard.link
            && heard.count != tree.heard.count
        {
            self.news.get_or_insert(now);
        }
    }

    /// Whether the manager knows the newest tree, and the realm in it.
    fn is_heard(&self) -> bool {
        self.news.is_none() && self.tree.is_some() && self.realm_seen == self.tree_number
    }

    /// Whether nothing is left to ask about the tree itself.
    fn is_settled(&self, now: u64) -> bool {
        let link = self.pdp.heard().map(|h| h.link);
        self.is_heard()
            && link.is_some()
            && self
                .tree
                .is_some_and(|t| Some(t.heard.link) == link && now < t.refresh)
    }

    /// Makes one call to learn the newest tree or the realm in it, if there is
    /// anything to learn. Says whether there was.
    fn hear(&mut self, now: u64) -> Result<bool, Away> {
        if self.is_settled(now) {
            return Ok(false);
        }
        self.counts.calls += 1;
        let Some(heard) = self.pdp.heard() else {
            self.pdp.connect()?;
            return Ok(true);
        };
        let is_known = self
            .tree
            .is_some_and(|t| t.heard.link == heard.link && now < t.refresh);
        if self.news.is_some() || !is_known {
            let newest = self.pdp.newest()?;
            self.learn(now, heard, newest)?;
        } else {
            let realm = self.pdp.realm()?;
            self.learn_realm(realm)?;
        }
        Ok(true)
    }

    /// `heard` and `now` are from before the question.
    fn learn(&mut self, now: u64, heard: Heard, newest: Newest) -> Result<(), Away> {
        let epoch = NonZeroU64::new(newest.epoch).ok_or(Away::Gone)?;
        let old = self.tree;
        let left = newest.staleness.saturating_sub(newest.age);
        self.tree = Some(Tree {
            epoch,
            root: newest.root,
            moves: newest.moves,
            heard,
            stale: self.after(now, left),
            refresh: self.after(now, REFRESH.min(left).max(SECOND)),
        });
        let since = self.news.take().unwrap_or(now);
        if old.is_none_or(|t| t.root != newest.root) {
            self.tree_number += 1;
            // After a fork, or a new founding, nothing from before says
            // anything about this tree.
            let is_other = old.is_some_and(|t| epoch <= t.epoch);
            for row in &mut self.rows {
                row.looked = 0;
                row.question = None;
                row.since.get_or_insert(since);
                if is_other {
                    row.at = 0;
                }
            }
        }
        if old.is_none_or(|t| t.moves != newest.moves || t.heard.link != heard.link) {
            for row in &mut self.rows {
                let Some(what) = row.what.filter(|_| row.over.is_none()) else {
                    continue;
                };
                let mut is_in_something = true;
                self.things.show(&what.object, &mut |r| {
                    is_in_something = !r.parents().is_empty()
                });
                if is_in_something {
                    row.mark(since);
                }
            }
        }
        Ok(())
    }

    fn learn_realm(&mut self, realm: Realm) -> Result<(), Away> {
        if self.tree.is_none_or(|t| t.epoch.get() != realm.epoch) {
            self.other_tree();
            return Err(Away::Overloaded(SHORTEST_WAIT));
        }
        let same = |old: &Realm| old.domain == realm.domain && old.keys == realm.keys;
        if !self.realm.as_ref().is_some_and(same) {
            let domain = RealmDomain::parse(&realm.domain).map_err(|_| Away::Gone)?;
            // What a key signed that can't be read is worth nothing.
            let keys = realm.keys.iter();
            let keys: Vec<_> = keys
                .filter_map(|k| CompositeVerifyingKey::from_bytes(k).ok())
                .collect();
            self.issuer = format!("https://{domain}");
            self.checker = Checker::new(domain, &keys).ok();
            self.realm = Some(realm);
            let checker = self.checker.as_ref();
            let has = |name: &Thumbprint| checker.is_some_and(|c| c.has_key(name));
            self.tokens.access.retain(|t| has(t.signer()));
            self.tokens.workload.retain(|t| has(t.signer()));
            for row in &mut self.rows {
                let login = self.logins.get(&row.login);
                let good = login.is_some_and(|l| l.signers.iter().flatten().all(has));
                if !good && row.end(SessionEnd::REVOKED) {
                    self.counts.unsigned += 1;
                }
            }
        }
        self.realm_seen = self.tree_number;
        Ok(())
    }

    // ---- The sessions.

    fn row(&self, id: SessionId) -> Option<usize> {
        self.rows.iter().position(|r| r.id == id)
    }

    /// Looks up what became of the paths of session `i`, or of the first one
    /// that needs it, and of as many others as fit into one call.
    fn look(&mut self, i: Option<usize>) -> Result<bool, Away> {
        let (Some(tree), number) = (self.tree, self.tree_number) else {
            return Ok(false);
        };
        let is_behind = |r: &Row| r.over.is_none() && r.seen != number;
        let first = match i {
            Some(i) => self.rows.get(i).is_some_and(is_behind).then_some(i),
            None => self.rows.iter().position(is_behind),
        };
        let Some(first) = first else {
            return Ok(false);
        };
        let at = self.rows[first].at;
        let mut asked: Vec<TreeKey> = Vec::new();
        let mut places: BTreeMap<Place, usize> = BTreeMap::new();
        let mut parts: Vec<(usize, usize)> = Vec::new();
        let others = (0..self.rows.len()).filter(|j| *j != first);
        for j in core::iter::once(first).chain(others) {
            let row = &self.rows[j];
            if !is_behind(row) || row.at != at {
                continue;
            }
            let mut to = row.looked;
            for place in row.tags.get(row.looked..).unwrap_or_default() {
                if !places.contains_key(place) {
                    if asked.len() >= MAX_PATHS as usize {
                        break;
                    }
                    let Some(key) = self.paths.get(*place) else {
                        break;
                    };
                    places.insert(*place, asked.len());
                    asked.push(*key);
                }
                to += 1;
            }
            // One whose paths are only partly here goes on with the next call.
            parts.push((j, to));
        }
        self.counts.looks += 1;
        let got = self.pdp.fates(at, &asked)?;
        if got.fates.len() != asked.len() {
            return Err(Away::Gone);
        }
        let is_same_tree = got.epoch == tree.epoch.get();
        if !is_same_tree {
            self.other_tree();
        }
        for (j, to) in parts {
            let row = &mut self.rows[j];
            let mut revoked = false;
            let mut ask = got.rules;
            for k in row.looked..to {
                let fate = row.tags.get(k).and_then(|p| places.get(p));
                let fate = fate.and_then(|i| got.fates.get(*i));
                let is_own = k < OWN;
                match *fate.unwrap_or(&Fate::REVOKED_ABOVE) {
                    Fate::SAME => {}
                    // The policy decision point isn't told of the program, so
                    // it can't say no ([`Self::is_principal`]).
                    Fate::GONE if k == PROGRAM => revoked = true,
                    Fate::CHANGED | Fate::GONE => {
                        ask = true;
                        row.first |= is_own;
                    }
                    Fate::REVOKED if !is_own && row.named.get(k) == Some(&true) => ask = true,
                    // It rested on a path that was revoked already. Without an
                    // epoch to compare with, nobody can say that.
                    Fate::WAS_REVOKED if !is_own => ask |= at == 0,
                    // What this library doesn't know is the worst.
                    _ => revoked = true,
                }
            }
            if revoked {
                self.counts.revoked += u64::from(row.end(SessionEnd::REVOKED));
                continue;
            }
            if ask && row.what.is_some() {
                row.mark(self.node.now());
            }
            if !is_same_tree {
                continue;
            }
            row.looked = to;
            if to == row.tags.len() {
                row.looked = 0;
                row.seen = number;
                row.at = got.epoch;
                if !row.ask {
                    row.since = None;
                }
            }
        }
        if !is_same_tree {
            return Err(Away::Overloaded(SHORTEST_WAIT));
        }
        Ok(true)
    }

    /// Asks one batch of the question about session `i`, or about the one that
    /// needs it the most.
    fn ask(&mut self, i: Option<usize>) -> Result<bool, Away> {
        let (Some(tree), number) = (self.tree, self.tree_number) else {
            return Ok(false);
        };
        let needs = |r: &Row| r.over.is_none() && r.seen == number && r.ask && r.what.is_some();
        let i = match i {
            Some(i) => self.rows.get(i).is_some_and(needs).then_some(i),
            None => {
                let rows = self.rows.iter().enumerate().filter(|(_, r)| needs(r));
                // One whose question has begun, then one whose subject changed,
                // then the one that waits the longest.
                rows.min_by_key(|(_, r)| (r.question.is_none(), !r.first, r.since))
                    .map(|(i, _)| i)
            }
        };
        let Some(i) = i else {
            return Ok(false);
        };
        let row = &mut self.rows[i];
        let (Some(what), Some(login)) = (row.what, self.logins.get(&row.login)) else {
            return Ok(false);
        };
        let mut question = row
            .question
            .take()
            .unwrap_or_else(|| Question::new(what.meta, &what.granted));
        self.counts.batches += 1;
        let answer = put(
            &mut self.things,
            &mut self.pdp,
            &mut self.room,
            &self.issuer,
            login,
            &what,
            &mut question,
            tree.epoch,
        );
        match answer {
            Err(away) => {
                self.rows[i].question = Some(question);
                return Err(away);
            }
            Ok(None) => self.rows[i].question = Some(question),
            Ok(Some(Ok(yes))) => {
                if self.tag(i, &yes) {
                    self.counts.kept += 1;
                } else {
                    // There is no room for what it rests on, so nobody could
                    // say when that changes.
                    self.counts.no_room += u64::from(self.rows[i].end(SessionEnd::REVOKED));
                }
            }
            Ok(Some(Err(_))) => {
                self.counts.denied += u64::from(self.rows[i].end(SessionEnd::REVOKED));
            }
        }
        Ok(true)
    }

    /// Gives session `i` what a yes rests on, in place of what it had. It may
    /// be used again. False if there is no room, and then it is as it was.
    fn tag(&mut self, i: usize, yes: &Yes) -> bool {
        let row = &self.rows[i];
        let Some(login) = self.logins.get(&row.login) else {
            return false;
        };
        let keys = tags(login, yes);
        let node = principal(&self.config.node);
        let Ok(tags) = self.paths.replace(&row.tags, &keys) else {
            return false;
        };
        let now = self.node.now();
        let expires = yes.expires.map(|date| self.count_at(now, date));
        let row = &mut self.rows[i];
        row.tags = tags;
        row.named = keys
            .iter()
            .enumerate()
            .map(|(k, key)| k >= OWN && *key != node && yes.named.contains(key))
            .collect();
        row.at = yes.epoch;
        row.seen = self.tree_number;
        row.looked = 0;
        row.ask = false;
        row.first = false;
        row.since = None;
        row.question = None;
        row.expires = expires;
        true
    }

    /// Ends every session whose time is over, and marks each whose permit
    /// ended by itself.
    fn time(&mut self, now: u64) {
        let timing = self.config.timing;
        let after = |from: u64, ns| from.saturating_add(timing.counts(ns));
        let stale = self.tree.is_some_and(|t| t.stale <= now);
        for row in &mut self.rows {
            if row.over.is_some() {
                continue;
            }
            let tokens = self.logins.get(&row.login).map_or(0, |l| l.ends);
            let since = [row.since, self.news].into_iter().flatten().min();
            let is_late = stale
                || tokens <= now
                || since.is_some_and(|s| after(s, ANSWER) <= now)
                || row.expires.is_some_and(|e| after(e, AFTER_EXPIRY) <= now);
            if is_late {
                self.counts.late += u64::from(row.end(SessionEnd::EXPIRED));
            } else if let Some(e) = row.expires.filter(|e| *e <= now && !row.ask) {
                row.mark(e);
            }
        }
    }

    /// Makes one call that brings session `i` nearer to being usable, or with
    /// None whatever is the most urgent. Says whether there was one to make.
    fn advance(&mut self, i: Option<usize>) -> bool {
        let now = self.node.now();
        let mut done = self.hear(now);
        if let Ok(false) = done {
            done = self.look(i);
        }
        if let Ok(false) = done {
            done = self.ask(i);
        }
        done.unwrap_or_else(|away| {
            self.put_off(away, now);
            true
        })
    }

    // ---- Binds.

    /// Learns the newest tree and its realm, for a bind.
    fn settle(&mut self, started: u64) -> Result<Tree, Denied> {
        for _ in 0..CALLS {
            let now = self.node.now();
            self.listen(now);
            if let Some((wait, why)) = self.wait(now) {
                return Err(later(why, wait));
            }
            let done = self.is_settled(now);
            if let Some(tree) = self.tree.filter(|_| done) {
                if tree.stale <= now {
                    return Err(later(Away::Stale(AGAIN), AGAIN));
                }
                return Ok(tree);
            }
            self.is_in_time(started)?;
            if let Err(away) = self.hear(now) {
                self.put_off(away, now);
            }
        }
        Err(later(Away::Gone, AGAIN))
    }

    fn is_in_time(&self, started: u64) -> Result<(), Denied> {
        if self.node.now() >= self.after(started, BIND) {
            return Err(later(Away::Gone, AGAIN));
        }
        Ok(())
    }

    /// Checks the tokens and the proof that a request came with, and notes the
    /// proof as used, through the grant with this number. `request` is what the
    /// proof has to be for.
    fn check(
        &mut self,
        grant: u32,
        shown: &Shown<'_>,
        request: impl FnOnce(&aspis_token::Word) -> Option<Request>,
    ) -> Result<(Login, Now), Denied> {
        let today = self.node.date();
        let Some(checker) = &self.checker else {
            return Err(rejected(TokenProblem::UNKNOWN_ISSUER));
        };
        if let Some(date) = today
            && self.tokens.used.is_stuck(date)
        {
            let word = self.node.random().ok_or_else(|| later(Away::Gone, AGAIN))?;
            self.tokens.used.begin_anew(word);
            self.counts.words += 1;
        }
        let hash = TokenHash::of(shown.wit.as_bytes());
        let program: Arc<WorkloadToken> = match self.tokens.workload.find(&hash) {
            Some(known) => known,
            None => {
                let new = checker.workload_token(shown.wit.as_bytes(), today);
                let new = Arc::new(new.map_err(token)?);
                self.tokens.workload.keep(hash, new.clone());
                new
            }
        };
        let person: Option<Arc<AccessToken>> = match &shown.access {
            None => None,
            Some(text) => {
                let hash = TokenHash::of(text.as_bytes());
                Some(match self.tokens.access.find(&hash) {
                    Some(known) => known,
                    None => {
                        let new = checker.access_token(text.as_bytes(), today);
                        let new = Arc::new(new.map_err(token)?);
                        self.tokens.access.keep(hash, new.clone());
                        new
                    }
                })
            }
        };
        let forgotten = self.tokens.used.forgotten();
        let request = request(forgotten.word()).ok_or_else(|| rejected(TokenProblem::BAD_PROOF))?;
        // This looks at both tokens once more, for those that were remembered.
        let proof = checker
            .proof(
                shown.proof.as_bytes(),
                &program,
                person.as_deref(),
                &request,
                forgotten,
                today,
            )
            .map_err(token)?;
        let today = today.ok_or_else(|| rejected(TokenProblem::OTHER))?;
        self.tokens
            .used
            .take(proof, grant, today)
            .map_err(|e| match e {
                NotTaken::Used => rejected(TokenProblem::BAD_PROOF),
                NotTaken::Full => full(self.config.bounds.proofs_of_one),
            })?;
        let end = person
            .as_ref()
            .map_or(u64::MAX, |t| t.end())
            .min(program.end());
        let left = today.left(end).saturating_mul(SECOND);
        let login = Login {
            program: *program.program().id(),
            signers: [
                Some(*program.signer()),
                person.as_ref().map(|t| *t.signer()),
            ],
            person,
            ends: self.after(self.node.now(), left),
        };
        Ok((login, today))
    }

    /// Asks the whole question for a bind or a renewal.
    fn decide(
        &mut self,
        started: u64,
        tree: Tree,
        login: &Login,
        what: &What,
    ) -> Result<Yes, Denied> {
        let mut question = Question::new(what.meta, &what.granted);
        // Each turn has an answer to a part, or halves the parts.
        loop {
            self.is_in_time(started)?;
            self.counts.batches += 1;
            let began = self.node.now();
            let answer = put(
                &mut self.things,
                &mut self.pdp,
                &mut self.room,
                &self.issuer,
                login,
                what,
                &mut question,
                tree.epoch,
            );
            match answer {
                Ok(None) => {}
                Ok(Some(answer)) => return answer.map_err(no),
                Err(away) => {
                    self.put_off(away, began);
                    let (wait, why) = self.wait(self.node.now()).unwrap_or((AGAIN, away));
                    return Err(later(why, wait));
                }
            }
        }
    }

    /// Whether the program itself is still one of the realm's. The policy
    /// decision point isn't told of it, so it can't say.
    fn is_principal(&mut self, tree: Tree, program: &ObjectId) -> Result<(), Denied> {
        self.counts.looks += 1;
        let began = self.node.now();
        match self.pdp.fates(0, &[principal(program)]) {
            Ok(got) => match got.fates.first() {
                Some(&Fate::SAME | &Fate::CHANGED) if got.epoch == tree.epoch.get() => Ok(()),
                Some(&Fate::SAME | &Fate::CHANGED) => {
                    self.other_tree();
                    Err(later(Away::Overloaded(SHORTEST_WAIT), SHORTEST_WAIT))
                }
                _ => Err(refused(None)),
            },
            Err(away) => {
                self.put_off(away, began);
                let (wait, why) = self.wait(self.node.now()).unwrap_or((AGAIN, away));
                Err(later(why, wait))
            }
        }
    }

    fn bind<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<(Decision, Coming), Denied> {
        let plain = bind::Request {
            credentials: None,
            ..req.clone()
        };
        let Some(credentials) = &req.credentials else {
            if !grant.role.is_some_and(|r| self.config.trusted.contains(&r)) {
                return Err(refused(None));
            }
            let decision = Bootstrap.authorize(grant, &plain, served, objects)?;
            return Ok((decision, Coming::Trusted));
        };
        let started = self.node.now();
        // Whether the object is there is told to nobody whose tokens weren't
        // looked at.
        let hiding = Hiding {
            objects,
            is_there: Cell::new(false),
        };
        let decision = Bootstrap.authorize(grant, &plain, served, &hiding)?;
        let Credentials::Tokens(shown) = credentials else {
            return Err(rejected(TokenProblem::OTHER));
        };
        // Nobody checks the tokens of another node's client yet.
        let (Object::Id(id), false) = (decision.object, grant.remote) else {
            return Err(refused(None));
        };
        let meta = served
            .get(usize::from(decision.served))
            .ok_or_else(|| refused(None))?
            .meta;
        let object = ObjectId::from_octets(id);
        let audience = Bind::new(
            object,
            ObjectId::from_octets(meta.id),
            meta.major,
            req.minimum_minor,
        )
        .ok_or_else(|| rejected(TokenProblem::WRONG_AUDIENCE))?;
        let tree = self.settle(started)?;
        let bound = self.rows.iter().filter(|r| r.came.is_some()).count();
        if bound >= self.config.bounds.sessions {
            return Err(full(self.config.bounds.sessions));
        }
        let groups: Option<Vec<_>> = req.groups.as_ref().map(|g| g.iter().collect());
        let (login, _) = self.check(grant.number, shown, |word| {
            let groups: Option<Vec<&str>> =
                groups.as_ref().map(|g| g.iter().map(|g| &**g).collect());
            Request::bind(audience, *word, groups.as_deref(), &req.label)
        })?;
        self.is_in_time(started)?;
        self.is_principal(tree, &login.program)?;
        if !hiding.is_there.get() {
            return Err(no_such_object());
        }
        let what = What {
            object,
            meta,
            granted: decision.granted,
        };
        let yes = self.decide(started, tree, &login, &what)?;
        if !self.paths.fits(&[], &tags(&login, &yes)) {
            return Err(full(self.config.bounds.tags));
        }
        let came = Came {
            grant: grant.number,
            bind: audience,
        };
        Ok((decision, Coming::Bound(Box::new((login, came, what, yes)))))
    }

    /// Makes the row of a session that was opened. False if there is no room
    /// for what it rests on.
    fn open(&mut self, id: SessionId, number: u64, login: Login, came: Came, what: What) -> usize {
        self.next_login += 1;
        self.logins.insert(self.next_login, login);
        self.rows.push(Row {
            id,
            login: self.next_login,
            number: Some(number),
            came: Some(came),
            what: Some(what),
            tags: Vec::new(),
            named: Vec::new(),
            at: 0,
            seen: 0,
            looked: 0,
            ask: true,
            first: false,
            since: None,
            question: None,
            expires: None,
            over: None,
            used: 0,
        });
        self.rows.len() - 1
    }

    /// This session is the last one that was used.
    fn use_one(&mut self, i: usize) {
        self.uses += 1;
        self.rows[i].used = self.uses;
    }

    /// Ends the sessions that whoever has this login used longest ago, while
    /// there are more of them than one may have
    /// ([`Bounds::sessions_of_one`](crate::Bounds::sessions_of_one)). So nobody
    /// takes the places of others by leaving sessions open.
    fn make_room(&mut self, login: u64) {
        let Some(subject) = self.logins.get(&login).map(Login::subject) else {
            return;
        };
        loop {
            let logins = &self.logins;
            let is_theirs = |r: &Row| {
                r.over.is_none() && logins.get(&r.login).is_some_and(|l| l.subject() == subject)
            };
            let mut theirs: Vec<_> = self.rows.iter_mut().filter(|r| is_theirs(r)).collect();
            if theirs.len() <= self.config.bounds.sessions_of_one.max(1) {
                return;
            }
            let Some(oldest) = theirs.iter_mut().min_by_key(|r| r.used) else {
                return;
            };
            self.counts.made_room += u64::from(oldest.end(SessionEnd::EXPIRED));
        }
    }

    fn renewed<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Session,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        let ended = |reason| {
            Denied::Error(RpcError::SessionEnded(detail::SessionEnded {
                reason,
                unknown_: Unknown::default(),
            }))
        };
        let started = self.node.now();
        let Credentials::Tokens(shown) = shown else {
            return Err(rejected(TokenProblem::OTHER));
        };
        let i = self.row(id).ok_or_else(|| ended(SessionEnd::UNKNOWN))?;
        let (Some(came), Some(what), login) =
            (self.rows[i].came, self.rows[i].what, self.rows[i].login)
        else {
            return Err(refused(None));
        };
        if came.grant != grant.number || self.rows[i].number != Some(session.number) {
            return Err(ended(SessionEnd::UNKNOWN));
        }
        // First what became of the session's own paths. A new token brings
        // nobody back.
        let tree = loop {
            let tree = self.settle(started)?;
            self.time(self.node.now());
            if let Some((why, _)) = self.rows[i].over {
                return Err(ended(why));
            }
            if self.rows[i].seen == self.tree_number {
                break tree;
            }
            self.is_in_time(started)?;
            let began = self.node.now();
            if let Err(away) = self.look(Some(i)) {
                self.put_off(away, began);
            }
        };
        let (new, _) = self.check(grant.number, shown, |word| {
            Some(Request::renew(came.bind, *word, session.number))
        })?;
        let same = self.logins.get(&login).is_some_and(|old| {
            let person = |l: &Login| l.person.as_ref().map(|t| *t.person());
            old.program == new.program && person(old) == person(&new)
        });
        if !same {
            return Err(refused(None));
        }
        let yes = self.decide(started, tree, &new, &what)?;
        let ends = new.ends;
        let old = self.logins.insert(login, new);
        if !self.tag(i, &yes) {
            if let Some(old) = old {
                self.logins.insert(login, old);
            }
            return Err(full(self.config.bounds.tags));
        }
        // The sessions that its methods made act with the new token now.
        let now = self.node.now();
        for (j, row) in self.rows.iter_mut().enumerate() {
            if j != i && row.login == login && row.what.is_some() && row.over.is_none() {
                row.mark(now);
            }
        }
        self.counts.renewed += 1;
        Ok(ends)
    }
}

/// Every path that a session rests on, its subject's and its program's first.
fn tags(login: &Login, yes: &Yes) -> Vec<TreeKey> {
    let own = [login.subject(), login.program].map(|id| principal(&id));
    let others = yes.paths.iter().filter(|k| !own.contains(k));
    own.iter().chain(others).copied().collect()
}

/// Puts one batch of a question about an object, as the object is now.
#[expect(
    clippy::too_many_arguments,
    reason = "each is another field of the enforcer"
)]
fn put(
    things: &mut dyn Things,
    pdp: &mut dyn Pdp,
    room: &mut [u8],
    issuer: &str,
    login: &Login,
    what: &What,
    question: &mut Question,
    tree: NonZeroU64,
) -> Result<Option<Result<Yes, No>>, Away> {
    let who = Who {
        subject: login.subject(),
        token: login.person.as_deref(),
        issuer,
    };
    // An object that is gone, or that shows itself as another, may be used by
    // nobody.
    let mut answer = Ok(Some(Err(No::Hidden)));
    things.show(&what.object, &mut |resource| {
        if resource.id() == what.object {
            answer = question.ask(pdp, room, &who, resource, tree);
        }
    });
    answer
}

impl<N: Node, P: Pdp, T: Things> Enforcer<N, P, T> {
    /// Whether the next request on this session goes on
    /// ([`Authorizer::goes_on`]).
    fn may_go_on(&mut self, id: SessionId, session: &Session) -> GoesOn {
        // Before each request, whoever's it is: a manager whose clients all come
        // without tokens would note its changes forever.
        self.take_changes();
        // The minter's sessions are its spawner's, and no bind gives one.
        if session.of == Of::Minter || self.trusted.contains(&id) {
            return GoesOn::Yes;
        }
        // Only this node's root server gets one that the server gave out.
        if self
            .kept
            .is_some_and(|place| session.of == Of::Served(place))
            && !session.remote
        {
            return GoesOn::Yes;
        }
        let Some(i) = self.row(id) else {
            return GoesOn::Over(SessionEnd::UNKNOWN);
        };
        let started = self.node.now();
        if self.rows[i].number.is_none() {
            // The first use of a session that a method made.
            let meta = match session.of {
                Of::Served(place) => self.served.get(usize::from(place)).map(|s| s.meta),
                Of::Minter => None,
            };
            let (Object::Id(object), Some(meta)) = (session.object, meta) else {
                return GoesOn::Over(SessionEnd::REVOKED);
            };
            let row = &mut self.rows[i];
            row.number = Some(session.number);
            row.what = Some(What {
                object: ObjectId::from_octets(object),
                meta,
                granted: session.granted,
            });
            row.mark(started);
        }
        if self.rows[i].number != Some(session.number) {
            return GoesOn::Over(SessionEnd::UNKNOWN);
        }
        if session.remote {
            return GoesOn::Over(SessionEnd::REVOKED);
        }
        for _ in 0..CALLS {
            let now = self.node.now();
            self.listen(now);
            self.time(now);
            if let Some((why, _)) = self.rows[i].over {
                return GoesOn::Over(why);
            }
            if self.is_heard() && self.rows[i].is_clear(self.tree_number, now) {
                return GoesOn::Yes;
            }
            if let Some((wait, _)) = self.wait(now) {
                return GoesOn::NotNow(wait.max(SHORTEST_WAIT));
            }
            if now >= self.after(started, USE) {
                break;
            }
            self.advance(Some(i));
        }
        GoesOn::NotNow(SHORTEST_WAIT)
    }
}

impl<N: Node, P: Pdp, T: Things> Authorizer for Enforcer<N, P, T> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        self.coming = None;
        if self.served.len() != served.len() {
            self.served = served.to_vec();
        }
        let (decision, coming) = self.bind(grant, req, served, objects)?;
        if self.kept == Some(decision.served) {
            return Err(refused(None));
        }
        self.coming = Some(coming);
        Ok(decision)
    }

    fn word(&self) -> Option<[u8; WORD_LEN]> {
        Some(*self.tokens.used.forgotten().word().octets())
    }

    fn opened(&mut self, id: SessionId, session: &Session) -> Option<u64> {
        // Should the server have kept quiet about an end, that is made good.
        self.ended(id);
        match self.coming.take()? {
            Coming::Trusted => {
                self.trusted.push(id);
                None
            }
            Coming::Bound(all) => {
                let (login, came, what, yes) = *all;
                let ends = login.ends;
                let i = self.open(id, session.number, login, came, what);
                if self.tag(i, &yes) {
                    self.counts.opened += 1;
                } else {
                    self.counts.no_room += u64::from(self.rows[i].end(SessionEnd::REVOKED));
                }
                self.use_one(i);
                let login = self.rows[i].login;
                self.make_room(login);
                Some(ends)
            }
        }
    }

    fn not_opened(&mut self) {
        self.coming = None;
    }

    fn issued(&mut self, id: SessionId, through: SessionId) {
        self.ended(id);
        if self.trusted.contains(&through) {
            self.trusted.push(id);
            return;
        }
        // Without a row it may do nothing.
        let Some(from) = self.row(through) else {
            return;
        };
        let (own, login) = (self.rows[from].tags.get(..OWN), self.rows[from].login);
        let keys: Vec<TreeKey> = own
            .unwrap_or_default()
            .iter()
            .filter_map(|p| self.paths.get(*p).copied())
            .collect();
        let Ok(tags) = self.paths.replace(&[], &keys) else {
            return;
        };
        let from = &self.rows[from];
        let row = Row {
            id,
            login,
            number: None,
            came: None,
            what: None,
            named: alloc::vec![false; tags.len()],
            tags,
            at: from.at,
            seen: from.seen,
            looked: 0,
            ask: false,
            first: false,
            since: from.since.filter(|_| from.seen != self.tree_number),
            question: None,
            expires: None,
            over: from.over.map(|(why, _)| (why, false)),
            used: 0,
        };
        self.rows.push(row);
        self.use_one(self.rows.len() - 1);
        self.make_room(login);
    }

    fn ended(&mut self, id: SessionId) {
        self.trusted.retain(|t| *t != id);
        if let Some(i) = self.row(id) {
            let row = self.rows.swap_remove(i);
            self.paths.release(&row.tags);
            if !self.rows.iter().any(|r| r.login == row.login) {
                self.logins.remove(&row.login);
            }
        }
    }

    fn goes_on(&mut self, id: SessionId, session: &Session) -> GoesOn {
        let said = self.may_go_on(id, session);
        if said == GoesOn::Yes {
            let row = self.row(id);
            if let Some(i) = row {
                self.use_one(i);
            }
            let login = row.and_then(|i| self.logins.get(&self.rows[i].login));
            let subject = login.map(Login::subject);
            self.things.uses(subject.as_ref());
        }
        said
    }

    fn renew<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Session,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        self.renewed(grant, id, session, shown)
    }

    fn due(&self) -> Option<u64> {
        if self.rows.is_empty() {
            return None;
        }
        if self.rows.iter().any(|r| matches!(r.over, Some((_, false)))) {
            return Some(0);
        }
        let timing = self.config.timing;
        let after = |from: u64, ns| from.saturating_add(timing.counts(ns));
        let not_before = self.not_before.map_or(0, |(until, _)| until);
        let mut due = after(self.listened, LISTEN);
        let link = self.pdp.heard();
        let tree = self.tree.as_ref();
        let is_settled = self.is_heard() && tree.is_some_and(|t| Some(t.heard) == link);
        if !is_settled || self.rows.iter().any(|r| r.waits(self.tree_number)) {
            due = due.min(not_before);
        }
        if let Some(tree) = tree {
            due = due.min(tree.stale).min(tree.refresh.max(not_before));
        }
        if let Some(since) = self.news {
            due = due.min(after(since, ANSWER));
        }
        for row in self.rows.iter().filter(|r| r.over.is_none()) {
            let tokens = self.logins.get(&row.login).map_or(0, |l| l.ends);
            due = due.min(tokens);
            if let Some(since) = row.since {
                due = due.min(after(since, ANSWER));
            }
            if let Some(e) = row.expires {
                due = due.min(if row.ask { after(e, AFTER_EXPIRY) } else { e });
            }
        }
        Some(due)
    }

    fn tend(&mut self, _: u64) -> Option<(SessionId, SessionEnd)> {
        let now = self.node.now();
        self.listened = now;
        self.listen(now);
        self.time(now);
        let has_news = |rows: &[Row]| rows.iter().any(|r| matches!(r.over, Some((_, false))));
        if !has_news(&self.rows) && !self.rows.is_empty() && self.wait(now).is_none() {
            self.advance(None);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|r| matches!(r.over, Some((_, false))))?;
        let why = row.over.map(|(why, _)| why)?;
        row.over = Some((why, true));
        Some((row.id, why))
    }
}
