// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: [`Town`], a small realm with a policy decision point
//! that can be slow, wrong or dead, and [`Desk`], a server of files and
//! directories that has an [`Enforcer`], over the call runtime's registry.
//!
//! The keys are aspis-x509's committed test keys, which protect nothing. Every
//! signature here is real. The tokens are kept, since a signature takes long.

#![allow(dead_code)]

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    rc::Rc,
    sync::{LazyLock, Mutex},
};

use aspis_authzen::{Attributes, Entity, Resource, Semantic, TreeKey};
use aspis_call::{
    authorize::{Authorizer, Binder, GoesOn, Objects},
    badge::Badge,
    grants::Minter,
    limits::{Limits, Served, Tables, Timing},
    session::{Attached, Lookup, Object, Registry, SessionId},
    testing::port::{Cap, Ledger},
};
use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_enforce::{
    Away, Bounds, Config, Enforcer, Fates, Heard, Newest, Node, Pdp, Realm, Things, principal,
};
use aspis_interfaces::aspis::{
    bind::{
        grants::v1::{self as minter, Server as _},
        v1::{self as bind, Server as _},
    },
    pdp::v1::types::Fate,
};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_policy::request;
use aspis_token::{
    AccessSpec, Bind, Login, Now, ProofSpec, Request, Scopes, Thumbprint, Token, TokenId, Unsigned,
    Word, WorkloadSpec,
};
use aspis_x509::{Identity, RealmDomain};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{Ctx, FailKind, SessionState},
    error::RpcError,
    meta::{BodyMeta, InterfaceMeta, MethodMeta},
    rpc::v1::types::SessionEnd,
    view::{Seq, Str, Unknown},
};

/// aspis-crypto's test reader: hex, base64 and the JSON vector files.
#[path = "../../../crypto/tests/common/mod.rs"]
pub mod vectors;

pub const HZ: u64 = 1_000_000;
/// 2026-12-25T12:00:00Z.
pub const NOON: u64 = 1_798_200_000;

pub const TOKEN_KEY: &str = "spare";
pub const NEXT_TOKEN_KEY: &str = "next-root";

static KEYS: LazyLock<BTreeMap<String, (Vec<u8>, CompositeVerifyingKey)>> = LazyLock::new(|| {
    vectors::vectors(include_str!("../../../x509/tests/data/keys.json"))
        .get("keys")
        .as_array()
        .iter()
        .map(|k| {
            let octets = |field| vectors::hex(k.get(field).as_str());
            let public = CompositeVerifyingKey::from_bytes(&octets("public")).unwrap();
            (k.get("name").as_str().into(), (octets("private"), public))
        })
        .collect()
});

pub fn public(name: &str) -> &'static CompositeVerifyingKey {
    &KEYS[name].1
}

/// Tokens by what they say, so that no text is signed twice.
type Signed = HashMap<(Vec<u8>, String), Token>;
static SIGNED: LazyLock<Mutex<Signed>> = LazyLock::new(Mutex::default);

pub fn sign(unsigned: Unsigned, key: &str) -> Token {
    let hash = unsigned.prehash().to_vec();
    let name = (hash, key.to_string());
    if let Some(token) = SIGNED.lock().unwrap().get(&name) {
        return token.clone();
    }
    let (octets, public) = &KEYS[key];
    let private = CompositeSigningKey::from_bytes(octets, public).unwrap();
    let signature = private.sign_prehashed(&unsigned.prehash(), b"", &[7; RANDOMNESS_LEN]);
    let token = unsigned.finish(&signature.unwrap()).unwrap();
    SIGNED.lock().unwrap().insert(name, token.clone());
    token
}

pub fn realm() -> RealmDomain {
    RealmDomain::parse("realm.test").unwrap()
}

/// An ID that a node minted, of this class.
pub fn id(class: Class, number: u64) -> ObjectId {
    ObjectId::from_parts(
        Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
        ObjectId::FIRST_MINTED + number,
        ObjectId::VERSION_1,
        class,
        Random::from_octets([1, 2, 3, 4, 5]),
    )
}

pub const ANN: u64 = 1;
pub const BOB: u64 = 2;
pub const CARL: u64 = 3;
/// Programs, with keys of their own.
pub const SHELL: u64 = 11;
pub const EDITOR: u64 = 12;
pub const THIS_NODE: u64 = 20;
/// People who own files and never bind.
pub const OWNERS_ONLY: [u64; 8] = [41, 42, 43, 44, 45, 46, 47, 48];
/// Groups.
pub const STAFF: u64 = 31;
pub const FRIENDS: u64 = 32;

pub fn person(n: u64) -> ObjectId {
    id(Class::PRINCIPAL, n)
}

pub fn file(n: u64) -> ObjectId {
    id(Class::DIRECTORY, 0x100 + n)
}

pub fn directory(n: u64) -> ObjectId {
    id(Class::DIRECTORY, 0x200 + n)
}

fn program_key(program: u64) -> &'static str {
    match program {
        SHELL => "workload",
        EDITOR => "server",
        _ => panic!("no such program"),
    }
}

// ---- The interface ---------------------------------------------------------

const fn method(number: u16, name: &'static str, groups: &'static [&'static str]) -> MethodMeta {
    let body = BodyMeta {
        max: 100,
        caps: 0,
        may_spill: false,
    };
    MethodMeta {
        number,
        name,
        since: 0,
        local: false,
        oneway: false,
        idempotent: false,
        readonly: false,
        groups,
        requires: Rights::NONE,
        is_static: false,
        request: body,
        reply: Some(body),
        stream: None,
    }
}

/// `reserved(0x7001)` of the class of interfaces.
fn interface_id() -> [u8; 32] {
    id(Class::INTERFACE, 0x7001).octets()
}

static FILES: LazyLock<InterfaceMeta> = LazyLock::new(|| InterfaceMeta {
    name: "org.example.file",
    id: interface_id(),
    major: 1,
    minor: 0,
    local: false,
    kernel: false,
    kernel_called: false,
    session_rights: Rights(10),
    grant_since: None,
    groups: &["read", "write"],
    methods: const {
        &[
            method(1, "get", &["read"]),
            method(2, "list", &["read"]),
            method(3, "put", &["write"]),
        ]
    },
});

/// An interface with 130 methods, so that a question takes three calls.
static MANY: LazyLock<InterfaceMeta> = LazyLock::new(|| {
    let methods: Vec<MethodMeta> = (1..=130)
        .map(|n| method(n, String::leak(format!("m{n}")), &["read"]))
        .collect();
    InterfaceMeta {
        name: "org.example.many",
        id: id(Class::INTERFACE, 0x7002).octets(),
        groups: &["read"],
        methods: methods.leak(),
        ..*FILES
    }
});

pub fn many() -> &'static InterfaceMeta {
    &MANY
}

pub fn files() -> &'static InterfaceMeta {
    &FILES
}

static SERVED: LazyLock<[Served; 2]> = LazyLock::new(|| {
    [&FILES, &MANY].map(|meta| Served {
        meta,
        highest_minor: 0,
    })
});

// ---- The town --------------------------------------------------------------

/// What became of a record.
#[derive(Clone, Copy, Debug, Default)]
pub struct Record {
    pub changed: u64,
    pub is_gone: bool,
    /// When it was revoked, and whether with a whole branch.
    pub revoked: Option<(u64, bool)>,
}

impl Record {
    pub fn is_good(&self) -> bool {
        !self.is_gone && self.revoked.is_none()
    }
}

/// A right that somebody was given.
#[derive(Clone, Copy, Debug)]
pub struct Right {
    pub path: TreeKey,
    /// A person or a group.
    pub who: ObjectId,
    /// A file, or a directory for all that is below it.
    pub on: ObjectId,
    pub writes: bool,
    /// The date at which it ends.
    pub until: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Member {
    pub path: TreeKey,
    pub group: ObjectId,
    pub who: ObjectId,
}

/// A file or a directory of the server's.
#[derive(Clone, Copy, Debug, Default)]
pub struct Thing {
    pub owner: Option<ObjectId>,
    pub parent: Option<ObjectId>,
}

/// What a yes rests on, by a plain reading of the town's rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Basis {
    pub paths: BTreeSet<TreeKey>,
    pub expires: Option<u64>,
}

/// A yes that the policy decision point gave to a whole batch.
#[derive(Clone, Debug)]
pub struct Told {
    pub subject: ObjectId,
    pub object: ObjectId,
    pub epoch: u64,
    pub at: u64,
    pub paths: BTreeSet<TreeKey>,
    /// Whom an attribute named.
    pub owner: Option<ObjectId>,
    /// Whether something was asked that writes.
    pub writes: bool,
}

/// What is different about the answer to one batch.
#[derive(Clone, Copy, Debug, Default)]
pub struct Said {
    /// It is from this epoch.
    pub epoch: Option<u64>,
    /// The right ends at this date.
    pub expires: Option<u64>,
    /// The question with this place is denied.
    pub denies: Option<usize>,
    /// Another tree comes just before it, in which this path changed.
    pub changes: Option<TreeKey>,
}

/// How the policy decision point does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    Well,
    /// Every call gets this.
    Says(Away),
    /// The process is gone.
    Dead,
}

#[derive(Debug)]
pub struct Town {
    pub now: u64,
    /// Seconds that the date is beside [`NOON`] and the count.
    pub shift: i64,
    pub uncertainty: u64,
    pub has_date: bool,
    pub words: u8,

    pub mood: Mood,
    /// How long each call takes, in counts.
    pub slow: u64,
    /// Which run of the policy decision point it is.
    pub run: u64,
    /// The run that the manager has a session with, and which session it is.
    pub link: Option<(u64, u64)>,
    pub links: u64,
    /// The session on which the newest tree was last asked for, and the
    /// epoch of the answer.
    pub asked_on: Option<(u64, u64)>,
    pub known: u64,
    /// How often it answered anything.
    pub answered: u64,
    pub count: u64,
    /// What changed before this epoch is forgotten.
    pub remembers: u64,
    /// Most questions in one batch.
    pub batch: usize,
    /// Every answer to a question can't be read.
    pub garbles: bool,
    /// It answers all but questions about what somebody may do.
    pub undecided: Option<Away>,
    /// What it says to the next batches, one after another.
    pub says: VecDeque<Said>,
    /// How often it did.
    pub garbled: u64,
    pub calls: Vec<&'static str>,
    /// Who used a session, each time that somebody did.
    pub used: Vec<Option<ObjectId>>,
    pub told: Vec<Told>,
    pub scopes: Vec<Vec<String>>,

    pub epoch: u64,
    pub root: [u8; 32],
    pub confirmed: u64,
    /// The authorization service confirms the tree all the time.
    pub confirms: bool,
    /// For how many seconds without that the realm lets a tree stand.
    pub staleness: u64,
    pub moves: u64,
    pub keys: Vec<&'static str>,
    pub records: BTreeMap<TreeKey, Record>,
    /// Whose record says that they are suspended.
    pub suspended: BTreeSet<ObjectId>,
    pub rules: u64,
    /// What was revoked, at which epoch, and whether with a branch.
    pub events: Vec<(u64, TreeKey, bool)>,
    /// The realm's policy asks whether a file's owner is still there.
    pub wants_owner: bool,
    pub rights: Vec<Right>,
    pub members: Vec<Member>,
    /// Where the policy decision point thinks each directory is.
    pub places: BTreeMap<ObjectId, Option<ObjectId>>,

    /// The server's own.
    pub things: BTreeMap<ObjectId, Thing>,
    /// It shows each as this one.
    pub shows: Option<ObjectId>,
    pub changed: VecDeque<ObjectId>,
}

/// A path that isn't a principal's.
pub fn path(number: u64) -> TreeKey {
    let mut octets = [0; 33];
    octets[0] = 1;
    octets[1..9].copy_from_slice(&number.to_be_bytes());
    TreeKey(octets)
}

/// The policy that owners may do everything with what is theirs, and the one
/// that gives rights.
pub const OWNERS: u64 = 1;
pub const RIGHTS: u64 = 2;

impl Town {
    pub fn new() -> Rc<RefCell<Self>> {
        let mut town = Self {
            now: 1_000 * HZ,
            shift: -1_000,
            uncertainty: 1,
            has_date: true,
            words: 0,
            mood: Mood::Well,
            slow: 0,
            run: 1,
            link: None,
            links: 0,
            asked_on: None,
            known: 0,
            answered: 0,
            count: 1,
            remembers: 0,
            batch: usize::MAX,
            garbles: false,
            undecided: None,
            says: VecDeque::new(),
            garbled: 0,
            calls: Vec::new(),
            used: Vec::new(),
            told: Vec::new(),
            scopes: Vec::new(),
            epoch: 5,
            root: [5; 32],
            confirmed: 1_000 * HZ,
            confirms: true,
            staleness: 600,
            moves: 0,
            keys: vec![TOKEN_KEY],
            records: BTreeMap::new(),
            suspended: BTreeSet::new(),
            rules: 1,
            events: Vec::new(),
            wants_owner: false,
            rights: Vec::new(),
            members: Vec::new(),
            places: BTreeMap::new(),
            things: BTreeMap::new(),
            shows: None,
            changed: VecDeque::new(),
        };
        let all = [ANN, BOB, CARL, SHELL, EDITOR, THIS_NODE];
        for n in all.into_iter().chain(OWNERS_ONLY) {
            town.put(principal(&person(n)));
        }
        for n in [OWNERS, RIGHTS] {
            town.put(path(n));
        }
        Rc::new(RefCell::new(town))
    }

    pub fn seconds(&self) -> u64 {
        (NOON + self.now / HZ)
            .checked_add_signed(self.shift)
            .unwrap()
    }

    /// Writes a record into the tree that is being made. What was revoked
    /// stays so, whatever is written.
    pub fn put(&mut self, path: TreeKey) {
        let changed = self.epoch;
        let record = self.records.entry(path).or_default();
        (record.changed, record.is_gone) = (changed, false);
    }

    pub fn remove(&mut self, path: TreeKey) {
        let epoch = self.epoch;
        let record = self.records.get_mut(&path).unwrap();
        (record.changed, record.is_gone) = (epoch, true);
    }

    pub fn revoke(&mut self, path: TreeKey, with_a_branch: bool) {
        let epoch = self.epoch;
        let record = self.records.get_mut(&path).unwrap();
        if record.revoked.is_none() {
            record.revoked = Some((epoch, with_a_branch));
            self.events.push((epoch, path, with_a_branch));
        }
    }

    /// Suspends somebody, or ends that. It is a change of the record, and no
    /// marker.
    pub fn suspend(&mut self, who: u64, is: bool) {
        let who = person(who);
        self.put(principal(&who));
        match is {
            true => self.suspended.insert(who),
            false => self.suspended.remove(&who),
        };
    }

    /// Another tree, with what `change` does to it.
    pub fn tree(&mut self, change: impl FnOnce(&mut Self)) {
        self.epoch += 1;
        change(self);
        self.root = [self.epoch as u8; 32];
        self.root[1] = self.run as u8;
        self.count += 1;
        self.confirmed = self.now;
    }

    /// The policy decision point starts again, and reads the whole tree. Only
    /// the server can tell it where directories are.
    pub fn restart(&mut self) {
        self.run += 1;
        self.count = 0;
        self.remembers = self.epoch;
        self.moves = 0;
        self.places.clear();
        self.link = None;
    }

    /// The server tells it that a directory is there.
    pub fn place(&mut self, directory: ObjectId, parent: Option<ObjectId>) {
        if self
            .places
            .insert(directory, parent)
            .is_some_and(|old| old != parent)
        {
            self.moves += 1;
            self.count += 1;
        }
    }

    pub fn right(&mut self, number: u64, who: ObjectId, on: ObjectId, writes: bool) {
        self.put(path(number));
        self.rights.push(Right {
            path: path(number),
            who,
            on,
            writes,
            until: None,
        });
    }

    pub fn member(&mut self, number: u64, group: u64, who: u64) {
        self.put(path(number));
        self.members.push(Member {
            path: path(number),
            group: id(Class::PRINCIPAL, group),
            who: person(who),
        });
    }

    fn good(&self, path: &TreeKey) -> bool {
        self.records.get(path).is_some_and(Record::is_good)
    }

    /// Whether `who` may use `object` now, and on what that rests. `parents`
    /// are as the server says them. Somebody suspended may do nothing, and is
    /// an owner like any other.
    pub fn allows(
        &self,
        who: &ObjectId,
        object: &ObjectId,
        owner: Option<ObjectId>,
        parents: &[ObjectId],
        writes: bool,
    ) -> Option<Basis> {
        let mut basis = Basis::default();
        let subject = principal(who);
        if !self.good(&subject) || self.suspended.contains(who) {
            return None;
        }
        basis.paths.insert(subject);
        if let Some(owner) = owner {
            basis.paths.insert(principal(&owner));
            if self.wants_owner && !self.good(&principal(&owner)) {
                return None;
            }
            if owner == *who {
                basis.paths.insert(path(OWNERS));
                return Some(basis);
            }
        }
        // All that is above, as far as the policy decision point knows.
        let mut above = vec![*object];
        let mut next: Vec<ObjectId> = parents.to_vec();
        while let Some(directory) = next.pop() {
            let Some(parent) = self.places.get(&directory) else {
                // One that it doesn't know. All is denied.
                return None;
            };
            above.push(directory);
            next.extend(*parent);
        }
        let mut found = false;
        for right in &self.rights {
            let is_now = right.until.is_none_or(|until| self.seconds() < until);
            if !above.contains(&right.on) || (writes && !right.writes) || !is_now {
                continue;
            }
            let through: Vec<_> = self
                .members
                .iter()
                .filter(|m| m.group == right.who && m.who == *who && self.good(&m.path))
                .collect();
            if !self.good(&right.path) || (right.who != *who && through.is_empty()) {
                continue;
            }
            found = true;
            basis.paths.insert(path(RIGHTS));
            basis.paths.insert(right.path);
            basis.paths.extend(through.iter().map(|m| m.path));
            basis.expires = match (basis.expires, right.until) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        found.then_some(basis)
    }

    /// The same for a file of the server's, as it is now.
    pub fn may(&self, who: &ObjectId, object: &ObjectId, writes: bool) -> Option<Basis> {
        let thing = self.things.get(object)?;
        let parents: Vec<_> = thing.parent.into_iter().collect();
        self.allows(who, object, thing.owner, &parents, writes)
    }

    pub fn fate(&self, since: u64, path: &TreeKey) -> Fate {
        let Some(record) = self.records.get(path) else {
            return Fate::GONE;
        };
        match record.revoked {
            Some((at, _)) if at <= since => Fate::WAS_REVOKED,
            Some((_, true)) => Fate::REVOKED_ABOVE,
            Some((_, false)) => Fate::REVOKED,
            None if record.is_gone => Fate::GONE,
            None if record.changed > since || since < self.remembers => Fate::CHANGED,
            None => Fate::SAME,
        }
    }

    // ---- The policy decision point's calls.

    fn call(&mut self, name: &'static str) -> Result<(), Away> {
        self.calls.push(name);
        self.now += self.slow;
        match self.mood {
            Mood::Dead => {
                self.link = None;
                Err(Away::Gone)
            }
            _ if self.link.is_none_or(|(run, _)| run != self.run) => {
                self.link = None;
                Err(Away::Gone)
            }
            Mood::Says(away) => Err(away),
            Mood::Well => {
                self.answered += 1;
                Ok(())
            }
        }
    }

    fn evaluate(&mut self, text: &str) -> Result<String, Away> {
        self.call("evaluations")?;
        if let Some(away) = self.undecided {
            return Err(away);
        }
        let said = self.says.pop_front().unwrap_or_default();
        if let Some(path) = said.changes {
            self.tree(|t| t.put(path));
        }
        let asked = request::evaluations(text).expect("the request can be read");
        assert_eq!(asked.semantic, Semantic::DenyOnFirstDeny);
        if asked.questions.len() > self.batch {
            return Err(Away::Limit);
        }
        if self.garbles {
            self.garbled += 1;
            return Ok("{}".into());
        }
        if let Some(token) = &asked.context.token {
            assert_eq!(token.iss, "https://realm.test");
            self.scopes.push(token.scopes.clone());
        }
        let mut out = String::from("{\"evaluations\":[");
        let mut all = BTreeSet::new();
        let mut is_whole = true;
        let mut named = None;
        for (i, question) in asked.questions.iter().enumerate() {
            let object = question.resource.object.id;
            let owner = question
                .resource
                .attributes
                .iter()
                .find(|a| a.name == "owner");
            let owner = owner.map(|a| request::named(a.value).unwrap().id);
            named = owner;
            let parents: Vec<_> = question.resource.parents.iter().map(|p| p.id).collect();
            let writes = question.action.ends_with("/put");
            // Without a token, the realm's ceiling denies.
            let yes = asked
                .context
                .token
                .as_ref()
                .and_then(|_| self.allows(&asked.subject, &object, owner, &parents, writes));
            if i > 0 {
                out.push(',');
            }
            let yes = yes.filter(|_| said.denies != Some(i));
            let Some(basis) = yes else {
                out.push_str("{\"decision\":false}");
                is_whole = false;
                break;
            };
            let hex = |p: &TreeKey| p.0.iter().map(|o| format!("{o:02x}")).collect::<String>();
            let policies = [path(OWNERS), path(RIGHTS)];
            let list = |wanted: bool| {
                let some = basis
                    .paths
                    .iter()
                    .filter(|p| policies.contains(p) == wanted);
                some.map(|p| format!("\"{}\"", hex(p)))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let expires = said
                .expires
                .or(basis.expires)
                .map_or(String::new(), |e| format!(",\"expires\":\"{e}\""));
            out.push_str(&format!(
                "{{\"decision\":true,\"context\":{{\"aspis\":{{\"policies\":[{}],\"depends\":[{}],\
                 \"epoch\":\"{}\"{expires}}}}}}}",
                list(true),
                list(false),
                said.epoch.unwrap_or(self.epoch),
            ));
            all.extend(basis.paths);
        }
        out.push_str("]}");
        if is_whole {
            self.told.push(Told {
                subject: asked.subject,
                object: asked.questions[0].resource.object.id,
                epoch: self.epoch,
                at: self.now,
                paths: all,
                owner: named,
                writes: asked.questions.iter().any(|q| q.action.ends_with("/put")),
            });
        }
        Ok(out)
    }
}

/// The town, as the enforcer sees it.
#[derive(Clone, Debug)]
pub struct Eyes(pub Rc<RefCell<Town>>, pub String);

impl Node for Eyes {
    fn now(&self) -> u64 {
        self.0.borrow().now
    }

    fn date(&mut self) -> Option<Now> {
        let town = self.0.borrow();
        town.has_date
            .then(|| Now::new(town.seconds(), town.uncertainty))?
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        let mut town = self.0.borrow_mut();
        town.words += 1;
        Some([town.words; 16])
    }
}

impl Pdp for Eyes {
    fn heard(&self) -> Option<Heard> {
        let town = self.0.borrow();
        let (_, link) = town.link?;
        Some(Heard {
            link,
            count: town.count,
        })
    }

    fn connect(&mut self) -> Result<(), Away> {
        let mut town = self.0.borrow_mut();
        if town.link.is_none() && town.mood != Mood::Dead {
            town.links += 1;
            town.link = Some((town.run, town.links));
        }
        town.call("connect")
    }

    fn newest(&mut self) -> Result<Newest, Away> {
        let mut town = self.0.borrow_mut();
        town.call("newest")?;
        (town.asked_on, town.known) = (town.link, town.epoch);
        if town.confirms {
            town.confirmed = town.now;
        }
        Ok(Newest {
            epoch: town.epoch,
            root: town.root,
            age: (town.now - town.confirmed) * (1_000_000_000 / HZ),
            staleness: town.staleness * 1_000_000_000,
            moves: town.moves,
        })
    }

    fn realm(&mut self) -> Result<Realm, Away> {
        let mut town = self.0.borrow_mut();
        town.call("realm")?;
        Ok(Realm {
            epoch: town.epoch,
            domain: realm().to_string(),
            keys: town
                .keys
                .iter()
                .map(|k| public(k).to_bytes().to_vec())
                .collect(),
        })
    }

    fn fates(&mut self, since: u64, paths: &[TreeKey]) -> Result<Fates, Away> {
        assert!((1..=512).contains(&paths.len()));
        let mut town = self.0.borrow_mut();
        town.call("fates")?;
        if since > town.epoch {
            return Err(Away::Stale(1_000_000_000));
        }
        Ok(Fates {
            epoch: town.epoch,
            rules: town.rules > since,
            fates: paths.iter().map(|p| town.fate(since, p)).collect(),
        })
    }

    fn evaluations(&mut self, request: &str) -> Result<&str, Away> {
        self.1 = self.0.borrow_mut().evaluate(request)?;
        Ok(&self.1)
    }
}

struct Shown {
    id: ObjectId,
    thing: Thing,
    parents: Vec<Entity<'static>>,
}

impl Resource for Shown {
    fn kind(&self) -> &str {
        "org.example.file"
    }

    fn id(&self) -> ObjectId {
        self.id
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        if let Some(id) = self.thing.owner {
            w.entity(
                "owner",
                Entity {
                    kind: "aspis.principal",
                    id,
                },
            );
        }
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.parents
    }
}

impl Things for Eyes {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        let thing = self.0.borrow().things.get(object).copied();
        let Some(thing) = thing else { return false };
        let shows = self.0.borrow().shows;
        let parent = |id| Entity {
            kind: "org.example.directory",
            id,
        };
        see(&Shown {
            id: shows.unwrap_or(*object),
            thing,
            parents: thing.parent.into_iter().map(parent).collect(),
        });
        true
    }

    fn changed(&mut self) -> Option<ObjectId> {
        self.0.borrow_mut().changed.pop_front()
    }

    fn uses(&mut self, subject: Option<&ObjectId>) {
        self.0.borrow_mut().used.push(subject.copied());
    }
}

impl Objects for Eyes {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let id = ObjectId::from_octets(*object?);
        let is_there = self.0.borrow().things.contains_key(&id);
        is_there.then(|| Object::Id(id.octets()))
    }
}

// ---- The server ------------------------------------------------------------

type Reg = Registry<Cap, 16, 17, 66>;
type Guard = Enforcer<Eyes, Eyes, Eyes>;

/// Nothing hangs on a badge here but the enforcer.
struct Hears<'a>(&'a mut Guard, &'a mut Vec<(SessionId, SessionEnd)>);

impl<const A: usize> Attached<Ledger, A> for Hears<'_> {
    fn drop_badge(
        &mut self,
        _: Badge,
        _: aspis_call::accounts::Payer,
        _: &mut aspis_call::accounts::Accounts<A>,
        _: &Ledger,
    ) {
    }

    fn end_session(
        &mut self,
        session: SessionId,
        why: SessionEnd,
        _: aspis_call::accounts::Payer,
        _: &mut aspis_call::accounts::Accounts<A>,
        _: &Ledger,
    ) {
        self.0.ended(session);
        self.1.push((session, why));
    }
}

/// A session that a client has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Got {
    pub badge: Badge,
    pub id: SessionId,
    pub number: u64,
    /// The count at which it ends.
    pub ends: Option<u64>,
}

/// What a client binds with, all of which can be changed.
#[derive(Clone, Copy, Debug)]
pub struct Ask {
    pub grant: u32,
    /// Without one the program is there for itself.
    pub person: Option<u64>,
    pub program: u64,
    pub object: ObjectId,
    pub meta: &'static InterfaceMeta,
    pub groups: Option<&'static [&'static str]>,
    pub label: &'static str,
    /// What the proof says, where that is another thing.
    pub proof_groups: Option<Option<&'static [&'static str]>>,
    pub proof_label: Option<&'static str>,
    pub proof_word: Option<[u8; 16]>,
    pub proof_object: Option<ObjectId>,
    pub proof_key: Option<&'static str>,
    /// The program's own key, if it isn't the usual one. A program may have
    /// several, one for each of its instances.
    pub key: Option<&'static str>,
    /// Tells one proof from another.
    pub proof_id: Option<u64>,
    pub token_key: &'static str,
    /// How long the access token lives, in seconds, and which it is.
    pub life: u64,
    pub token_id: u8,
    /// When the tokens were issued, if not at [`NOON`] or the hour after.
    pub issued: Option<u64>,
}

impl Ask {
    pub fn new(person: u64, object: ObjectId) -> Self {
        Self {
            grant: 1,
            person: Some(person),
            program: SHELL,
            object,
            meta: files(),
            groups: Some(&["read"]),
            label: "client",
            proof_groups: None,
            proof_label: None,
            proof_word: None,
            proof_object: None,
            proof_key: None,
            key: None,
            proof_id: None,
            token_key: TOKEN_KEY,
            life: 600,
            token_id: 1,
            issued: None,
        }
    }
}

/// The texts of one request. aspis-provider's test `bind` has those of its own
/// tokens.
#[derive(Clone)]
pub struct Texts {
    pub access: Option<String>,
    pub wit: String,
    pub proof: String,
}

pub struct Desk {
    pub town: Rc<RefCell<Town>>,
    pub reg: Reg,
    pub port: Ledger,
    pub guard: Guard,
    pub ended: Vec<(SessionId, SessionEnd)>,
    proofs: u64,
}

pub fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn context(badge: Badge) -> Ctx<'static, Cap> {
    Ctx {
        session: SessionState {
            minor: 1,
            remote: false,
        },
        caps: &[],
        badge: badge.0,
        request_id: [1; 16],
        deadline: None,
    }
}

/// A client below the bootstrap line, by its role, and one that isn't.
pub const BELOW: u32 = 7;
pub const ABOVE: u32 = 8;

impl Desk {
    pub fn new(town: &Rc<RefCell<Town>>) -> Self {
        Self::with(town, Bounds::DEFAULT)
    }

    pub fn with(town: &Rc<RefCell<Town>>, bounds: Bounds) -> Self {
        let tables = Tables {
            grants: 16,
            accounts: 17,
            badges: 66,
            streams: 0,
            cells: 128,
            marks: 128,
        };
        let timing = Timing::at(HZ);
        let mut reg = Reg::new(&Limits::DEFAULT, &timing, tables, 0, &*SERVED).unwrap();
        reg.take_remote();
        let eyes = Eyes(town.clone(), String::new());
        let config = Config {
            timing,
            node: person(THIS_NODE),
            trusted: vec![BELOW],
            bounds,
        };
        let guard = Enforcer::new(config, eyes.clone(), eyes.clone(), eyes).unwrap();
        let mut desk = Self {
            town: town.clone(),
            reg,
            port: Ledger::new(),
            guard,
            ended: Vec::new(),
            proofs: 0,
        };
        // 1 and 2 may ask for anything, 3 names one file and lets its holder
        // read, 4 is below the bootstrap line, and 5 another node's.
        desk.mint(1, None, ABOVE, None, false);
        desk.mint(2, None, ABOVE, None, false);
        desk.mint(3, Some(file(1)), ABOVE, Some(&["read"]), false);
        desk.mint(4, None, BELOW, None, false);
        desk.mint(5, None, ABOVE, None, true);
        desk
    }

    fn mint(
        &mut self,
        number: u32,
        object: Option<ObjectId>,
        role: u32,
        groups: Option<&[&'static str]>,
        remote: bool,
    ) {
        let mut hears = Hears(&mut self.guard, &mut self.ended);
        let mut m = Minter::new(&mut self.reg, &self.port, &mut hears);
        let req = minter::methods::mint::Request {
            number,
            object: object.map(|o| o.octets()),
            role: Some(role),
            label: "client".into(),
            remote,
            unknown_: unknown(),
        };
        let cap = match m.mint(&context(Badge(0)), req).map(|r| r.grant) {
            Ok(CapArg::Move(cap)) => cap,
            Ok(_) => panic!("a copy"),
            Err(e) => panic!("no grant {number}: {e:?}"),
        };
        self.port.send(cap);
        let names: Option<Vec<Str<'_>>> =
            groups.map(|g| g.iter().map(|n| Str::Borrowed(n)).collect());
        for meta in [files(), many()] {
            let req = minter::methods::allow::Request {
                number,
                allows: minter::types::Allowed {
                    interface: meta.id,
                    major: 1,
                    groups: names.as_deref().map(Seq::Slice),
                    unknown_: unknown(),
                },
                unknown_: unknown(),
            };
            m.allow(&context(Badge(0)), req).map(|_| ()).unwrap();
        }
    }

    /// The tokens of a request, made now. `renews` is the session's number.
    pub fn texts(&mut self, ask: &Ask, renews: Option<u64>) -> Texts {
        let now = self.town.borrow().seconds();
        self.proofs += 1;
        // Tokens are issued by the hour, so that few have to be signed.
        let issued = ask.issued.unwrap_or(now - now % 300);
        let own_key = ask.key.unwrap_or(program_key(ask.program));
        let key = public(own_key);
        let wit = WorkloadSpec {
            program: &Identity::new(realm(), person(ask.program)),
            key,
            issued,
            life: 3_600,
            id: TokenId::from_random([ask.token_id; 16]),
        };
        let wit = sign(wit.unsigned(public(ask.token_key)).unwrap(), ask.token_key);
        let access = ask.person.map(|who| {
            let spec = AccessSpec {
                realm: &realm(),
                person: person(who),
                program: person(ask.program),
                key: Thumbprint::of(key),
                scopes: &Scopes::new(["org.example.file/1/*"]).unwrap(),
                login: Login::Passphrase,
                authenticated: issued - 100,
                issued,
                life: ask.life,
                id: TokenId::from_random([ask.token_id ^ 0x40; 16]),
            };
            sign(spec.unsigned(public(ask.token_key)).unwrap(), ask.token_key)
        });
        let word = ask.proof_word.unwrap_or(self.guard.word().unwrap());
        let word = Word::from_random(word);
        let object = ask.proof_object.unwrap_or(ask.object);
        let audience = Bind::new(object, ObjectId::from_octets(ask.meta.id), 1, 0).unwrap();
        let request = match renews {
            Some(number) => Request::renew(audience, word, number),
            None => {
                let groups = ask.proof_groups.unwrap_or(ask.groups);
                let label = ask.proof_label.unwrap_or(ask.label);
                Request::bind(audience, word, groups, label).unwrap()
            }
        };
        let mut name = [0; 16];
        name[..8].copy_from_slice(&ask.proof_id.unwrap_or(self.proofs).to_be_bytes());
        let proof = ProofSpec {
            request: &request,
            workload_token: wit.hash(),
            access_token: access.as_ref().map(Token::hash),
            issued: now,
            life: 60,
            id: TokenId::from_random(name),
        };
        let proof_key = ask.proof_key.unwrap_or(own_key);
        let proof = sign(proof.unsigned(public(proof_key)).unwrap(), proof_key);
        Texts {
            access: access.map(Token::into_string),
            wit: wit.into_string(),
            proof: proof.into_string(),
        }
    }

    /// Binds with tokens that are made now.
    pub fn bind(&mut self, ask: &Ask) -> Result<Got, String> {
        let texts = self.texts(ask, None);
        self.bind_with(ask, Some(&texts))
    }

    pub fn bind_with(&mut self, ask: &Ask, texts: Option<&Texts>) -> Result<Got, String> {
        let grant = self.reg.grant_of(ask.grant).unwrap();
        let groups: Option<Vec<Str<'_>>> = ask
            .groups
            .map(|g| g.iter().map(|n| Str::Borrowed(n)).collect());
        let req = bind::methods::bind::Request {
            object: Some(ask.object.octets()),
            interface: ask.meta.id,
            major: 1,
            minimum_minor: 0,
            groups: groups.as_deref().map(Seq::Slice),
            credentials: texts.map(shown),
            label: ask.label.into(),
            unknown_: unknown(),
        };
        let eyes = Eyes(self.town.clone(), String::new());
        let mut binder = Binder::new(&mut self.reg, &self.port, &mut self.guard, &eyes, grant);
        let context = context(Badge::grant(ask.grant));
        let got = match binder.bind(&context, req) {
            Ok(got) => {
                let CapArg::Move(cap) = got.session else {
                    panic!("the server keeps its own copy")
                };
                Ok((cap, got.number, got.ends))
            }
            Err(e) => Err(name(&e.kind)),
        };
        let (cap, number, ends) = got?;
        let badge = self.port.badge(self.port.send(cap)).unwrap();
        let (id, session) = self.reg.session_on(badge).unwrap();
        assert!(number.is_none_or(|n| n == session.number));
        Ok(Got {
            badge,
            id,
            number: session.number,
            ends,
        })
    }

    pub fn renew(&mut self, ask: &Ask, session: &Got) -> Result<u64, String> {
        let texts = self.texts(ask, Some(session.number));
        self.renew_with(ask.grant, session.number, &texts)
    }

    pub fn renew_with(&mut self, grant: u32, number: u64, texts: &Texts) -> Result<u64, String> {
        let id = self.reg.grant_of(grant).unwrap();
        let eyes = Eyes(self.town.clone(), String::new());
        let mut binder = Binder::new(&mut self.reg, &self.port, &mut self.guard, &eyes, id);
        let req = bind::methods::renew::Request {
            number,
            credentials: shown(texts),
            unknown_: unknown(),
        };
        let context = context(Badge::grant(grant));
        match binder.renew(&context, req) {
            Ok(got) => Ok(got.ends),
            Err(e) => Err(name(&e.kind)),
        }
    }

    /// A method on `through` gives a session on another object, if
    /// its client has room for one.
    pub fn issue(&mut self, through: &Got, object: Object) -> Option<Got> {
        let payer = self.reg.session(through.id).unwrap().payer;
        let made = self.reg.issue(
            payer,
            Some(payer),
            0,
            aspis_call::grants::Groups::Some(1),
            object,
            false,
            "made",
            &self.port,
        );
        let made = made.ok()?;
        self.guard.issued(made.session, through.id);
        Some(Got {
            badge: made.badge,
            id: made.session,
            number: self.reg.session(made.session).unwrap().number,
            ends: None,
        })
    }

    /// A session of what is served at this place, which the server gives out
    /// by itself.
    pub fn give(&mut self, served: u8, remote: bool) -> Got {
        let payer = aspis_call::accounts::Payer::SERVER;
        let groups = aspis_call::grants::Groups::All;
        let object = Object::Unnamed;
        let made = (self.reg).issue(
            payer, None, served, groups, object, remote, "root", &self.port,
        );
        let made = made.unwrap();
        Got {
            badge: made.badge,
            id: made.session,
            number: self.reg.session(made.session).unwrap().number,
            ends: None,
        }
    }

    /// A request on this session. None if it is no longer there.
    pub fn call(&mut self, session: &Got) -> GoesOn {
        let (id, row) = match self.reg.lookup(session.badge) {
            Lookup::Session(_) => self.reg.session_on(session.badge).unwrap(),
            Lookup::Ended(why) => return GoesOn::Over(why),
            _ => panic!("a session's badge"),
        };
        let answer = self.guard.goes_on(id, &row);
        if let GoesOn::Over(why) = answer {
            self.end(id, why);
        }
        answer
    }

    pub fn end(&mut self, id: SessionId, why: SessionEnd) {
        let mut hears = Hears(&mut self.guard, &mut self.ended);
        self.reg.end_session(id, why, &self.port, &mut hears);
    }

    pub fn close(&mut self, session: &Got) {
        let mut hears = Hears(&mut self.guard, &mut self.ended);
        self.reg.close_badge(session.badge, &self.port, &mut hears);
    }

    /// Whether the session is still there, by the server's own table.
    pub fn is_open(&self, session: &Got) -> bool {
        matches!(self.reg.lookup(session.badge), Lookup::Session(_))
    }

    pub fn why(&self, session: &Got) -> Option<SessionEnd> {
        match self.reg.lookup(session.badge) {
            Lookup::Ended(why) => Some(why),
            _ => None,
        }
    }

    /// The server's loop for so many seconds, in which no message comes: it
    /// sleeps until something is due.
    pub fn idle(&mut self, seconds: u64) {
        let until = self.town.borrow().now + seconds * HZ;
        let mut turns = 0;
        while let Some(due) = self.guard.due().filter(|due| *due <= until) {
            let now = {
                let mut town = self.town.borrow_mut();
                town.now = town.now.max(due);
                town.now
            };
            if let Some((id, why)) = self.guard.tend(now) {
                self.end(id, why);
            }
            turns += 1;
            assert!(turns < 1_000 + 50 * seconds, "the server never sleeps");
        }
        let mut town = self.town.borrow_mut();
        town.now = town.now.max(until);
    }
}

fn shown(texts: &Texts) -> bind::types::Credentials<'_> {
    bind::types::Credentials::Tokens(bind::types::Tokens {
        access: texts.access.as_ref().map(|t| Str::Borrowed(t)),
        wit: Str::Borrowed(&texts.wit),
        proof: Str::Borrowed(&texts.proof),
    })
}

/// An error's name, and with it what a client can learn from it.
fn name<E: core::fmt::Debug>(e: &FailKind<'_, E>) -> String {
    match e {
        FailKind::Rpc(RpcError::TokenRejected(d)) => format!("token_rejected {}", d.reason.0),
        FailKind::Rpc(RpcError::SessionEnded(d)) => format!("session_ended {}", d.reason.0),
        FailKind::Rpc(e) => e.name().unwrap().to_string(),
        FailKind::App(e) => panic!("aspis.bind has no error of its own: {e:?}"),
    }
}
