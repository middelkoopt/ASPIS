// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Who may do what with a directory** (ADR 0078, rule 6; C39a): the name
//! service with its real check, the real policy decision point, and the first
//! tree that the ceremony writes, on the model of the kernel. People show real
//! tokens. The directories are stored in memory.
//!
//! The policies that ship say two things of directories: an administrator may
//! look, list, change and describe on the root and so on all below it, and
//! nobody else may do anything.
//!
//! `NAMES_SEED` is the first seed of the seeded runs, and `KSCHED_RUNS_SCALE`
//! multiplies them.

mod common;
mod site;

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use aspis_call::{MAX_INLINE, grants::Groups, limits::Table, server::Issue, session::Object};
use aspis_checked_names::{
    Checked, Here, Told,
    limits::{BOUNDS, CHANGE},
};
use aspis_enforce::{Node as TheNode, client};
use aspis_interfaces::aspis::{
    base::v1::{self as base, methods as describing},
    bind::grants::v1::{self as grants, methods as minting},
    collection::v1::{self as collection, methods as listing},
    directory::v1::{self as directory, methods as m, types as t},
    lifecycle::v1::{self as lifecycle, methods::alive},
};
use aspis_names::{
    client::{Directory, Failed, From, Namespace, at_link, refused},
    resolve::{Answer, Error, Variables},
    server::{Directories, LIFECYCLE, LIMITS, Names, SERVED, TRUSTED_ROLE, WATCHED, turn},
    services::Services,
    start::{Authority, Start},
    testing::stored::Memory,
    tree::Tree,
};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Kernel as _, Long, LongParts, NotBound, Parts, Session, Space,
    TokenBinder, Turn, Until, Want,
    shown::{BODY_LEN, Bound, NotShown},
    testing::Thread,
};
use aspis_test_tree::{
    founded::{self, ADMINISTRATOR, DISMISSED, GUEST, PEOPLED, SHELL},
    papers::{DOMAIN, Keys},
    tokens::{Program, Signer},
};
use aspis_token::Now;
use common::{Flat, policy};
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    error::{CallError, Disposition, ErrorKind},
    meta::InterfaceMeta,
    view::{Bytes, Seq, Str, Unknown},
};
use site::{Copied, Site, T, again, ready};

const S: u64 = 1_000;
/// How long a person's token holds, in seconds: as long as one may.
const LIFE: u64 = 600;
const PAGES: usize = BODY_LEN.div_ceil(4_096);
/// The grant with the name service's role ([`site::GRANTS`]).
const GRANT: usize = 8;
/// The date at the count 0.
const START: u64 = 1_798_200_000;
/// What an administrator is given: all but `mount`.
const MOST: &[&str] = &["lookup", "list", "change"];

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn never() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

fn authority() -> Uuid {
    founded::founder().unwrap().authority()
}

/// The root, as everybody names it.
fn root() -> ObjectId {
    well_known::root_directory(authority()).unwrap()
}

/// The tree of this epoch.
fn tree(epoch: u64) -> Flat {
    let epochs = founded::epochs(&Keys::committed().unwrap()).unwrap();
    let mut tree = Flat::default();
    for record in &epochs[epoch as usize - 1].records {
        tree.put((*record.0, record.1.clone()));
    }
    tree
}

/// The node, whose date goes on with its count.
struct Dated {
    k: Thread,
    drawn: u8,
}

impl TheNode for Dated {
    fn now(&self) -> u64 {
        self.k.now()
    }

    fn date(&mut self) -> Option<Now> {
        Now::new(START + self.k.now() / S, 1)
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.drawn += 1;
        Some([self.drawn; 16])
    }
}

/// Whether the node has its authority already.
struct Known(bool);

impl Authority for Known {
    fn node(&mut self) -> Option<Uuid> {
        self.0.then(authority)
    }
}

type ToPdp = client::Client<'static, Thread>;
type Check = Checked<'static, Dated, Thread, ToPdp>;

/// What one run of the name service has.
struct Run {
    names: Names<'static, Thread, Check>,
    directories: Directories<'static, 'static, Thread, Memory>,
    start: Start,
    known: Known,
    buf: Vec<u8>,
}

impl Run {
    fn turn(&mut self) -> Turn {
        turn(
            &mut self.names,
            &mut self.directories,
            &mut self.start,
            &mut self.known,
            &mut self.buf,
        )
        .0
    }
}

struct Service {
    caller: Caller<'static, Thread>,
    endpoint: CSlot,
    run: Rc<RefCell<Run>>,
    told: &'static Told<Thread, ToPdp>,
    minter: RefCell<grants::Client<Session<'static, Thread>>>,
    minted: u32,
}

/// The node, with the name service and those who use it.
struct Place {
    site: Site,
    copied: Rc<RefCell<Copied>>,
    epoch: u64,
    service: Service,
    /// Who mints the grants.
    root: Caller<'static, Thread>,
    runs: u16,
    shell: Caller<'static, Thread>,
    trusted: Caller<'static, Thread>,
    slots: u64,
}

fn process(site: &Site, prefix: aspis_session::ids::Prefix) -> Caller<'static, Thread> {
    let k = site.node.process();
    Caller {
        space: Box::leak(Box::new(Space::new(&mut k.many_slots()))),
        kernel: k,
        prefix,
        timing: T,
    }
}

/// Where a client has its grant for `/`.
const TO_NAMES: u64 = 1;

fn run(
    site: &Site,
    root: &Caller<'static, Thread>,
    before: Option<&Service>,
    epoch: u16,
    mut store: Memory,
    is_known: bool,
) -> Service {
    let manager = site.large_manager(GRANT);
    let caller = manager.caller();
    let k = caller.kernel.clone();
    let to_pdp = client::Client::placing(caller.clone(), manager.grant(), manager.long());
    let told = &*Box::leak(Box::new(Told::new(k.clone(), T, to_pdp)));
    let here = Here {
        timing: T,
        node: founded::founder().unwrap(),
        bounds: BOUNDS,
    };
    let dated = Dated {
        k: k.clone(),
        drawn: epoch as u8,
    };
    let check = Checked::new(here, dated, told).unwrap();

    let (endpoint, reply) = (k.slot(40), k.slot(41));
    match before {
        None => k.endpoint(endpoint),
        Some(b) => {
            let from = (&b.caller.kernel, b.endpoint);
            site.node.give(from, (&k, endpoint), Rights(15), 0);
        }
    }
    k.reply_object(reply);
    let eventcounts: [CSlot; WATCHED] = std::array::from_fn(|i| {
        let at = k.slot(42 + i as u64);
        k.eventcount(at);
        at
    });
    let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
    tree.start_waiting(k.now());
    store.crash_of_the_manager();
    let directories = Directories::stored(tree, store, eventcounts, k.clone(), caller.space);
    let runs = |name: &str| ["entropy", "memory", "names"].contains(&name);
    let directories = directories
        .followed_by(told)
        .with_services(Services::new(T, runs));
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch,
        served: &SERVED,
        long: Some(LongParts {
            copier: k.copier(PAGES as u64 + 1),
            room: Vec::leak(vec![0; BODY_LEN]),
            buffers: &mut [],
            loans: &mut [],
            shares: Table {
                total: 0,
                floor: 0,
                max: 0,
            },
        }),
    };
    let mut names = Names::start(parts, &caller, check).unwrap();
    let minter = {
        let (core, port) = names.split();
        core.issue_minter(port).unwrap().cap
    };
    let to = root.space.alloc().unwrap();
    site.node
        .give((&k, minter), (&root.kernel, to), Rights(15), 0);
    let run = Rc::new(RefCell::new(Run {
        names,
        directories,
        start: Start::new(T),
        known: Known(is_known),
        buf: vec![0; MAX_INLINE],
    }));
    let of_node = run.clone();
    site.node.serve(&k, endpoint, move || {
        of_node.borrow_mut().turn();
    });
    Service {
        caller,
        endpoint,
        run,
        told,
        minter: RefCell::new(grants::Client {
            channel: Session::new(root, to, grants::MINOR),
        }),
        minted: 0,
    }
}

impl Service {
    fn mint(&mut self, site: &Site, by: &Caller<'static, Thread>, to: &Thread, role: Option<u32>) {
        self.minted += 1;
        let number = self.minted;
        let mut minter = self.minter.borrow_mut();
        let req = minting::mint::Request {
            number,
            object: None,
            role,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&never(), req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        for (meta, groups) in [
            (&directory::META, Some(MOST)),
            (&collection::META, None),
            (&base::META, None),
        ] {
            let names: Option<Vec<Str<'_>>> =
                groups.map(|g| g.iter().map(|n| Str::from(*n)).collect());
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: meta.id,
                    major: meta.major,
                    groups: names.as_deref().map(Seq::Slice),
                    unknown_: u(),
                },
                unknown_: u(),
            };
            minter.allow(&never(), req).unwrap();
        }
        let at = to.slot(TO_NAMES);
        to.delete(at);
        site.node.give((&by.kernel, cap), (to, at), Rights(15), 0);
        by.space.discard(&by.kernel, cap);
    }
}

impl Service {
    /// The session of `aspis.lifecycle` that the program gives the root server
    /// at its start, and nobody else.
    fn lifecycle(&self, site: &Site, root: &Caller<'static, Thread>) -> lifecycle::Client<Chan> {
        let issue = Issue {
            served: LIFECYCLE,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "root server",
        };
        let mut run = self.run.borrow_mut();
        let (core, port) = run.names.split();
        let payer = core.open_account().unwrap();
        let made = core.issue(payer, issue, port).unwrap();
        let to = root.space.alloc().unwrap();
        let from = &self.caller.kernel;
        site.node
            .give((from, made.cap), (&root.kernel, to), Rights(15), 0);
        lifecycle::Client {
            channel: Session::new(root, to, lifecycle::MINOR),
        }
    }
}

type Chan = Session<'static, Thread>;
type Dir = directory::Client<Chan>;

/// How a bind ended, and how a call did.
type Ends<T> = Result<T, String>;

/// The end of a call: an answer, or the name of its error. "again" for one that
/// may come again.
fn end<R, E: std::fmt::Debug + idl_rt::error::AppError>(r: Result<R, CallError<'_, E>>) -> Ends<R> {
    r.map_err(|e| {
        if e.raw.as_ref().is_some_and(|raw| raw.retry_after.is_some()) {
            return "again".into();
        }
        match &e.kind {
            ErrorKind::Rpc(rpc) => rpc.name().unwrap_or("?").to_string(),
            other => format!("{other:?}"),
        }
    })
}

impl Place {
    fn new(epoch: u64) -> Self {
        Self::with(epoch, Memory::new())
    }

    fn with(epoch: u64, store: Memory) -> Self {
        let (site, copied) = ready(tree(epoch), epoch);
        let root = process(&site, || Some(*b"rootserv"));
        let service = run(&site, &root, None, 1, store, true);
        let mut place = Self {
            shell: process(&site, || Some(*b"theshell")),
            trusted: process(&site, || Some(*b"trusted1")),
            site,
            copied,
            epoch,
            service,
            root,
            runs: 1,
            slots: 10,
        };
        place.grants();
        place.settle();
        place
    }

    fn grants(&mut self) {
        let (site, by) = (&self.site, &self.root);
        self.service.mint(site, by, &self.shell.kernel, None);
        self.service
            .mint(site, by, &self.trusted.kernel, Some(TRUSTED_ROLE));
    }

    /// Lets the name service do what it has to until nothing is due for a while.
    fn settle(&mut self) {
        for _ in 0..500 {
            let before = self.now();
            let turn = self.service.run.borrow_mut().turn();
            // The fake's way to say that nothing waits and nothing is due.
            if matches!(turn, Turn::Stop(_)) || self.now() > before + S / 2 {
                return;
            }
        }
        panic!("it never comes to rest");
    }

    fn now(&self) -> u64 {
        self.shell.kernel.now()
    }

    /// The name service ends, and starts again over what is stored.
    fn names_again(&mut self) {
        self.names_end();
        self.names_begin();
    }

    fn names_end(&self) {
        let old = &self.service;
        self.site.node.stop(&old.caller.kernel, old.endpoint);
    }

    fn names_begin(&mut self) {
        self.names_begin_on(true);
    }

    /// On a node that has its authority, or that has none yet.
    fn names_begin_on(&mut self, is_known: bool) {
        let store = self.service.run.borrow().directories.backing().clone();
        self.runs += 1;
        self.service = run(
            &self.site,
            &self.root,
            Some(&self.service),
            self.runs,
            store,
            is_known,
        );
        self.grants();
        self.settle();
    }

    /// The policy decision point ends, and starts again with an empty table.
    fn pdp_again(&mut self) {
        self.site.die();
        let (site, copied) = again(&self.site, tree(self.epoch), self.epoch);
        (self.site, self.copied) = (site, copied);
    }

    /// The decision point has this epoch's tree.
    fn comes(&mut self, epoch: u64) {
        self.epoch = epoch;
        self.copied.borrow_mut().coming = Some((tree(epoch), epoch));
        self.site.settle();
        self.settle();
    }

    /// New tokens for this person, or for the program alone.
    fn tokens(&mut self, person: Option<ObjectId>) -> Program {
        self.slots += 1;
        let signer = Signer::committed(DOMAIN).unwrap();
        let mut signer = signer.with_scopes(&founded::SCOPES);
        signer.count_from(self.slots << 32);
        let now = START + self.now() / S;
        Program::new(signer, SHELL, person, now, LIFE).unwrap()
    }

    fn once(
        &mut self,
        person: Option<ObjectId>,
        meta: &'static InterfaceMeta,
        object: Option<ObjectId>,
        groups: Option<&[&'static str]>,
    ) -> Result<Chan, NotShown> {
        let mut by = self.tokens(person);
        let k = &self.shell.kernel;
        let at = k.slot(self.slots);
        k.memory(at, PAGES);
        let window = k.map(at, 0, PAGES as u64, true).unwrap();
        let long = Long {
            copier: k.copier(PAGES as u64 + 1),
            answer: &mut [],
            out: Some(Buffer::new(k, self.shell.space, at, window).unwrap()),
        };
        let mut binder = TokenBinder::new(&self.shell, k.slot(TO_NAMES), long);
        let groups: Option<Vec<Str<'_>>> = groups.map(|g| g.iter().map(|g| (*g).into()).collect());
        let want = Want {
            object: object.map(|o| o.octets()),
            groups: groups.as_deref(),
            ..Want::all(meta, "the shell")
        };
        let until = Until::At(k.now() + 20 * S);
        let Bound { session, .. } = binder.bind(&want, &mut by, until)?;
        Ok(session)
    }

    /// Binds for this person, coming again as long as they are told to.
    fn binds(
        &mut self,
        person: Option<ObjectId>,
        meta: &'static InterfaceMeta,
        object: Option<ObjectId>,
        groups: Option<&[&'static str]>,
    ) -> Result<Chan, &'static str> {
        for _ in 0..60 {
            match self.once(person, meta, object, groups) {
                Ok(session) => return Ok(session),
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) => {
                    self.site.node.pass(ns.div_ceil(1_000_000));
                    self.site.settle();
                }
                Err(NotShown::Call { error, .. }) => return Err(error),
                Err(other) => panic!("{other:?}"),
            }
        }
        panic!("it is never the time");
    }

    /// The names from the root on, for this person.
    fn person(&mut self, person: ObjectId) -> Result<Space1, &'static str> {
        let groups = Some(MOST);
        let session = self.binds(Some(person), &directory::META, Some(root()), groups)?;
        let variables = Variables::default();
        Ok(Namespace::given(&self.shell, session, variables))
    }

    /// The same for the server below the bootstrap line, which shows nothing.
    fn trusted(&self) -> Result<Chan, String> {
        bind_plainly(&self.trusted, &directory::META, None)
    }

    /// Does something until it isn't told to come again.
    fn does<R>(&self, mut what: impl FnMut() -> Result<R, Failed>) -> Result<R, Failed> {
        for _ in 0..500 {
            match what() {
                Err(Failed::Call { disposition, .. }) if disposition == Disposition::LATER => {
                    self.site.node.pass(20);
                    self.site.settle();
                }
                other => return other,
            }
        }
        panic!("it is never the time");
    }

    /// Opens the directory that a path leads to.
    fn opens(&self, names: &mut Space1, path: &str) -> Result<Open, Failed> {
        self.does(|| names.open(path.as_bytes(), From::Table, Until::Never))
    }

    fn walks(&self, names: &mut Space1, path: &str) -> Result<Option<[u8; 32]>, Failed> {
        let walk = || names.walk(path.as_bytes(), From::Table, true, Until::Never);
        self.does(walk).map(|found| found.object)
    }

    /// What `crd` does.
    fn makes(&self, names: &mut Space1, parent: &str, name: &str) -> Ends<()> {
        let mut dir = self.opens(names, parent).map_err(why)?.client;
        self.calls(|| {
            let req = m::make_directory::Request {
                name: Bytes::Borrowed(name.as_bytes()),
                unknown_: u(),
            };
            end(dir.make_directory(&never(), req)).map(drop)
        })
    }

    fn calls<R>(&self, mut what: impl FnMut() -> Ends<R>) -> Ends<R> {
        for _ in 0..500 {
            match what() {
                Err(e) if e == "again" => {
                    self.site.node.pass(20);
                    self.site.settle();
                }
                other => return other,
            }
        }
        panic!("it is never the time");
    }

    /// What `ld` does: the names in a directory.
    fn lists(&self, names: &mut Space1, path: &str) -> Ends<Vec<String>> {
        let caller = self.shell.clone();
        let (_, channel, _) = self
            .does(|| {
                let path = path.as_bytes();
                names.resolve(path, From::Table, true, Until::Never, |c, path, opts| {
                    open_collection(&caller, c, path, opts)
                })
            })
            .map_err(why)?;
        let mut client = collection::Client {
            channel: channel.unwrap(),
        };
        self.calls(|| {
            let req = listing::list::Request {
                after_key: None,
                limit: None,
                unknown_: u(),
            };
            let page = end(client.list(&never(), req))?;
            let rows = page.rows.iter();
            Ok(rows
                .map(|r| String::from_utf8(r.key.to_vec()).unwrap())
                .collect())
        })
    }

    /// What `obty` does: the object's own ID and its type.
    fn describes(&mut self, person: ObjectId, id: ObjectId) -> Ends<([u8; 32], [u8; 32])> {
        let channel = self.binds(Some(person), &base::META, Some(id), None)?;
        let mut client = base::Client { channel };
        self.calls(|| {
            let req = describing::describe::Request { unknown_: u() };
            let info = end(client.describe(&never(), req))?.info;
            Ok((info.object, info.r#type.unwrap()))
        })
    }
}

type Space1 = Namespace<'static, Thread, 1>;
type Client1 = aspis_names::client::Client<'static, Thread>;
type Open = Directory<'static, Thread>;

fn open_collection<'c>(
    caller: &Caller<'static, Thread>,
    client: &'c mut Client1,
    path: &[u8],
    opts: &CallOptions,
) -> Result<(Answer<'c>, Option<Chan>), Failed> {
    let req = m::open_collection::Request {
        path: Bytes::Borrowed(path),
        min_minor: 0,
        unknown_: u(),
    };
    let mut got = client.open_collection(opts, req).map_err(refused)?;
    let reply = got.reply;
    let minor = reply.minor;
    let taken = reply.session.map(|s| {
        let bound = got
            .caps
            .take_bound(s, &collection::META, 0, minor.unwrap_or(0));
        bound.unwrap().0
    });
    Ok(match reply.result {
        t::Opened::Directory(_) => {
            let session = Session::new(caller, taken.unwrap(), 0);
            (Answer::Directory, Some(session))
        }
        t::Opened::Link(l) => (at_link(l)?, None),
        _ => (Answer::Elsewhere, None),
    })
}

fn why(e: Failed) -> String {
    match e {
        Failed::Path(e) => e.name().into(),
        e => format!("{e:?}"),
    }
}

/// Whether a session was over: it has to be bound anew.
fn is_over<R>(r: &Result<R, Failed>) -> bool {
    matches!(r, Err(Failed::Call { disposition, .. }) if *disposition == Disposition::REBIND)
}

/// Binds with a grant alone.
fn bind_plainly(
    by: &Caller<'static, Thread>,
    meta: &'static InterfaceMeta,
    object: Option<ObjectId>,
) -> Result<Chan, String> {
    let mut binder = Binder::new(by, by.kernel.slot(TO_NAMES));
    let groups: Vec<Str<'_>> = MOST.iter().map(|g| (*g).into()).collect();
    let want = Want {
        object: object.map(|o| o.octets()),
        groups: (meta.id == directory::ID).then_some(&groups[..]),
        ..Want::all(meta, "a server")
    };
    binder.bind(&want, Until::Never).map_err(|e| match e {
        NotBound::Call(e) => end::<(), _>(Err(e)).unwrap_err(),
        other => panic!("{other:?}"),
    })
}

const ALL: [&InterfaceMeta; 3] = [&directory::META, &collection::META, &base::META];

fn id(of: Option<[u8; 32]>) -> ObjectId {
    ObjectId::from_octets(of.unwrap())
}

/// **`ld /`, `crd` and `obty`, with nothing but the first tree's policies,** on
/// the root and two levels down, and again after a restart of either side.
#[test]
fn an_administrator_does_everything_below_the_root() {
    let mut place = Place::new(PEOPLED);
    let mut names = place.person(ADMINISTRATOR).unwrap();
    assert_eq!(place.lists(&mut names, "/").unwrap(), ["services"]);
    let services = place.lists(&mut names, "/services").unwrap();
    assert_eq!(services, ["entropy", "memory", "names"]);
    place.makes(&mut names, "/", "a").unwrap();
    place.makes(&mut names, "/a", "b").unwrap();
    place.makes(&mut names, "/a/b", "c").unwrap();
    let check = |place: &mut Place, names: &mut Space1| {
        assert_eq!(place.lists(names, "/").unwrap(), ["a", "services"]);
        assert_eq!(place.lists(names, "/a/b").unwrap(), ["c"]);
        assert_eq!(place.lists(names, "/a/b/c").unwrap(), [""; 0]);
        let c = id(place.walks(names, "/a/b/c").unwrap());
        let ty = well_known::directory_type().octets();
        let found = place.describes(ADMINISTRATOR, c);
        assert_eq!(found, Ok((c.octets(), ty)));
        // The root is the node's own to everybody outside.
        let found = place.describes(ADMINISTRATOR, root());
        assert_eq!(found, Ok((root().octets(), ty)));
        assert_eq!(place.walks(names, "/").unwrap(), Some(root().octets()));
    };
    check(&mut place, &mut names);

    // The session goes on over a restart of the policy decision point, whose
    // table is empty at first.
    place.pdp_again();
    check(&mut place, &mut names);
    place.makes(&mut names, "/a/b/c", "d").unwrap();
    assert_eq!(place.lists(&mut names, "/a/b/c").unwrap(), ["d"]);
    let d = names.open(b"/a/b/c", From::Table, Until::Never).unwrap();
    let mut d = d.client;
    place
        .calls(|| {
            let req = m::unlink::Request {
                name: Bytes::Borrowed(b"d"),
                directory: true,
                unknown_: u(),
            };
            end(d.unlink(&never(), req)).map(drop)
        })
        .unwrap();

    // And not over one of the name service, which has none of its sessions.
    place.names_again();
    assert!(is_over(&place.walks(&mut names, "/a")));
    let mut names = place.person(ADMINISTRATOR).unwrap();
    check(&mut place, &mut names);
    // Both at once.
    place.names_end();
    place.pdp_again();
    place.names_begin();
    let mut names = place.person(ADMINISTRATOR).unwrap();
    check(&mut place, &mut names);

    // `mount` isn't among the rights.
    for groups in [&["mount"][..], &["lookup", "mount"]] {
        let bound = place.binds(
            Some(ADMINISTRATOR),
            &directory::META,
            Some(root()),
            Some(groups),
        );
        // The grant doesn't let anybody ask for it.
        assert!(bound.is_err(), "{groups:?}");
    }
}

/// Nobody without the right gets anywhere, whatever they ask for, and they
/// aren't told whether there is such a directory.
#[test]
fn everybody_else_is_refused() {
    let mut place = Place::new(PEOPLED);
    let mut names = place.person(ADMINISTRATOR).unwrap();
    place.makes(&mut names, "/", "a").unwrap();
    let a = id(place.walks(&mut names, "/a").unwrap());
    let nowhere = ObjectId::from_octets(aspis_names::testing::stored::directory(77));
    for person in [Some(GUEST), Some(common::person(77)), None] {
        for object in [root(), a, nowhere] {
            for meta in ALL {
                let refused = place.binds(person, meta, Some(object), None).err();
                assert_eq!(
                    refused,
                    Some("no_such_object"),
                    "{person:?} {object:?} {}",
                    meta.name
                );
            }
        }
    }
    // Nor does an administrator find what isn't there, or the root under the
    // ID that it is stored under, or the service, whose type has no name.
    let stored = {
        let run = place.service.run.borrow();
        run.directories.tree().id(aspis_names::tree::DirId::ROOT)
    };
    let service = well_known::reserved(well_known::NAME_SERVICE).unwrap();
    for object in [nowhere, id(stored), service] {
        let refused = place.describes(ADMINISTRATOR, object);
        assert_eq!(refused, Err("no_such_object".into()), "{object:?}");
    }
    // One who was let go: the session ends, and there is no other.
    place.comes(DISMISSED);
    assert!(is_over(&place.walks(&mut names, "/a")));
    assert_eq!(place.person(ADMINISTRATOR).err(), Some("no_such_object"));
}

/// **Before the directories are read nobody hears that one isn't there,** since
/// nobody knows. Whoever it is comes again. That goes for the root too, while
/// the node has no authority.
#[test]
fn who_comes_before_the_directories_are_read_comes_again() {
    let mut place = Place::new(PEOPLED);
    place.names_end();
    place.names_begin_on(false);
    for object in [root(), ObjectId::from_octets([0x77; 32])] {
        let groups = Some(MOST);
        for person in [ADMINISTRATOR, GUEST] {
            let refused = place.once(Some(person), &directory::META, Some(object), groups);
            let again = |e: &NotShown| {
                matches!(
                    e,
                    NotShown::Call {
                        retry_after: Some(_),
                        ..
                    }
                )
            };
            assert!(refused.as_ref().is_err_and(again), "{object:?}");
        }
    }
    place.service.run.borrow_mut().known = Known(true);
    // It waits until it asks for the authority again, and then reads.
    place.settle();
    place.settle();
    assert!(place.person(ADMINISTRATOR).is_ok());
    assert_eq!(place.person(GUEST).err(), Some("no_such_object"));
}

/// Servers below the bootstrap line show nothing, and nobody is asked about
/// them: the policy decision point may be away, or need them itself. Nobody
/// else comes in this way.
#[test]
fn a_trusted_server_needs_nobody() {
    let mut place = Place::new(PEOPLED);
    place.site.die();
    let mut names = Dir {
        channel: place.trusted().unwrap(),
    };
    let before = place.now();
    for name in ["x", "y"] {
        let name = Bytes::Borrowed(name.as_bytes());
        let req = m::make_directory::Request {
            name,
            unknown_: u(),
        };
        end(names.make_directory(&never(), req)).unwrap();
    }
    // One call alone waited, for as long as the word about a change may take:
    // it found out that the other side is gone.
    let waited = place.now() - before;
    assert_eq!(waited, CHANGE / 1_000_000);
    // A path is one call, as ever.
    let req = m::rename::Request {
        from: Bytes::Borrowed(b"y"),
        to: Bytes::Borrowed(b"x/y"),
        unknown_: u(),
    };
    end(names.rename(&never(), req)).unwrap();
    let req = m::walk::Request {
        path: Bytes::Borrowed(b"x/y"),
        unknown_: u(),
    };
    let found = end(names.walk(&never(), req)).unwrap().result;
    assert!(matches!(found, t::Walked::Entry(e) if e.directory));

    for meta in ALL {
        let object = (meta.id == base::ID).then(root);
        let refused = bind_plainly(&place.shell, meta, object).err();
        assert_eq!(refused, Some("bind_refused".into()), "{}", meta.name);
    }
    // Once it is back, whatever was made meanwhile is covered.
    place.pdp_again();
    place.settle();
    let mut names = place.person(ADMINISTRATOR).unwrap();
    assert_eq!(place.lists(&mut names, "/x").unwrap(), ["y"]);
}

/// **The root server hears that the name service is alive,** whoever else asks
/// it what: from the start on, while the policy decision point is away, and
/// after a new tree. It ends the server otherwise.
#[test]
fn the_root_server_hears_that_it_is_alive() {
    let mut place = Place::new(PEOPLED);
    let mut root_server = place.service.lifecycle(&place.site, &place.root);
    let mut is_alive = || {
        let request = alive::Request { unknown_: u() };
        end(root_server.alive(&never(), request)).map(drop)
    };
    assert_eq!(is_alive(), Ok(()));
    let mut names = place.person(ADMINISTRATOR).unwrap();
    assert_eq!(place.makes(&mut names, "/", "a"), Ok(()));
    assert_eq!(is_alive(), Ok(()));
    place.comes(DISMISSED);
    assert_eq!(is_alive(), Ok(()));
    place.site.die();
    let before = place.now();
    assert_eq!(is_alive(), Ok(()));
    assert_eq!(place.now(), before);
}

/// **What changed is kept for no longer than until the next request.** On a
/// node where nobody shows a token, a server that moves directories back and
/// forth for days would otherwise fill the memory of the name service.
#[test]
fn what_changed_is_forgotten() {
    let place = Place::new(PEOPLED);
    let mut names = Dir {
        channel: place.trusted().unwrap(),
    };
    for name in ["x", "y"] {
        let name = Bytes::Borrowed(name.as_bytes());
        let req = m::make_directory::Request {
            name,
            unknown_: u(),
        };
        place
            .calls(|| end(names.make_directory(&never(), req.clone())).map(drop))
            .unwrap();
    }
    let mut most = 0;
    let mut from = "y".to_string();
    for n in 0..5_000 {
        let to = if n % 2 == 0 { "x/y" } else { "y" };
        let req = m::rename::Request {
            from: Bytes::Borrowed(from.as_bytes()),
            to: Bytes::Borrowed(to.as_bytes()),
            unknown_: u(),
        };
        place
            .calls(|| end(names.rename(&never(), req.clone())).map(drop))
            .unwrap();
        from = to.into();
        most = most.max(place.service.told.said().changed);
    }
    // The three that one move changes: where it was, where it is, and itself.
    assert!((1..=3).contains(&most), "{most}");
}

/// The first tree, and a right of the guest's to look names up in one
/// directory and below it.
fn with_a_right_on(directory: ObjectId) -> Flat {
    let mut tree = tree(PEOPLED);
    let text = format!(
        "permit (principal == aspis::principal::\"{GUEST}\", action in \
         [aspis::Action::\"aspis.directory/1/@lookup\", \
         aspis::Action::\"aspis.catalog/1/discover\"], \
         resource in aspis::directory::\"{directory}\");"
    );
    tree.put(policy("the-guests", &text));
    tree
}

fn binds_to_look(place: &mut Place, object: ObjectId) -> Result<Space1, &'static str> {
    let groups = Some(&["lookup"][..]);
    let session = place.binds(Some(GUEST), &directory::META, Some(object), groups)?;
    let variables = Variables::default();
    Ok(Namespace::given(&place.shell, session, variables))
}

/// **A directory that moves takes no right along, and gives none to where it
/// went.** A session on it is asked about again before its next request.
#[test]
fn a_right_ends_where_a_directory_leaves() {
    let mut place = Place::new(PEOPLED);
    let mut names = place.person(ADMINISTRATOR).unwrap();
    for (parent, name) in [("/", "a"), ("/a", "b"), ("/a/b", "c"), ("/", "z")] {
        place.makes(&mut names, parent, name).unwrap();
    }
    let at = |place: &Place, names: &mut Space1, path: &str| id(place.walks(names, path).unwrap());
    let (a, b) = (at(&place, &mut names, "/a"), at(&place, &mut names, "/a/b"));
    let c = at(&place, &mut names, "/a/b/c");
    place.epoch += 1;
    place.copied.borrow_mut().coming = Some((with_a_right_on(a), place.epoch));
    place.site.settle();
    place.settle();

    let mut on_a = binds_to_look(&mut place, a).unwrap();
    let mut on_b = binds_to_look(&mut place, b).unwrap();
    assert_eq!(place.walks(&mut on_a, "/b/c"), Ok(Some(c.octets())));
    assert_eq!(place.walks(&mut on_b, "/c"), Ok(Some(c.octets())));
    // It may look, and no more.
    assert!(place.makes(&mut on_b, "/", "d").is_err());

    // To another parent, by a server that needs no right.
    let mut trusted = Dir {
        channel: place.trusted().unwrap(),
    };
    let mut rename = |from: &str, to: &str| {
        let req = m::rename::Request {
            from: Bytes::Borrowed(from.as_bytes()),
            to: Bytes::Borrowed(to.as_bytes()),
            unknown_: u(),
        };
        end(trusted.rename(&never(), req)).unwrap();
    };
    rename("a/b", "z/b");
    assert!(is_over(&place.walks(&mut on_b, "/c")));
    assert_eq!(
        place.walks(&mut on_a, "/b"),
        Err(Failed::Path(Error::NoSuchName))
    );
    assert_eq!(binds_to_look(&mut place, b).err(), Some("no_such_object"));
    assert_eq!(binds_to_look(&mut place, c).err(), Some("no_such_object"));
    // An administrator's goes on: it is below the root as before.
    assert_eq!(place.walks(&mut names, "/z/b/c"), Ok(Some(c.octets())));
    // And back.
    rename("z/b", "a/b");
    let mut on_c = binds_to_look(&mut place, c).unwrap();
    assert_eq!(place.walks(&mut on_c, "/"), Ok(Some(c.octets())));

    // It is over with the directory itself.
    let mut dir = place.opens(&mut names, "/a/b").unwrap().client;
    place
        .calls(|| {
            let req = m::unlink::Request {
                name: Bytes::Borrowed(b"c"),
                directory: true,
                unknown_: u(),
            };
            end(dir.unlink(&never(), req)).map(drop)
        })
        .unwrap();
    assert!(is_over(&place.walks(&mut on_c, "/")));
}

/// A person's path of more than one name is never renamed, and stops at each
/// directory on the way.
#[test]
fn a_person_goes_down_one_name_at_a_time() {
    let mut place = Place::new(PEOPLED);
    let mut names = place.person(ADMINISTRATOR).unwrap();
    place.makes(&mut names, "/", "a").unwrap();
    place.makes(&mut names, "/a", "b").unwrap();
    let a = place.walks(&mut names, "/a").unwrap().unwrap();
    let groups = Some(MOST);
    let channel = place.binds(Some(ADMINISTRATOR), &directory::META, Some(root()), groups);
    let mut dir = Dir {
        channel: channel.unwrap(),
    };
    let through = |found: t::AtOther<'_>| (found.object, found.consumed);
    let req = m::walk::Request {
        path: Bytes::Borrowed(b"a/b"),
        unknown_: u(),
    };
    match end(dir.walk(&never(), req)).unwrap().result {
        t::Walked::Elsewhere(at) => assert_eq!(through(at), (a, 1)),
        other => panic!("{other:?}"),
    }
    let req = m::open::Request {
        path: Bytes::Borrowed(b"a/none"),
        interface: directory::ID,
        major: 1,
        min_minor: 0,
        unknown_: u(),
    };
    let reply = dir.open(&never(), req).unwrap().reply;
    assert!(reply.session.is_none());
    match reply.result {
        t::Opened::Elsewhere(at) => assert_eq!(through(at), (a, 1)),
        other => panic!("{other:?}"),
    }
    for (from, to) in [("a/b", "b"), ("a", "a/b/c"), ("none/x", "y")] {
        let req = m::rename::Request {
            from: Bytes::Borrowed(from.as_bytes()),
            to: Bytes::Borrowed(to.as_bytes()),
            unknown_: u(),
        };
        let refused = end(dir.rename(&never(), req)).err();
        assert_eq!(refused, Some("method_not_granted".into()), "{from}");
    }
    let req = m::rename::Request {
        from: Bytes::Borrowed(b"a"),
        to: Bytes::Borrowed(b"c"),
        unknown_: u(),
    };
    end(dir.rename(&never(), req)).unwrap();
    assert_eq!(place.walks(&mut names, "/c"), Ok(Some(a)));
}

// ---- Seeded runs ------------------------------------------------------------

/// SplitMix64: seeded, so a failure repeats.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ z >> 31) % n as u64) as usize
    }

    fn one<'a>(&mut self, of: &'a [String]) -> &'a String {
        &of[self.below(of.len())]
    }
}

/// The directories by their paths, `""` for the root.
type Paths = BTreeSet<String>;

fn is_below(path: &str, top: &str) -> bool {
    path == top || path.starts_with(&format!("{top}/"))
}

/// Whatever the two sides go through, whoever has the right on the root has it
/// on each directory, by its path and by its ID, and nobody else on any.
fn seeded(seed: u64) {
    let mut r = Rng(seed);
    let mut place = Place::new(PEOPLED);
    let mut paths = Paths::from([String::new(), "/services".into()]);
    let mut ids: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut names = place.person(ADMINISTRATOR).unwrap();
    let mut trusted: Option<Dir> = None;
    for step in 0..40 {
        let all: Vec<String> = paths.iter().cloned().collect();
        match r.below(12) {
            0..=3 if all.len() < 30 => {
                let parent = r.one(&all).clone();
                let name = format!("d{step}");
                if r.below(2) == 0 {
                    let at = if parent.is_empty() { "/" } else { &parent };
                    let done = place.makes(&mut names, at, &name);
                    done.unwrap_or_else(|e| panic!("{parent}: {e}"));
                } else {
                    let dir = trusted.get_or_insert_with(|| Dir {
                        channel: place.trusted().unwrap(),
                    });
                    // It goes there in one call.
                    let (to, from) = (format!("{parent}/{name}"), name.clone());
                    let req = m::make_directory::Request {
                        name: Bytes::Borrowed(from.as_bytes()),
                        unknown_: u(),
                    };
                    end(dir.make_directory(&never(), req)).unwrap();
                    if !parent.is_empty() {
                        let req = m::rename::Request {
                            from: Bytes::Borrowed(from.as_bytes()),
                            to: Bytes::Borrowed(&to.as_bytes()[1..]),
                            unknown_: u(),
                        };
                        end(dir.rename(&never(), req)).unwrap();
                    }
                }
                paths.insert(format!("{parent}/{name}"));
            }
            4..=5 => {
                let moves = r.one(&all[1..]).clone();
                let to: Vec<_> = all
                    .iter()
                    .filter(|p| !is_below(p, &moves))
                    .cloned()
                    .collect();
                let to = format!("{}/m{step}", r.one(&to));
                let dir = trusted.get_or_insert_with(|| Dir {
                    channel: place.trusted().unwrap(),
                });
                let req = m::rename::Request {
                    from: Bytes::Borrowed(&moves.as_bytes()[1..]),
                    to: Bytes::Borrowed(&to.as_bytes()[1..]),
                    unknown_: u(),
                };
                end(dir.rename(&never(), req)).unwrap();
                let moved = |p: &String| match p.strip_prefix(&moves) {
                    Some(rest) if is_below(p, &moves) => format!("{to}{rest}"),
                    _ => p.clone(),
                };
                paths = paths.iter().map(moved).collect();
                ids = ids.iter().map(|(p, id)| (moved(p), *id)).collect();
            }
            6 => {
                let leaf = |p: &&String| {
                    !p.is_empty()
                        && all.iter().filter(|q| is_below(q, p)).count() == 1
                        && ids.contains_key(*p)
                };
                let leaves: Vec<_> = all.iter().filter(leaf).cloned().collect();
                if !leaves.is_empty() {
                    let gone = r.one(&leaves).clone();
                    let (parent, name) = gone.rsplit_once('/').unwrap();
                    let at = if parent.is_empty() { "/" } else { parent };
                    let mut dir = place.opens(&mut names, at).unwrap().client;
                    let done = place.calls(|| {
                        let req = m::unlink::Request {
                            name: Bytes::Borrowed(name.as_bytes()),
                            directory: true,
                            unknown_: u(),
                        };
                        end(dir.unlink(&never(), req)).map(drop)
                    });
                    if matches!(&done, Err(e) if e.contains("NotEmpty")) {
                        // What was `/services` once has entries.
                        let has = place.lists(&mut names, &gone).unwrap();
                        assert!(has.contains(&"names".to_string()), "{gone}: {has:?}");
                        continue;
                    }
                    done.unwrap();
                    let was = ids.remove(&gone).unwrap();
                    paths.remove(&gone);
                    let refused = place.describes(ADMINISTRATOR, ObjectId::from_octets(was));
                    assert_eq!(refused, Err("no_such_object".into()));
                }
            }
            7 => place.pdp_again(),
            8 => {
                let other_too = r.below(2) == 0;
                place.names_end();
                if other_too {
                    place.pdp_again();
                }
                place.names_begin();
                names = place.person(ADMINISTRATOR).unwrap();
                trusted = None;
                // It was made again if it had moved.
                paths.insert("/services".into());
            }
            9 => place.settle(),
            10 => {
                let which: Vec<_> = ids.values().copied().collect();
                if !which.is_empty() {
                    let one = ObjectId::from_octets(which[r.below(which.len())]);
                    let meta = ALL[r.below(3)];
                    let refused = place.binds(Some(GUEST), meta, Some(one), None).err();
                    assert_eq!(refused, Some("no_such_object"));
                }
            }
            _ => {
                let path = r.one(&all).clone();
                let full = if path.is_empty() { "/" } else { &path };
                let found = place.walks(&mut names, full);
                let found = found.unwrap_or_else(|e| panic!("{path}: {e:?}")).unwrap();
                let known = ids.entry(path.clone()).or_insert(found);
                assert_eq!(*known, found, "{path}");
                let described = place.describes(ADMINISTRATOR, ObjectId::from_octets(found));
                assert_eq!(described.unwrap().0, found);
                if path.is_empty() {
                    ids.remove("");
                }
            }
        }
    }
    let said = place.service.told.said();
    place.settle();
    assert_eq!(place.service.told.said().known, paths.len(), "{said:?}");
}

#[test]
#[expect(clippy::disallowed_methods, reason = "it isn't Cedar's")]
#[expect(clippy::print_stderr, reason = "the seed of a failure")]
fn a_right_on_the_root_holds_whatever_happens() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let first = number("NAMES_SEED").unwrap_or(1);
    let runs = 12 * number("KSCHED_RUNS_SCALE").unwrap_or(1);
    for seed in first..first + runs {
        let ran = std::panic::catch_unwind(|| seeded(seed));
        if let Err(e) = ran {
            eprintln!("NAMES_SEED={seed}");
            std::panic::resume_unwind(e);
        }
    }
}
