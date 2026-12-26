// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A bind with tokens (ADR 0072, rules 1 and 4; ADR 0099), from the client to
//! an authorizer that takes them: what each hears from the runtime, and what
//! becomes of the sessions. The tokens here are only words. Whether a real one
//! is good is `aspis-token`'s affair.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use aspis_call::{
    MAX_INLINE,
    authorize::{Authorizer, Bootstrap, Decision, Denied, GoesOn, Objects},
    grants::Grant,
    limits::{Served, Table},
    server::Core,
    session::{Session as Open, SessionId},
};
use aspis_interfaces::aspis::bind::{
    grants::v1::{self as grants, methods as minting},
    v1::{self as binding, methods, types::Credentials},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Kernel, LongParts, NotBound, NotServing, Parts, Prover, Server, ServerPort, Session,
    Stop, TokenBinder, Turn, Until, Want,
    server::LongNeeds,
    shown::{Ask, BODY_LEN, Lasts, NotShown, Purpose, REQUEST_LEN, Shown, WORD_LEN},
    testing::{Fault, MEMORY, Node, Op, Thread},
};
use desk::{
    COUNTER, Client, Desk, LIMITS, Loop, OPEN, PEEK, Process, RUN, SERVED, Shop, WATCH, ask, call,
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Deadline},
    error::{Outcome, RpcError},
    rpc::v1::{
        errors::detail,
        types::{SessionEnd, TokenProblem},
    },
    view::{Str, Unknown},
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
const BIND: u16 = methods::bind::NUMBER;
const WORD: u16 = methods::word::NUMBER;
const RENEW: u16 = methods::renew::NUMBER;

/// The pages of memory that a request with tokens needs.
const PAGES: usize = BODY_LEN.div_ceil(4_096);

fn u() -> Unknown<'static> {
    Unknown::default()
}

// ---- The authorizer ---------------------------------------------------------

/// What the authorizer heard, and what it says next.
#[derive(Default)]
struct Mind {
    word: Option<[u8; WORD_LEN]>,
    /// A bind without credentials is [`Bootstrap`]'s.
    below: bool,
    heard: Vec<String>,
    used: Vec<String>,
    /// What it answers when it is asked whether a session goes on. Yes, when
    /// nothing is left.
    goes: VecDeque<GoesOn>,
    /// The count that a session lasts until.
    ends: Option<u64>,
    /// What `tend` has to do, and when.
    over: VecDeque<(u64, SessionId, SessionEnd)>,
    ids: Vec<SessionId>,
    /// It refuses each request with this, after the proof was used.
    refuses: Option<(RpcError<'static>, u64)>,
}

impl Mind {
    fn hears(&mut self, what: impl Into<String>) {
        self.heard.push(what.into());
    }

    /// The place of a session among those that it has heard of.
    fn of(&self, id: SessionId) -> usize {
        let at = self.ids.iter().rposition(|i| *i == id);
        at.map_or(0, |i| i + 1)
    }
}

#[derive(Clone, Default)]
struct Guard(Rc<RefCell<Mind>>);

/// The proof that this request needs.
fn proof(word: &[u8; WORD_LEN], purpose: Purpose<'_>) -> String {
    let word = word[0];
    match purpose {
        Purpose::Bind { groups, label } => {
            let groups = groups.map(|g| g.iter().map(|g| g.to_string()).collect::<Vec<_>>());
            format!("bind {word} {groups:?} {label}")
        }
        Purpose::Renew { session } => format!("renew {word} {session}"),
    }
}

fn rejected(reason: TokenProblem) -> Denied {
    Denied::Error(RpcError::TokenRejected(detail::TokenRejected {
        reason,
        unknown_: u(),
    }))
}

impl Guard {
    fn check(&self, shown: &Credentials<'_>, purpose: Purpose<'_>) -> Result<(), Denied> {
        let mut m = self.0.borrow_mut();
        let Credentials::Tokens(t) = shown else {
            return Err(rejected(TokenProblem::OTHER));
        };
        assert_eq!(t.wit.to_string(), "w".repeat(9_000));
        assert_eq!(
            t.access.as_ref().map(|a| a.to_string()).as_deref(),
            Some("ann")
        );
        // Each proof has a number of its own at the end.
        let given = t.proof.to_string();
        let what = given.rsplit_once(' ').unwrap().0;
        if what != proof(&m.word.unwrap(), purpose) || m.used.contains(&given) {
            return Err(rejected(TokenProblem::BAD_PROOF));
        }
        m.used.push(given);
        match &m.refuses {
            Some((e, 0)) => Err(Denied::Error(e.clone())),
            Some((e, wait)) => Err(Denied::Later(e.clone(), *wait)),
            None => Ok(()),
        }
    }
}

impl Authorizer for Guard {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &methods::bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let label = req.label.to_string();
        let groups: Option<Vec<Str<'_>>> = req.groups.as_ref().map(|g| g.iter().collect());
        match &req.credentials {
            Some(c) => {
                let groups = groups.as_deref();
                self.check(
                    c,
                    Purpose::Bind {
                        groups,
                        label: &label,
                    },
                )?;
            }
            None if self.0.borrow().below => {}
            None => return Err(rejected(TokenProblem::OTHER)),
        }
        let plain = methods::bind::Request {
            credentials: None,
            ..req.clone()
        };
        let d = Bootstrap.authorize(grant, &plain, served, objects)?;
        self.0.borrow_mut().hears("yes");
        Ok(d)
    }

    fn word(&self) -> Option<[u8; WORD_LEN]> {
        self.0.borrow().word
    }

    fn opened(&mut self, id: SessionId, session: &Open) -> Option<u64> {
        let mut m = self.0.borrow_mut();
        m.ids.push(id);
        let text = format!("opened {} as {}", m.of(id), session.number);
        m.hears(text);
        m.ends
    }

    fn not_opened(&mut self) {
        self.0.borrow_mut().hears("not opened");
    }

    fn issued(&mut self, id: SessionId, through: SessionId) {
        let mut m = self.0.borrow_mut();
        let from = m.of(through);
        m.ids.push(id);
        let text = format!("issued {} through {from}", m.of(id));
        m.hears(text);
    }

    fn ended(&mut self, id: SessionId) {
        let mut m = self.0.borrow_mut();
        let text = format!("ended {}", m.of(id));
        m.hears(text);
    }

    fn goes_on(&mut self, id: SessionId, _: &Open) -> GoesOn {
        let mut m = self.0.borrow_mut();
        let text = format!("asked {}", m.of(id));
        m.hears(text);
        m.goes.pop_front().unwrap_or(GoesOn::Yes)
    }

    fn renew<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Open,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        assert_eq!(grant.number, 1);
        let purpose = Purpose::Renew {
            session: session.number,
        };
        self.check(shown, purpose)?;
        let mut m = self.0.borrow_mut();
        let text = format!("renewed {}", m.of(id));
        m.hears(text);
        m.ends = m.ends.map(|e| e + 1_000);
        Ok(m.ends.unwrap())
    }

    fn due(&self) -> Option<u64> {
        self.0.borrow().over.front().map(|o| o.0)
    }

    fn tend(&mut self, now: u64) -> Option<(SessionId, SessionEnd)> {
        let mut m = self.0.borrow_mut();
        let (at, id, why) = m.over.pop_front()?;
        assert!(at <= now, "not before it is due");
        Some((id, why))
    }
}

// ---- The server -------------------------------------------------------------

type Guarded = Server<'static, Thread, Guard, 1, 5, 40, 20, 24, 20>;

struct Site {
    node: Node,
    process: Process,
    k: Thread,
    endpoint: CSlot,
    server: Rc<RefCell<Guarded>>,
    shop: Rc<RefCell<Shop>>,
    mind: Rc<RefCell<Mind>>,
}

/// What requests with tokens need of a server: room for one, and no buffer.
fn room(k: &Thread, len: usize) -> LongParts<'static, 'static, Thread> {
    LongParts {
        copier: k.copier(PAGES as u64 + 1),
        room: Vec::leak(vec![0; len]),
        buffers: &mut [],
        loans: &mut [],
        shares: Table {
            total: 0,
            floor: 0,
            max: 0,
        },
    }
}

/// A server's process with an endpoint, a reply object and a memory object.
fn process(node: &Node) -> (Process, [CSlot; 3]) {
    let mut process = Process::new(node);
    let at @ [endpoint, reply, memory] = [1, 2, 3].map(|i| process.fix(i));
    process.k.endpoint(endpoint);
    process.k.reply_object(reply);
    let rights = Rights::READ.union(Rights::WRITE);
    process.k.object(memory, MEMORY, rights, true);
    (process, at)
}

fn starts(
    process: &Process,
    [endpoint, reply, _]: [CSlot; 3],
    guard: Guard,
    long: Option<LongParts<'static, 'static, Thread>>,
) -> Result<Guarded, NotServing> {
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 0,
        served: &SERVED,
        long,
    };
    let caller = desk::caller(&process.k, process.space, || Some(*b"server01"));
    Server::start(parts, &caller, guard)
}

impl Site {
    fn new(node: &Node) -> Site {
        let guard = Guard::default();
        let mind = guard.0.clone();
        mind.borrow_mut().word = Some([1; WORD_LEN]);
        mind.borrow_mut().ends = Some(9_000);
        let (process, at) = process(node);
        let long = room(&process.k, BODY_LEN);
        let server = starts(&process, at, guard, Some(long)).unwrap();
        let site = Site {
            node: node.clone(),
            k: process.k.clone(),
            endpoint: at[0],
            server: Rc::new(RefCell::new(server)),
            shop: Rc::new(RefCell::new(Shop::new(&process, at[2]))),
            process,
            mind,
        };
        let (server, shop) = (site.server.clone(), site.shop.clone());
        node.serve(&site.k, site.endpoint, move || {
            let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
            let mut buf = [0; MAX_INLINE];
            while server.turn(&mut *shop, &mut buf) == Turn::Message {}
        });
        site
    }

    /// The client's one grant, minted as a spawner does.
    fn grant(&self, client: &mut Client) -> CSlot {
        let k = client.k.clone();
        let minter = client.process.space.alloc().unwrap();
        self.with(|core, port, _| {
            let made = core.issue_minter(port).unwrap();
            let from = (&self.k, made.cap);
            self.node.give(from, (&k, minter), Rights(15), 0);
            self.process.space.discard(&self.k, made.cap);
        });
        let mut to = grants::Client {
            channel: client.open(minter),
        };
        let req = minting::mint::Request {
            number: 1,
            object: None,
            role: None,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = to.mint(&NOW, req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        let req = minting::allow::Request {
            number: 1,
            allows: grants::types::Allowed {
                interface: COUNTER.id,
                major: 1,
                groups: None,
                unknown_: u(),
            },
            unknown_: u(),
        };
        to.allow(&NOW, req).unwrap();
        let kept = client.process.fix(9);
        k.move_to(cap, kept).unwrap();
        client.process.space.free(cap);
        drop(to);
        self.heard();
        kept
    }

    fn with<T>(
        &self,
        f: impl FnOnce(
            &mut Core<CSlot, Guard, 1, 5, 40, 20, 24, 20>,
            &ServerPort<'static, Thread>,
            &mut Shop,
        ) -> T,
    ) -> T {
        let (mut server, mut shop) = (self.server.borrow_mut(), self.shop.borrow_mut());
        let (core, port) = server.split();
        f(core, port, &mut shop)
    }

    /// What the authorizer has heard since the last time.
    fn heard(&self) -> Vec<String> {
        std::mem::take(&mut self.mind.borrow_mut().heard)
    }

    fn says(&self, next: GoesOn) {
        self.mind.borrow_mut().goes.push_back(next);
    }
}

// ---- The client -------------------------------------------------------------

/// A program with tokens.
struct Program {
    wit: String,
    proof: String,
    made: u32,
    /// Its proofs are for something else than was asked.
    wrong: bool,
    loggedin: bool,
    objects: Vec<Option<[u8; 32]>>,
}

impl Program {
    fn new() -> Program {
        Program {
            wit: "w".repeat(9_000),
            proof: String::new(),
            made: 0,
            wrong: false,
            loggedin: true,
            objects: Vec::new(),
        }
    }
}

impl Prover for Program {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        assert_eq!(ask.interface.id, COUNTER.id);
        self.objects.push(ask.object);
        self.made += 1;
        let what = proof(ask.word, ask.purpose);
        let wrong = if self.wrong { "un" } else { "" };
        self.proof = format!("{wrong}{what} {}", self.made);
        self.loggedin.then_some(Shown {
            access: Some("ann"),
            wit: &self.wit,
            proof: &self.proof,
        })
    }
}

/// A client's binder, with a buffer in slot 20.
fn binder(client: &mut Client, grant: CSlot) -> TokenBinder<'static, Thread> {
    let at = client.process.fix(20);
    client.k.memory(at, PAGES);
    let mut long = client.long(30);
    let window = client.k.map(at, 0, PAGES as u64, true).unwrap();
    let out = aspis_session::Buffer::new(&client.k, client.process.space, at, window);
    long.out = Some(out.unwrap());
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
    TokenBinder::new(&caller, grant, long)
}

fn world() -> (Site, Client, CSlot) {
    let node = Node::new();
    let site = Site::new(&node);
    let mut client = Client::new(&node, 0);
    let grant = site.grant(&mut client);
    client.k.take_ops();
    (site, client, grant)
}

fn called(k: &Thread) -> Vec<u16> {
    let of = |op| match op {
        Op::Call(s) => Some(s.method()),
        _ => None,
    };
    k.take_ops().into_iter().filter_map(of).collect()
}

fn failed(error: &'static str, problem: Option<TokenProblem>, wait: Option<u64>) -> NotShown {
    NotShown::Call {
        error,
        outcome: Outcome::Refused,
        problem,
        retry_after: wait,
    }
}

fn refused(b: &mut TokenBinder<'static, Thread>, want: &Want<'_>, p: &mut Program) -> NotShown {
    match b.bind(want, p, Until::Never) {
        Ok(_) => panic!("it is bound"),
        Err(e) => e,
    }
}

const BAD: Option<TokenProblem> = Some(TokenProblem::BAD_PROOF);

// ---- The tests --------------------------------------------------------------

/// Whoever logs what a prover gave logs no token.
#[test]
fn tokens_have_no_debug_text() {
    let shown = Shown {
        access: Some("the-access-token"),
        wit: "the-wit",
        proof: "the-proof",
    };
    assert_eq!(format!("{:?}", Some(shown)), "Some(Shown(..))");
}

#[test]
fn a_bind_with_tokens_gives_a_session_that_lasts() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let groups = ["all".into()];
    let want = Want {
        groups: Some(&groups),
        ..Want::all(&COUNTER, "a client")
    };
    client.k.take_ops();
    let mut one = b.bind(&want, &mut p, Until::At(5_000)).unwrap();
    // The minter's session was the server's first.
    let lasts = Lasts {
        number: 2,
        ends: 9_000,
    };
    assert_eq!(one.lasts, Some(lasts));
    assert_eq!(called(&client.k), [WORD, BIND]);
    // The word is asked for once.
    let two = b.bind(&want, &mut p, Until::At(5_000)).unwrap();
    assert_eq!(called(&client.k), [BIND]);
    assert_eq!(two.lasts.unwrap().number, 3);
    assert_eq!(
        site.heard(),
        ["yes", "opened 1 as 2", "yes", "opened 2 as 3"]
    );

    assert_eq!(
        call(&mut one.session, RUN, &NOW, ask(0), &[]).unwrap().run,
        1
    );
    drop(two);
    drop(one);
    assert_eq!(site.heard(), ["asked 1", "ended 2", "ended 1"]);
    // One that needs no renewal has neither a number nor an end.
    site.mind.borrow_mut().ends = None;
    assert_eq!(b.bind(&want, &mut p, Until::Never).unwrap().lasts, None);
    drop(b.into_long());
}

#[test]
fn a_new_word_costs_one_more_try() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let one = b.bind(&want, &mut p, Until::Never).unwrap();
    client.k.take_ops();
    // The manager draws a new one. Its proof before is worth nothing.
    site.mind.borrow_mut().word = Some([2; WORD_LEN]);
    let two = b.bind(&want, &mut p, Until::Never).unwrap();
    assert_eq!(called(&client.k), [BIND, WORD, BIND]);
    assert_eq!(p.made, 3);
    site.mind.borrow_mut().word = Some([3; WORD_LEN]);
    let number = one.lasts.unwrap().number;
    let lasts = b.renew(&want, number, &mut p, Until::Never).unwrap();
    assert_eq!((lasts.number, lasts.ends), (number, 10_000));
    assert_eq!(called(&client.k), [RENEW, WORD, RENEW]);

    // A proof that is bad for another reason is tried once.
    p.wrong = true;
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, failed("token_rejected", BAD, None));
    assert_eq!(called(&client.k), [BIND, WORD]);
    // And with a new word twice.
    site.mind.borrow_mut().word = Some([4; WORD_LEN]);
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, failed("token_rejected", BAD, None));
    assert_eq!(called(&client.k), [BIND, WORD, BIND]);
    p.loggedin = false;
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, NotShown::Nothing);
    assert_eq!(called(&client.k), []);
    drop((one, two));
}

/// The proof is used up by a refusal, so the binder sends none again by itself.
/// The caller hears how long to wait.
#[test]
fn a_refusal_is_the_callers() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want {
        object: Some([9; 32]),
        ..Want::all(&COUNTER, "client")
    };
    // The grant's server is its own object, and has none with an ID.
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, failed("no_such_object", None, None));
    assert_eq!(p.objects, [Some([9; 32])]);
    client.k.take_ops();
    let stale = RpcError::TreeTooStale(detail::TreeTooStale { unknown_: u() });
    site.mind.borrow_mut().refuses = Some((stale, 7_000_000));
    let want = Want::all(&COUNTER, "client");
    let from = site.node.now();
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, failed("tree_too_stale", None, Some(7_000_000)));
    assert_eq!(called(&client.k), [BIND]);
    assert_eq!(site.node.now(), from, "nobody waited");
    assert_eq!(site.heard(), [""; 0]);
}

#[test]
fn a_renewal_is_the_same_grants() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let one = b.bind(&want, &mut p, Until::Never).unwrap();
    let number = one.lasts.unwrap().number;
    site.heard();
    b.renew(&want, number, &mut p, Until::Never).unwrap();
    assert_eq!(site.heard(), ["renewed 1"]);
    // One that is there and was bound on no grant, one that never was, and
    // one that is over. None of these is the authorizer's to decide.
    let other = site.with(|core, port, _| {
        let payer = core.open_account().unwrap();
        let s = core.issue(payer, desk::session("other"), port).unwrap();
        site.process.space.discard(&site.k, s.cap);
        core.registry().session(s.session).unwrap().number
    });
    drop(one);
    site.heard();
    for n in [other, 77, number] {
        let e = b.renew(&want, n, &mut p, Until::Never).unwrap_err();
        assert_eq!(e, failed("session_ended", None, None));
    }
    assert_eq!(site.heard(), [""; 0]);
    // A proof for a bind isn't one for a renewal, nor for another session.
    let mut two = b.bind(&want, &mut p, Until::Never).unwrap();
    let number = two.lasts.unwrap().number;
    p.wrong = true;
    let e = b.renew(&want, number, &mut p, Until::Never).unwrap_err();
    assert_eq!(e, failed("token_rejected", BAD, None));
    // It goes on until its old end.
    call(&mut two.session, PEEK, &NOW, ask(0), &[]).unwrap();
}

#[test]
fn a_session_is_asked_about_before_it_gives_anything() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let mut s = b.bind(&want, &mut p, Until::Never).unwrap().session;
    s.set_auto_retries(0);
    let stream = call(&mut s, WATCH, &NOW, ask(0), &[]).unwrap().stream;
    let stream = stream.unwrap().stream;
    let runs = || site.shop.borrow().total;
    let ran = runs();
    site.heard();

    // Not now: nothing runs, and the client may come again.
    let not_now = || site.says(GoesOn::NotNow(5_000_000));
    for method in [RUN, PEEK, OPEN] {
        not_now();
        let e = call(&mut s, method, &NOW, ask(0), &[]).unwrap_err();
        e.is("overloaded", Outcome::Refused);
    }
    not_now();
    let cap = *s.cap();
    let late = Deadline::At(site.node.now() + 1);
    assert_eq!(s.dup(&cap, late).unwrap_err().outcome, Outcome::Refused);
    not_now();
    let e = s.stream_ready(stream, late).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    not_now();
    assert!(s.stream_next(stream, 0, 1, late).is_err());
    assert_eq!(site.heard(), ["asked 1"; 6]);
    assert_eq!(runs(), ran);

    // Yes: each gives what it does.
    let dup = s.dup(&cap, Deadline::Inherit).unwrap();
    let ec = s.stream_ready(stream, Deadline::Inherit).unwrap();
    s.stream_next(stream, 0, 1, Deadline::Inherit).unwrap();
    client.delete(ec);
    assert_eq!(site.heard(), ["asked 1"; 3]);
    // Nobody is asked before something is given back.
    s.stream_close(stream);
    s.close(dup);
    let _ = call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    assert_eq!(site.heard(), ["asked 1"]);

    // Over: the session ends at once, for the reason that was given.
    site.says(GoesOn::Over(SessionEnd::REVOKED));
    let ran = runs();
    let e = call(&mut s, RUN, &NOW, ask(0), &[]).unwrap_err();
    e.is("session_ended", Outcome::Refused);
    assert_eq!(site.heard(), ["asked 1", "ended 1"]);
    let e = call(&mut s, RUN, &NOW, ask(0), &[]).unwrap_err();
    e.is("session_ended", Outcome::Unreachable);
    assert_eq!((site.heard(), runs()), (Vec::new(), ran));
}

/// While the authorizer asked somebody else, the client's time ran out.
#[test]
fn an_answer_that_took_too_long_runs_nothing() {
    struct Slow(Guard, Node);
    impl Authorizer for Slow {
        fn authorize<C>(
            &mut self,
            grant: &Grant<C>,
            req: &methods::bind::Request<'_>,
            served: &[Served],
            objects: &dyn Objects,
        ) -> Result<Decision, Denied> {
            self.0.authorize(grant, req, served, objects)
        }
        fn word(&self) -> Option<[u8; WORD_LEN]> {
            self.0.word()
        }
        fn goes_on(&mut self, _: SessionId, _: &Open) -> GoesOn {
            self.1.pass(100);
            GoesOn::Yes
        }
    }
    let node = Node::new();
    let guard = Guard::default();
    guard.0.borrow_mut().word = Some([1; WORD_LEN]);
    let (process, [endpoint, reply, memory]) = process(&node);
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 0,
        served: &SERVED,
        long: Some(room(&process.k, BODY_LEN)),
    };
    let caller = desk::caller(&process.k, process.space, || Some(*b"server01"));
    let slow = Slow(guard, node.clone());
    let mut server: Server<'_, Thread, Slow, 1, 5, 40, 20, 24, 20> =
        Server::start(parts, &caller, slow).unwrap();
    let shop = Rc::new(RefCell::new(Shop::new(&process, memory)));
    let client = Client::new(&node, 0);
    let to = client.process.space.alloc().unwrap();
    {
        let (core, port) = server.split();
        let payer = core.open_account().unwrap();
        let s = core.issue(payer, desk::session("client"), port).unwrap();
        node.give((&process.k, s.cap), (&client.k, to), Rights(15), 0);
    }
    let served = shop.clone();
    node.serve(&process.k, endpoint, move || {
        let mut shop = served.borrow_mut();
        while server.turn(&mut *shop, &mut [0; MAX_INLINE]) == Turn::Message {}
    });
    let mut s = client.open(to);
    let by = |count| CallOptions {
        deadline: Deadline::At(node.now() + count),
        again: None,
    };
    call(&mut s, RUN, &by(150), ask(0), &[]).unwrap();
    call(&mut s, RUN, &by(50), ask(0), &[]).unwrap_err();
    assert_eq!(shop.borrow().total, 1);
}

/// The answer of a request that has run is given again without a question,
/// since it was allowed then.
#[test]
fn an_answer_is_given_again_without_a_question() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let mut s = b.bind(&want, &mut p, Until::Never).unwrap().session;
    s.set_auto_retries(0);
    site.heard();
    client.k.fault_at(0, Fault::CancelAfter);
    let e = call(&mut s, RUN, &NOW, ask(0), &[]).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate, "{e:?}");
    site.says(GoesOn::NotNow(5_000_000));
    let again = CallOptions {
        again: Some(e.sent.unwrap()),
        ..NOW
    };
    assert_eq!(call(&mut s, RUN, &again, ask(0), &[]).unwrap().run, 1);
    assert_eq!((site.heard().len(), site.shop.borrow().total), (1, 1));
    // The next request is a new one.
    let e = call(&mut s, RUN, &NOW, ask(0), &[]).unwrap_err();
    e.is("overloaded", Outcome::Refused);
}

/// A method's session is one that no bind asked for.
#[test]
fn a_session_that_a_method_makes_is_heard_of() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let mut s = b.bind(&want, &mut p, Until::Never).unwrap().session;
    site.heard();
    let got = call(&mut s, OPEN, &NOW, ask(0), &[]).unwrap();
    assert_eq!(site.heard(), ["asked 1", "issued 2 through 1"]);
    let mut other = client.open(got.caps[0]);
    call(&mut other, PEEK, &NOW, ask(0), &[]).unwrap();
    drop(other);
    assert_eq!(site.heard(), ["asked 2", "ended 2"]);
    drop(s);
    assert_eq!(site.heard(), ["ended 1"]);
}

/// However a session ends, its authorizer hears of it once.
#[test]
fn every_end_is_heard() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let mut all = Vec::new();
    for _ in 0..4 {
        all.push(b.bind(&want, &mut p, Until::Never).unwrap().session);
    }
    site.heard();
    let ids = site.mind.borrow().ids.clone();
    // One session, by its ID.
    let end =
        |id| site.with(|core, port, shop| core.end_session(id, SessionEnd::EXPIRED, shop, port));
    assert!(end(ids[1]) && !end(ids[1]));
    assert_eq!(site.heard(), ["ended 2"]);
    let e = call(&mut all[1], PEEK, &NOW, ask(0), &[]).unwrap_err();
    e.is("session_ended", Outcome::Unreachable);
    call(&mut all[0], PEEK, &NOW, ask(0), &[]).unwrap();
    // With a stream, which the service hears of.
    call(&mut all[2], WATCH, &NOW, ask(0), &[]).unwrap();
    site.heard();
    assert!(end(ids[2]));
    assert_eq!(site.shop.borrow().ends.len(), 1);
    assert_eq!(site.heard(), ["ended 3"]);
    // All of the grant's.
    site.with(|core, port, shop| core.end_grant(1, shop, port));
    assert_eq!(site.heard(), ["ended 1", "ended 4"]);
    drop(all);
    assert_eq!(site.heard(), [""; 0]);
}

/// An idle server ends its sessions in time.
#[test]
fn what_is_due_happens_without_a_message() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let one = b.bind(&want, &mut p, Until::Never).unwrap();
    let mut two = b.bind(&want, &mut p, Until::Never).unwrap();
    let ids = site.mind.borrow().ids.clone();
    site.heard();
    let now = site.node.now();
    let why = SessionEnd::EXPIRED;
    let over = [(now + 50, ids[0], why), (now + 50, ids[1], why)];
    site.mind.borrow_mut().over.extend(over);
    // The program's loop (`Server`'s docs).
    let turn = || {
        let (mut server, mut shop) = (site.server.borrow_mut(), site.shop.borrow_mut());
        let due = server.tend(&mut *shop);
        let mut buf = [0; MAX_INLINE];
        (due, server.turn_until(&mut *shop, &mut buf, due))
    };
    assert_eq!(turn(), (Some(now + 50), Turn::TimedOut));
    assert_eq!((site.node.now(), site.heard()), (now + 50, vec![]));
    // One piece in each turn. The next is past already, so it doesn't wait.
    assert_eq!(turn(), (Some(now + 50), Turn::TimedOut));
    assert_eq!(
        (site.node.now(), site.heard()),
        (now + 50, vec!["ended 1".into()])
    );
    call(&mut two.session, PEEK, &NOW, ask(0), &[]).unwrap();
    assert_eq!(turn(), (None, Turn::Stop(Stop::Canceled)));
    assert_eq!(site.heard(), ["asked 2", "ended 2"]);
    let e = call(&mut two.session, PEEK, &NOW, ask(0), &[]).unwrap_err();
    e.is("session_ended", Outcome::Unreachable);
    drop((one, two));
}

/// A yes that opens nothing is taken back, so the authorizer keeps nothing.
#[test]
fn a_yes_without_room_is_taken_back() {
    let (site, mut client, grant) = world();
    let mut b = binder(&mut client, grant);
    let mut p = Program::new();
    let want = Want::all(&COUNTER, "client");
    let most = usize::from(LIMITS.badges.max);
    let bind =
        |b: &mut TokenBinder<'static, Thread>, p: &mut Program| b.bind(&want, p, Until::Never);
    let all: Vec<_> = (0..most).map(|_| bind(&mut b, &mut p).unwrap()).collect();
    site.heard();
    let e = refused(&mut b, &want, &mut p);
    assert_eq!(e, failed("resource_limit", None, None));
    assert_eq!(site.heard(), ["yes", "not opened"]);
    drop(all);
    bind(&mut b, &mut p).unwrap();
}

/// What a grant can do says which `aspis.bind` its server speaks.
#[test]
fn who_takes_tokens_speaks_the_newer_bind() {
    let node = Node::new();
    let site = Site::new(&node);
    let old = Desk::new(&node, Loop::Turn);
    for takes in [true, false] {
        let mut client = Client::new(&node, 0);
        let grant = if takes {
            site.mind.borrow_mut().below = true;
            site.grant(&mut client)
        } else {
            desk::grant_in(&old, &mut client, None, 9)
        };
        let may = client.k.identify(grant).unwrap();
        assert_eq!(may.rights.contains(Rights::GRANT), takes);
        // A bind without credentials is the same to both.
        let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[1]);
        let want = Want::all(&COUNTER, "client");
        let mut plain = Binder::new(&caller, grant);
        let mut s = plain.bind(&want, Until::Never).unwrap();
        call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
        drop((s, plain));
        // So is one of a client that has never heard of 1.1.
        let channel: Session<'_, Thread> = Session::borrowed(&caller, grant, 0);
        let mut c = binding::Client { channel };
        let req = |credentials| methods::bind::Request {
            object: None,
            interface: COUNTER.id,
            major: 1,
            minimum_minor: 0,
            groups: None,
            credentials,
            label: "client".into(),
            unknown_: u(),
        };
        let mut got = c.bind(&NOW, req(None)).unwrap();
        assert_eq!((got.reply.number, got.reply.ends), (None, None));
        let (cap, minor) = got
            .caps
            .take_bound(got.reply.session, &COUNTER, 0, got.reply.minor)
            .unwrap();
        assert_eq!(minor, 0);
        drop(client.open(cap));
        drop(c);

        // Tokens.
        let mut b = binder(&mut client, grant);
        let mut p = Program::new();
        let got = b.bind(&want, &mut p, Until::Never);
        if takes {
            drop(got.unwrap());
        } else {
            assert_eq!(got.err(), Some(failed("no_such_method", None, None)));
            assert_eq!(p.made, 0, "nothing was shown");
            // Short ones that fit a message are refused, and never ignored.
            let channel: Session<'_, Thread> = Session::borrowed(&caller, grant, binding::MINOR);
            let mut c = binding::Client { channel };
            let tokens = Credentials::Tokens(binding::types::Tokens {
                access: None,
                wit: "wit".into(),
                proof: "proof".into(),
            });
            let e = c.bind(&NOW, req(Some(tokens))).unwrap_err();
            let Some(RpcError::ValueTooNew(d)) = e.rpc() else {
                panic!("{e:?}");
            };
            assert_eq!((d.since_minor, e.outcome), (1, Outcome::Refused));
        }
    }
    // A server that takes tokens says no itself to a bind without any.
    site.mind.borrow_mut().below = false;
    let mut client = Client::new(&node, 1);
    let to = client.process.fix(9);
    let grant = site.with(|core, port, _| {
        let r = core.registry();
        let at = r.grant_of(1).unwrap();
        let badge = aspis_call::badge::Badge::grant(r.grant(at).unwrap().number);
        r.copy_of(badge, port).unwrap().unwrap()
    });
    node.give((&site.k, grant), (&client.k, to), Rights(15), 0);
    let caller = desk::caller(&client.k, client.process.space, desk::PREFIXES[2]);
    let mut plain = Binder::new(&caller, to);
    let Err(NotBound::Call(e)) = plain.bind(&Want::all(&COUNTER, "client"), Until::Never) else {
        panic!("it is bound");
    };
    assert_eq!(e.rpc().and_then(|e| e.name()), Some("token_rejected"));
}

#[test]
fn a_server_without_room_for_tokens_doesnt_start() {
    let node = Node::new();
    let guard = Guard::default();
    guard.0.borrow_mut().word = Some([1; WORD_LEN]);
    let (process, at) = process(&node);
    let no_room = Err(NotServing::NoRoom {
        interface: "aspis.bind",
        major: 1,
        method: BIND,
        needs: LongNeeds::Request(BODY_LEN as u64),
    });
    let short = room(&process.k, BODY_LEN - 1);
    for long in [None, Some(short)] {
        let got = starts(&process, at, guard.clone(), long).map(|_| ());
        assert_eq!(got, no_room);
    }
    // Without a word it needs none.
    let without = starts(&process, at, Guard::default(), None);
    assert!(without.is_ok());
    drop(without);

    let caller = desk::caller(&process.k, process.space, || Some(*b"server01"));
    let [endpoint, reply, started] = at;
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 0,
        served: &desk::SERVED_CALLS,
        long: None,
    };
    let got = Guarded::start_passive(parts, &caller, guard, started).map(|_| ());
    assert_eq!(got, Err(NotServing::Credentials));
}

/// What a program sets aside for a binder and its buffer.
#[test]
fn a_request_with_tokens_has_a_known_length() {
    assert_eq!(BODY_LEN, 28_308);
    assert_eq!(REQUEST_LEN, 28_564);
    assert_eq!(PAGES, 7);
    let len = std::mem::size_of::<TokenBinder<'static, Thread>>();
    println!("a binder has {len} octets, on the fake kernel");
    assert!(len < REQUEST_LEN + 4_096, "{len}");
}
