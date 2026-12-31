// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.pad/1` from end to end, on the fake kernel: programs that bind dm
//! with their grants, a person at the keyboard, and a second thread that asks
//! managers.
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

mod common;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    authorize::Bootstrap,
    limits::{Tables, Timing},
    loans::Loan,
};
use aspis_dm::{
    errands::{Cause, Errands, Groups, Outcome, Wanted, What},
    limits::{ASK, PROGRAMS, QUESTIONS},
    pads::{For, Pads},
    serve::{
        ANSWERS, Around, LIMITS, LIMITS_WITH_OFFER, LONGEST_ANSWER, LONGEST_REQUEST, PadServer,
        SERVED, kind,
    },
    typed::{Action as Pressed, Key},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    pad::v1::{self as pad, methods, types},
};
use aspis_pad::{
    copied::Copied,
    taste::Action,
    transcript::{Kind, Who},
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Binder, Buffer, Caller, Kernel as _, Long, LongParts, Parts, Server, Session, Space, Stop,
    Turn as Served, Until, Want,
    ids::Prefix,
    testing::{Fault, Node, Thread},
};
use aspis_startup_block::SelfRecord;
use common::{Reached, Rng, SIZE, last, runs};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Deadline},
    error::{CallError, LocalError},
    view::{Bytes, Seq, Unknown},
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
/// 1,000 counts a second.
const T: Timing = Timing::at(1_000);
const PAGE: usize = 4_096;

/// Whole pages for so many octets. A copier needs one more, since a body may
/// begin anywhere in a page.
const fn pages(octets: u64) -> usize {
    octets as usize / PAGE + 1
}

type Chan = Session<'static, Thread>;
/// Room for a call with as many lines as there may be.
const WIDE: usize = 320 * 1_024;

fn u() -> Unknown<'static> {
    Unknown::default()
}

struct Process {
    /// The groups of its grant, which it names when it binds.
    groups: &'static [&'static str],
    k: Thread,
    space: &'static Space,
    prefix: Prefix,
}

impl Process {
    fn new(node: &Node, prefix: Prefix) -> Process {
        let k = node.process();
        // As a spawner gives them: 128 are its own, and with a table of 1,024
        // the rest are free.
        let slots = Slots::from_self(&SelfRecord {
            root_cnode: 1,
            radix: 10,
            guard_size: 54,
            first_free: 128,
            ..SelfRecord::default()
        });
        // A server's turn is the node's for as long as it lasts.
        let space = Box::leak(Box::new(Space::new(&mut slots.unwrap())));
        Process {
            groups: &[],
            k,
            space,
            prefix,
        }
    }

    fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: self.prefix,
            timing: T,
        }
    }

    /// Memory for a long body, in this slot.
    fn buffer(&self, index: u64, octets: u64) -> Buffer<'static, Thread> {
        let at = self.k.slot(index);
        self.k.memory(at, pages(octets));
        let window = self.k.map(at, 0, pages(octets) as u64, true).unwrap();
        Buffer::new(&self.k, self.space, at, window).unwrap()
    }
}

/// What the program has of the kernel.
struct Program {
    k: Thread,
    space: &'static Space,
    node: Node,
    points: [CSlot; PROGRAMS],
}

impl Around<CSlot> for Program {
    fn now(&self) -> u64 {
        self.node.now() * 1_000_000
    }

    fn copy(&self, place: usize) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().unwrap();
        self.k
            .copy(self.points[place], to, Rights::READ)
            .map(|()| to)
    }

    fn second(&self, copy: &CSlot) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().unwrap();
        self.k.copy(*copy, to, Rights(15)).map(|()| to)
    }

    fn ring(&self, place: usize) {
        assert!(self.k.advance(self.points[place]));
    }

    fn renew(&self, place: usize) {
        assert!(self.k.revoke(self.points[place]));
    }
}

/// As many as [`LIMITS`] needs.
type Runtime = Server<'static, Thread, Bootstrap, 16, 17, 82, 0, 132, 0>;
type Pads1 = PadServer<'static, CSlot, u8, Program>;

struct Place {
    node: Node,
    dm: Process,
    pads: Rc<RefCell<Pads1>>,
    root: Process,
    minter: grants::Client<Chan>,
}

/// The slot of a program's grant.
const GRANT: u64 = 1;

impl Place {
    fn new() -> Place {
        let node = Node::new();
        let dm = Process::new(&node, || Some(*b"dm000000"));
        let k = &dm.k;
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let points = std::array::from_fn(|i| {
            let at = k.slot(10 + i as u64);
            k.eventcount(at);
            at
        });
        let count = u64::from(ANSWERS.total);
        let buffers: Vec<_> = (0..count)
            .map(|i| dm.buffer(40 + i, LONGEST_ANSWER))
            .collect();
        let loans = vec![Loan::Lost; buffers.len()];
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 0,
            served: &SERVED,
            long: Some(LongParts {
                copier: k.copier(pages(LONGEST_REQUEST) as u64 + 1),
                room: Vec::leak(vec![0; LONGEST_REQUEST as usize]),
                buffers: Vec::leak(buffers),
                loans: Vec::leak(loans),
                shares: ANSWERS,
            }),
        };
        let mut runtime = Runtime::start(parts, &dm.caller(), Bootstrap).unwrap();
        let root = Process::new(&node, || Some(*b"root0000"));
        let minter = {
            let (core, port) = runtime.split();
            let made = core.issue_minter(port).unwrap();
            let to = root.space.alloc().unwrap();
            node.give((k, made.cap), (&root.k, to), Rights(15), 0);
            dm.space.discard(k, made.cap);
            grants::Client {
                channel: Session::new(&root.caller(), to, grants::MINOR),
            }
        };
        let errands = Box::leak(Box::new(Errands::new().unwrap()));
        errands.log_in();
        let program = Program {
            k: k.clone(),
            space: dm.space,
            node: node.clone(),
            points,
        };
        let pads = PadServer::new(Box::leak(Box::new(Pads::new())), errands, program);
        let (runtime, pads) = (Rc::new(RefCell::new(runtime)), Rc::new(RefCell::new(pads)));
        // As the program's loop.
        let (r, p) = (runtime.clone(), pads.clone());
        let mut buf = vec![0; pages(LONGEST_ANSWER) * PAGE];
        node.serve(k, endpoint, move || {
            let (mut r, mut p) = (r.borrow_mut(), p.borrow_mut());
            loop {
                match r.turn(&mut *p, &mut buf) {
                    Served::Message => {}
                    // The fake's way to say that nothing waits.
                    Served::Stop(Stop::Canceled) => return,
                    other => panic!("{other:?}"),
                }
                p.after(r.split().0);
                if p.takes_log_out().is_some() {
                    p.log_out();
                }
            }
        });
        Place {
            node,
            dm,
            pads,
            root,
            minter,
        }
    }

    /// A program with a grant for these groups. Each has a number of its own.
    fn program(&mut self, number: u32, groups: &'static [&'static str]) -> Process {
        let mut to = Process::new(&self.node, || Some(*b"program0"));
        let req = minting::mint::Request {
            number,
            object: None,
            role: None,
            label: "program".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = self.minter.mint(&NOW, req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        to.groups = groups;
        let groups: Vec<_> = groups.iter().map(|g| (*g).into()).collect();
        let req = minting::allow::Request {
            number,
            allows: grants::types::Allowed {
                interface: pad::ID,
                major: pad::MAJOR,
                groups: Some(Seq::Slice(&groups)),
                unknown_: u(),
            },
            unknown_: u(),
        };
        self.minter.allow(&NOW, req).unwrap();
        self.node.give(
            (&self.root.k, cap),
            (&to.k, to.k.slot(GRANT)),
            Rights(15),
            0,
        );
        self.root.space.discard(&self.root.k, cap);
        to
    }

    /// The root server ends all sessions of a grant, as when its program ends.
    fn end(&mut self, number: u32) {
        let req = minting::end_sessions::Request {
            number,
            unknown_: u(),
        };
        self.minter.end_sessions(&NOW, req).unwrap();
    }

    /// Something on dm's side, and what follows from it.
    fn dm<R>(&self, f: impl FnOnce(&mut Pads1) -> R) -> R {
        let mut p = self.pads.borrow_mut();
        let done = f(&mut p);
        p.ring();
        done
    }

    fn create(&self, whose: For) -> u32 {
        self.dm(|p| p.pads.create(whose, SIZE).unwrap())
    }

    fn enter(&self, pad: u32, line: &str) {
        self.dm(|p| {
            p.pads.with(pad, |p| p.type_text(line)).unwrap().unwrap();
            let done = p.pads.act(pad, Action::Enter, &mut Copied::new());
            done.unwrap().unwrap();
        });
    }

    fn last(&self, pad: u32, n: usize) -> Vec<(Who, String)> {
        last(self.pads.borrow().pads.get(pad).unwrap(), n)
    }

    /// The second thread does one job. A manager answers so, and a session is an
    /// endpoint of its own.
    fn work(&self, answer: Result<u16, Cause>) -> Option<What<CSlot, u8>> {
        let (k, space) = (&self.dm.k, self.dm.space);
        let copy = |of| {
            let to = space.alloc().unwrap();
            k.copy(of, to, Rights(15)).map(|()| to)
        };
        let now = self.node.now() * 1_000_000;
        let job = self.dm(|p| p.next_job(now))?;
        let outcome = match (&job.what, answer) {
            (What::Bind(_), Err(cause)) => Outcome::Refused(cause),
            (What::Bind(_), Ok(minor)) => {
                let session = space.alloc().unwrap();
                k.endpoint(session);
                Outcome::Bound {
                    session,
                    minor,
                    copy: Ok(copy(session).unwrap()),
                }
            }
            (What::Copy(session), _) => match copy(*session) {
                Ok(copy) => Outcome::Copied(copy),
                Err(_) => Outcome::Ended,
            },
            (What::Close(session), _) => {
                space.discard(k, *session);
                Outcome::Done
            }
            (What::Look(_) | What::Own(_), _) => Outcome::Done,
        };
        self.dm(|p| p.errands.done(now, job.number, outcome));
        Some(job.what)
    }
}

/// A program with its session.
struct Holder<const BUF: usize = 4_096> {
    k: Thread,
    of: pad::Client<Session<'static, Thread, BUF>>,
}

/// An error by its name. One that isn't the interface's own begins with "call:".
fn says(e: CallError<'_, pad::errors::Error<'_>>) -> String {
    match e.app() {
        Some(e) => e.name().unwrap().into(),
        None => format!(
            "call: {}",
            e.rpc().and_then(|e| e.name()).unwrap_or("local")
        ),
    }
}

fn plain(text: &[u8]) -> types::Entry<'_> {
    types::Entry::Line(types::Line {
        text: Bytes::Borrowed(text),
        spans: Seq::Slice(&[]),
        names: Bytes::Borrowed(&[]),
    })
}

impl<const BUF: usize> Holder<BUF> {
    fn bind(p: &Process, groups: Option<&[&str]>) -> Result<Self, String> {
        let caller = p.caller();
        let mut b = Binder::new(&caller, p.k.slot(GRANT));
        let mut want = Want::all(&pad::META, "program");
        let groups: Option<Vec<_>> = groups.map(|g| g.iter().map(|g| (*g).into()).collect());
        want.groups = groups.as_deref();
        let bound = b.bind_with(&want, Until::Never);
        let mut channel: Session<'static, Thread, BUF> = bound.map_err(|e| format!("{e:?}"))?;
        // It waits for its eventcount, and not in a call: `later` and
        // `held_back` come back to it at once.
        channel.set_auto_retries(0);
        Ok(Holder {
            k: p.k.clone(),
            of: pad::Client { channel },
        })
    }

    /// One that has called `open`.
    fn new(p: &Process) -> Self {
        let mut h = Holder::bind(p, Some(p.groups)).unwrap();
        h.open().unwrap();
        h
    }

    /// Room for long messages, whose memory is in this slot.
    fn long(&mut self, p: &Process, index: u64) {
        let long = Long {
            copier: p.k.copier(pages(LONGEST_ANSWER) as u64 + 1),
            answer: Vec::leak(vec![0; LONGEST_ANSWER as usize]),
            out: Some(p.buffer(index, LONGEST_REQUEST)),
        };
        assert!(self.of.channel.set_long(Some(long)).is_none());
    }

    fn open(&mut self) -> Result<(), String> {
        let req = methods::open::Request { unknown_: u() };
        self.of.open(&NOW, req).map(|_| ()).map_err(says)
    }

    /// The pad's number, whether it is closed, STOPs and Tabs.
    fn state(&mut self) -> Result<Option<(u32, bool, u64, u64)>, String> {
        let req = methods::state::Request { unknown_: u() };
        let reply = self.of.state(&NOW, req).map_err(says)?;
        Ok(reply.pad.map(|p| (p.number, p.closed, p.stops, p.tabs)))
    }

    /// Its columns and rows.
    fn size(&mut self) -> (u32, u32) {
        let req = methods::state::Request { unknown_: u() };
        let pad = self.of.state(&NOW, req).map_err(says).unwrap().pad.unwrap();
        (pad.columns, pad.rows)
    }

    fn write(&mut self, entries: &[types::Entry<'_>]) -> Result<u64, String> {
        let req = methods::write::Request {
            entries: Seq::Slice(entries),
            unknown_: u(),
        };
        self.of.write(&NOW, req).map(|r| r.first).map_err(says)
    }

    fn replace(&mut self, first: u64, text: &str) -> Result<(), String> {
        let req = methods::replace::Request {
            first,
            entries: Seq::Slice(&[plain(text.as_bytes())]),
            unknown_: u(),
        };
        self.of.replace(&NOW, req).map(|_| ()).map_err(says)
    }

    fn prompt(&mut self, text: &[u8]) -> Result<(), String> {
        let req = methods::prompt::Request {
            text: Bytes::Borrowed(text),
            unknown_: u(),
        };
        self.of.prompt(&NOW, req).map(|_| ()).map_err(says)
    }

    fn title(&mut self, text: &[u8]) -> Result<(), String> {
        let req = methods::title::Request {
            text: Bytes::Borrowed(text),
            unknown_: u(),
        };
        self.of.title(&NOW, req).map(|_| ()).map_err(says)
    }

    fn read(&mut self, after: u64) -> Result<(u64, Option<String>), String> {
        let req = methods::read::Request {
            after,
            unknown_: u(),
        };
        let reply = self.of.read(&NOW, req).map_err(says)?;
        Ok((reply.number, reply.line.map(|l| l.to_string())))
    }

    fn mode(&mut self, mode: types::Mode) -> Result<(), String> {
        let req = methods::mode::Request {
            mode,
            unknown_: u(),
        };
        self.of.mode(&NOW, req).map(|_| ()).map_err(says)
    }

    fn keys(&mut self, after: u64) -> Result<(u64, String), String> {
        let req = methods::keys::Request {
            after,
            unknown_: u(),
        };
        let reply = self.of.keys(&NOW, req).map_err(says)?;
        let typed = reply.keys.iter().map(|t| match t {
            types::Typed::Key(key) => key.text.to_string(),
            types::Typed::AllUp(up) => format!("[up {}]", up.lost),
            other => panic!("{other:?}"),
        });
        Ok((reply.number, typed.collect()))
    }

    /// Asks for a session of an interface. The copy lies in a slot of its own.
    fn session(&mut self, interface: u8) -> Result<(CSlot, u16), String> {
        let req = methods::session::Request {
            object: Some([interface + 100; 32]),
            interface: [interface; 32],
            major: 1,
            minimum_minor: 0,
            groups: Some(Seq::Slice(&["read".into()])),
            unknown_: u(),
        };
        let mut got = self.of.session(&NOW, req).map_err(says)?;
        let minor = got.reply.minor;
        let cap = got.caps.take_session(got.reply.session, &pad::META, minor);
        Ok((cap.unwrap(), minor))
    }

    fn stopped(&mut self, stops: u64) -> Result<(), String> {
        let req = methods::stopped::Request {
            stops,
            unknown_: u(),
        };
        self.of.stopped(&NOW, req).map(|_| ()).map_err(says)
    }

    fn changing(&mut self, text: &str) -> Result<u64, String> {
        let req = methods::changing::Request {
            text: Bytes::Borrowed(text.as_bytes()),
            unknown_: u(),
        };
        self.of.changing(&NOW, req).map(|r| r.number).map_err(says)
    }

    fn changed(&mut self, number: u64) -> Result<(), String> {
        let req = methods::changed::Request {
            number,
            unknown_: u(),
        };
        self.of.changed(&NOW, req).map(|_| ()).map_err(says)
    }

    fn input(&mut self) -> Result<(u64, String, u32), String> {
        let req = methods::input::Request { unknown_: u() };
        let reply = self.of.input(&NOW, req).map_err(says)?;
        Ok((reply.number, reply.text.to_string(), reply.cursor))
    }

    fn complete(&mut self, number: u64, from: u32, to: u32, text: &str) -> Result<(), String> {
        let req = methods::complete::Request {
            number,
            from,
            to,
            text: text.into(),
            cursor: text.len() as u32,
            unknown_: u(),
        };
        self.of.complete(&NOW, req).map(|_| ()).map_err(says)
    }

    fn log_out(&mut self) -> Result<(), String> {
        let req = methods::log_out::Request { unknown_: u() };
        self.of.log_out(&NOW, req).map(|_| ()).map_err(says)
    }

    /// The program's eventcount.
    fn points(&mut self) -> CSlot {
        let req = methods::wait_points::Request { unknown_: u() };
        let mut got = self.of.wait_points(&NOW, req).map_err(says).unwrap();
        got.caps.take(got.reply.changed).unwrap()
    }
}

const ALL: &[&str] = &["program", "shell"];

/// A shell with a pad.
fn shell(p: &mut Place, number: u32) -> (Process, Holder, u32) {
    let process = p.program(number, ALL);
    let holder = Holder::new(&process);
    let pad = p.create(For::Shell);
    (process, holder, pad)
}

/// The tables are as long as the limits need.
#[test]
fn the_limits_add_up() {
    let need = Tables::for_limits(&LIMITS).unwrap();
    let have = Tables {
        grants: 16,
        accounts: 17,
        badges: 82,
        streams: 0,
        cells: 132,
        marks: 0,
    };
    assert_eq!(need, have);
    assert_eq!((LONGEST_REQUEST, LONGEST_ANSWER), (281_168, 65_558));
}

#[test]
fn each_meaning_is_a_kind() {
    let all = (1..=9).map(|n| kind(types::Meaning(n)));
    assert_eq!(all.collect::<Vec<_>>(), Kind::ALL);
    let named = [
        (types::Meaning::PLAIN, Kind::Plain),
        (types::Meaning::DIM, Kind::Dim),
        (types::Meaning::STRONG, Kind::Strong),
        (types::Meaning::HEADING, Kind::Heading),
        (types::Meaning::WARNING, Kind::Warning),
        (types::Meaning::ERROR, Kind::Error),
        (types::Meaning::COMMAND, Kind::Command),
        (types::Meaning::PATH, Kind::Path),
        (types::Meaning::OBJECT, Kind::Object),
    ];
    for (meaning, is) in named {
        assert_eq!(kind(meaning), is);
    }
    for n in (10..=255).chain([0]) {
        assert_eq!(kind(types::Meaning(n)), Kind::Plain);
    }
}

#[test]
fn a_shell_from_end_to_end() {
    let mut p = Place::new();
    let process = p.program(1, ALL);
    let mut s: Holder = Holder::bind(&process, Some(ALL)).unwrap();
    assert_eq!(s.state(), Err("not_current".into()));
    s.open().unwrap();
    assert_eq!(s.state(), Ok(None));
    assert_eq!(s.read(0), Err("no_pad".into()));
    let points = s.points();
    let mut heard = s.k.count(points).unwrap();
    let mut hears = |s: &Holder| {
        let before = std::mem::replace(&mut heard, s.k.count(points).unwrap());
        heard > before
    };
    assert!(!hears(&s));
    let pad = p.create(For::Shell);
    assert!(hears(&s));
    assert_eq!(s.state(), Ok(Some((pad, false, 0, 0))));
    // The rows of the transcript, and that of the input line.
    let size = (SIZE.columns as u32, SIZE.rows as u32 + 1);
    assert_eq!(s.size(), size);
    s.prompt(b"$ ").unwrap();
    s.title(b"work\x1b").unwrap();
    let title = |p: &Place| p.dm(|p| p.pads.get(pad).unwrap().title().to_owned());
    assert_eq!(title(&p), "work\u{fffd}");

    p.enter(pad, "ld");
    assert!(hears(&s));
    assert_eq!(s.read(0), Ok((1, Some("ld".into()))));
    assert_eq!(s.read(0), Ok((1, Some("ld".into()))));
    assert_eq!(s.read(1), Ok((1, None)));
    assert_eq!(s.read(7), Err("wrong_number".into()));

    // A line of parts, one of which names something.
    let spans = [
        types::Span {
            meaning: types::Meaning::DIM,
            octets: 3,
            names: 0,
        },
        types::Span {
            meaning: types::Meaning::PATH,
            octets: 4,
            names: 9,
        },
    ];
    let line = types::Entry::Line(types::Line {
        text: Bytes::Borrowed(b"at docs now"),
        spans: Seq::Slice(&spans),
        names: Bytes::Borrowed(b"/lab/docs"),
    });
    let first = s.write(&[line, plain(b"0%")]).unwrap();
    p.dm(|p| {
        let text = p.pads.get(pad).unwrap().text().transcript();
        let line = text.line(first).unwrap();
        let parts = line.parts().map(|p| (p.text, p.kind, p.names));
        assert!(parts.eq([
            ("at ", Kind::Dim, None),
            ("docs", Kind::Path, Some("/lab/docs")),
            (" now", Kind::Plain, None),
        ]));
    });
    assert_eq!(s.replace(first + 1, "100%"), Ok(()));
    assert_eq!(s.replace(first - 1, "mine"), Err("cannot_replace".into()));
    let want = [
        (Who::Person, "$ ld".to_owned()),
        (Who::Program, "at docs now".into()),
        (Who::Program, "100%".into()),
    ];
    assert_eq!(p.last(pad, 3), want);

    // STOP, Tab and a completion.
    p.dm(|p| {
        let copied = &mut Copied::new();
        p.pads.with(pad, |p| p.type_text("ld /r")).unwrap().unwrap();
        for action in [Action::Stop, Action::Complete] {
            p.pads.act(pad, action, copied).unwrap().unwrap();
        }
    });
    assert!(hears(&s));
    assert_eq!(s.state(), Ok(Some((pad, false, 1, 1))));
    assert_eq!(s.stopped(1), Ok(()));
    assert_eq!(s.stopped(2), Err("wrong_number".into()));
    let (number, text, cursor) = s.input().unwrap();
    assert_eq!((&*text, cursor), ("ld /r", 5));
    assert_eq!(s.complete(number, 3, 5, "/realm/"), Ok(()));
    assert_eq!(s.complete(number, 3, 5, "/"), Err("input_changed".into()));
    let (number, text, _) = s.input().unwrap();
    assert_eq!(text, "ld /realm/");
    // One for each Tab.
    assert_eq!(s.complete(number, 0, 0, "x"), Err("input_changed".into()));
    p.dm(|p| p.pads.act(pad, Action::Complete, &mut Copied::new()));
    assert_eq!(s.complete(number, 3, 99, "/"), Err("bad_completion".into()));

    // The keys themselves.
    assert_eq!(s.mode(types::Mode(3)), Err("no_such_mode".into()));
    s.mode(types::Mode::KEYS).unwrap();
    p.dm(|p| {
        for text in ["a", "é"] {
            let key = Key::new(0x0007_0004, Pressed::Down, 0, text).unwrap();
            assert!(p.pads.key(pad, &key));
        }
        p.pads.all_up(pad);
    });
    assert!(hears(&s));
    assert_eq!(s.keys(0), Ok((3, "aé[up false]".into())));
    assert_eq!(s.keys(3), Ok((3, String::new())));

    // A change.
    assert_eq!(s.changing("crd lab/x"), Ok(1));
    assert_eq!(s.changing("crd lab/y"), Err("change_is_open".into()));
    assert_eq!(s.changed(2), Err("no_such_change".into()));
    assert_eq!(s.changed(1), Ok(()));
}

#[test]
fn a_bad_entry_writes_nothing() {
    let mut p = Place::new();
    let (_process, mut s, pad) = shell(&mut p, 1);
    let before = p.last(pad, 99);
    let span = |octets, names| types::Span {
        meaning: types::Meaning::PLAIN,
        octets,
        names,
    };
    for spans in [[span(2, 0), span(2, 0)], [span(1, 1), span(1, 3)]] {
        let bad = types::Entry::Line(types::Line {
            text: Bytes::Borrowed(b"abc"),
            spans: Seq::Slice(&spans),
            names: Bytes::Borrowed(b"abc"),
        });
        let req = methods::write::Request {
            entries: Seq::Slice(&[plain(b"good"), bad]),
            unknown_: u(),
        };
        let e = s.of.write(&NOW, req).map(|_| ()).unwrap_err();
        let Some(pad::errors::Error::BadEntry(d)) = e.app() else {
            panic!("{e:?}");
        };
        assert_eq!((d.entry, d.problem), (1, types::EntryProblem::SPANS));
    }
    assert_eq!(p.last(pad, 99), before);
}

/// The longest call, and the longest lines that a person enters. A session with
/// room for that call is moved a few times, which a test's own stack can't hold.
#[test]
fn long_texts_both_ways() {
    let thread = std::thread::Builder::new().stack_size(32 << 20);
    thread.spawn(long_texts).unwrap().join().unwrap();
}

fn long_texts() {
    let mut p = Place::new();
    let process = p.program(1, ALL);
    let mut s = Box::new(Holder::<WIDE>::new(&process));
    let pad = p.create(For::Shell);
    s.long(&process, 60);
    let text = [b'x'; 4_096];
    let spans: [_; 64] = std::array::from_fn(|_| types::Span {
        meaning: types::Meaning::PLAIN,
        octets: 1,
        names: 64,
    });
    let line = || {
        types::Entry::Line(types::Line {
            text: Bytes::Borrowed(&text),
            spans: Seq::Slice(&spans),
            names: Bytes::Borrowed(&text),
        })
    };
    let lines: Vec<_> = (0..32).map(|_| line()).collect();
    s.write(&lines).unwrap();
    assert_eq!(s.write(&lines), Err("held_back".into()));
    // One that waits in the call is let in by itself.
    let now = p.node.now();
    s.of.channel.set_auto_retries(3);
    s.write(&lines).unwrap();
    assert!((200..400).contains(&(p.node.now() - now)));
    let long = "y".repeat(65_536);
    p.dm(|p| {
        p.pads.with(pad, |p| p.type_text(&long)).unwrap().unwrap();
    });
    assert_eq!(s.input().unwrap().1, long);
    p.dm(|p| p.pads.act(pad, Action::Enter, &mut Copied::new()));
    assert_eq!(s.read(0), Ok((1, Some(long))));
}

/// The methods for shells are refused before dm sees them, whatever the
/// program asks for when it binds.
#[test]
fn a_program_that_is_no_shell_gets_no_session_and_no_logout() {
    let mut p = Place::new();
    let process = p.program(1, &["program"]);
    for groups in [None, Some(ALL), Some(&["shell"])] {
        let bound = Holder::<4_096>::bind(&process, groups);
        assert!(bound.err().unwrap().contains("NoSuchObject"));
    }
    let mut s: Holder = Holder::new(&process);
    p.create(For::Shell);
    assert_eq!(s.state(), Ok(None), "the pad is a shell's");
    p.create(For::Program(1));
    assert!(s.write(&[plain(b"x")]).is_ok());
    let refused = "call: method_not_granted".to_owned();
    assert_eq!(s.session(1), Err(refused.clone()));
    assert_eq!(s.log_out(), Err(refused.clone()));
    assert_eq!(s.changing("x"), Err(refused.clone()));
    assert_eq!(s.changed(1), Err(refused.clone()));
    assert_eq!(s.stopped(0), Err(refused.clone()));
    assert_eq!(s.input(), Err(refused.clone()));
    assert_eq!(s.complete(1, 0, 0, "x"), Err(refused));
    p.dm(|p| {
        assert_eq!(p.errands.questions(), 0);
        assert!(p.errands.is_logged_in() && p.pads.iter().len() == 2);
    });
}

#[test]
fn a_shell_gets_a_session_by_way_of_dm() {
    let mut p = Place::new();
    let (process, mut s, _) = shell(&mut p, 1);
    let points = s.points();
    let later = Err("later".to_owned());
    assert_eq!(s.session(1), later);
    let heard = s.k.count(points).unwrap();
    assert_eq!(s.session(1), later);
    // dm asks for just what the shell asked for, and for nothing of its own choice.
    let Some(What::Bind(asked)) = p.work(Ok(3)) else {
        panic!("nothing is bound");
    };
    let wanted = Wanted {
        object: Some([101; 32]),
        interface: [1; 32],
        major: 1,
        minimum_minor: 0,
        groups: Groups::new(["read"]),
    };
    assert_eq!(asked, wanted);
    assert!(s.k.count(points).unwrap() > heard);
    let (cap, minor) = s.session(1).unwrap();
    assert_eq!(minor, 3);
    assert!(s.k.holds(cap).is_some());
    // Its own copy, and closed by itself.
    process.space.discard(&process.k, cap);
    assert_eq!(s.session(1), later);
    assert!(matches!(p.work(Ok(3)), Some(What::Copy(_))));
    assert!(s.session(1).is_ok());
    for (cause, name) in [
        (Cause::Denied, "denied"),
        (Cause::NoSuchObject, "no_such_object"),
        (Cause::NotServed, "not_served"),
        (Cause::NoAnswer, "no_answer"),
        (Cause::Failed, "manager_failed"),
    ] {
        assert_eq!(s.session(2), later);
        p.work(Err(cause));
        assert_eq!(s.session(2), Err(name.into()));
    }
}

/// While a manager says nothing, dm answers everybody at once, and no time
/// passes.
#[test]
fn a_manager_that_hangs_holds_up_nobody() {
    let mut p = Place::new();
    let mut all: Vec<_> = (1..=QUESTIONS as u32 + 2)
        .map(|n| shell(&mut p, n))
        .collect();
    let now = p.node.now();
    let later = Err("later".to_owned());
    assert_eq!(all[0].1.session(1), later);
    // The second thread is in that call from now on.
    let job = p.dm(|p| p.errands.next_job(now * 1_000_000)).unwrap();
    for (n, (_, s, _)) in all.iter_mut().enumerate().skip(1) {
        let asked = s.session(1);
        if n <= QUESTIONS {
            assert_eq!(asked, later);
        } else {
            assert_eq!(asked, Err("too_many_wait".into()));
        }
        assert!(s.write(&[plain(b"x")]).is_ok());
    }
    assert_eq!(p.node.now(), now, "somebody waited");
    p.node.pass(ASK / 1_000_000);
    assert_eq!(all[0].1.session(1), Err("no_answer".into()));
    p.dm(|p| {
        assert!(
            !p.errands
                .done(ASK, job.number, Outcome::Refused(Cause::NoAnswer))
        )
    });
}

/// The root server ends a program's sessions. Its pad says so, and the next
/// shell goes on in it.
#[test]
fn a_program_that_ended() {
    let mut p = Place::new();
    let (_process, mut s, pad) = shell(&mut p, 1);
    assert_eq!(s.changing("dlf lab/x"), Ok(1));
    s.session(1).unwrap_err();
    p.end(1);
    assert_eq!(s.state(), Err("call: session_ended".into()));
    let want = [
        (Who::Program, "?? dlf lab/x".to_owned()),
        (
            Who::Dm,
            "It may or may not have happened. The shell ended before it said.".into(),
        ),
        (Who::Dm, "The shell has ended.".into()),
        (
            Who::Dm,
            "The next shell starts in at most 2 seconds.".into(),
        ),
    ];
    assert_eq!(p.last(pad, 4), want);
    p.dm(|p| assert_eq!(p.errands.questions(), 0));
    let next = p.program(2, ALL);
    let mut next: Holder = Holder::new(&next);
    assert_eq!(next.state(), Ok(Some((pad, false, 0, 0))));
}

/// A person closes the window of a shell that hangs, or that goes on by itself.
/// From then on it has no session as that person, no question and no answer.
#[test]
fn a_shell_without_a_window_has_no_session() {
    let mut p = Place::new();
    let (_a, mut s, pad) = shell(&mut p, 1);
    let (_b, mut other, _) = shell(&mut p, 2);
    for s in [&mut s, &mut other] {
        s.session(1).unwrap_err();
        while p.work(Ok(3)).is_some() {}
        s.session(1).unwrap();
    }
    assert_eq!(p.dm(|p| p.errands.lent()), 2);
    // One more question, whose answer waits, and one that is asked just now.
    s.session(2).unwrap_err();
    p.work(Ok(3)).unwrap();
    p.dm(|p| p.pads.close(pad));
    // The program lives, and says nothing of itself.
    let mut closed = 0;
    while let Some(what) = p.work(Ok(3)) {
        assert!(matches!(what, What::Close(_)), "{what:?}");
        closed += 1;
    }
    assert_eq!(closed, 2, "its session, and the answer that waited");
    assert_eq!(p.dm(|p| (p.errands.lent(), p.errands.questions())), (1, 0));
    assert!(s.state().unwrap().unwrap().1);
    assert_eq!(s.session(1), Err("closed".into()));

    // A bind that is under way when the pad is closed gives it nothing either.
    let (_c, mut third, pad) = shell(&mut p, 3);
    third.session(7).unwrap_err();
    let now = p.node.now() * 1_000_000;
    let job = p.dm(|p| p.next_job(now)).unwrap();
    p.dm(|p| p.pads.close(pad));
    assert!(p.dm(|p| p.next_job(now)).is_none(), "one at a time");
    let new = || p.dm.space.alloc().unwrap();
    let outcome = Outcome::Bound {
        session: new(),
        minor: 3,
        copy: Ok(new()),
    };
    p.dm(|p| p.errands.done(now, job.number, outcome));
    assert_eq!(p.dm(|p| p.errands.to_close()), 1, "the copy");
}

/// A program that closes its session has ended as well.
#[test]
fn a_session_that_is_closed() {
    let mut p = Place::new();
    let (_process, s, pad) = shell(&mut p, 1);
    drop(s);
    assert_eq!(p.last(pad, 2)[0], (Who::Dm, "The shell has ended.".into()));
}

/// A program was killed, nobody has ended its session yet, and it runs again.
#[test]
fn a_newer_run_takes_over() {
    let mut p = Place::new();
    let (process, mut old, pad) = shell(&mut p, 1);
    let points = old.points();
    let mut new: Holder = Holder::new(&process);
    assert_eq!(old.state(), Err("not_current".into()));
    assert_eq!(old.open(), Err("not_current".into()));
    assert_eq!(old.write(&[plain(b"x")]), Err("not_current".into()));
    assert_eq!(new.state(), Ok(Some((pad, false, 0, 0))));
    assert_eq!(old.k.count(points), None, "its eventcount is dead");
    // The old session ends, and the new run goes on.
    drop(old);
    assert_eq!(new.state(), Ok(Some((pad, false, 0, 0))));
    assert!(new.write(&[plain(b"x")]).is_ok());
}

/// The threads of a program have a copy of its session each.
#[test]
fn two_threads_have_one_run() {
    let mut p = Place::new();
    let (process, mut first, pad) = shell(&mut p, 1);
    let cap = *first.of.channel.cap();
    let copy = first.of.channel.dup(&cap, Deadline::Inherit).unwrap();
    let mut second: Holder = Holder {
        k: process.k.clone(),
        of: pad::Client {
            channel: Session::new(&process.caller(), copy, pad::MINOR),
        },
    };
    assert_eq!(second.state(), Ok(Some((pad, false, 0, 0))));
    assert_eq!(second.open(), Ok(()));
    p.enter(pad, "ld");
    assert_eq!(first.read(0), Ok((1, Some("ld".into()))));
    assert!(second.write(&[plain(b"x")]).is_ok());
    drop(first);
    assert_eq!(second.state(), Ok(Some((pad, false, 0, 0))));
}

/// A shell without a pad has no part in the login that there is now, so it
/// doesn't end it.
#[test]
fn a_shell_of_an_earlier_login_ends_no_later_one() {
    let mut p = Place::new();
    let (_one, mut old, _) = shell(&mut p, 1);
    p.dm(PadServer::log_out);
    assert_eq!(old.log_out(), Err("closed".into()));
    // The next login, with a shell and a pad of its own.
    p.dm(|p| p.errands.log_in());
    let (_two, mut new, pad) = shell(&mut p, 2);
    assert_eq!(old.write(&[plain(b"x")]), Err("closed".into()));
    assert_eq!(old.log_out(), Err("closed".into()));
    // One that waits for its first pad.
    let third = p.program(3, ALL);
    let mut third: Holder = Holder::new(&third);
    assert_eq!(third.log_out(), Err("no_pad".into()));
    assert!(p.dm(|p| p.errands.is_logged_in()));
    assert_eq!(new.state(), Ok(Some((pad, false, 0, 0))));
    // Its own window was closed.
    p.dm(|p| p.pads.close(pad));
    assert_eq!(new.log_out(), Err("closed".into()));
    assert!(p.dm(|p| p.errands.is_logged_in()));
}

/// The answer comes first. Then nothing of the login is left.
#[test]
fn a_logout_leaves_nothing() {
    let mut p = Place::new();
    let free = p.dm.space.available();
    let (_process, mut s, pad) = shell(&mut p, 1);
    s.session(1).unwrap_err();
    p.work(Ok(0));
    let (cap, _) = s.session(1).unwrap();
    assert!(s.k.holds(cap).is_some());
    // One is being asked for, and one is kept.
    s.session(2).unwrap_err();
    assert_eq!(s.log_out(), Ok(()));
    assert_eq!(s.state(), Ok(Some((pad, true, 0, 0))));
    assert_eq!(s.write(&[plain(b"x")]), Err("closed".into()));
    assert_eq!(s.log_out(), Err("closed".into()));
    p.dm(|p| assert_eq!((p.pads.iter().len(), p.pads.memory()), (0, 0)));
    while let Some(job) = p.work(Ok(0)) {
        assert!(matches!(job, What::Close(_)));
    }
    p.end(1);
    // Only the grant's badge is left, once no answer is kept any more.
    p.node.pass(200_000);
    p.end(1);
    p.end(1);
    assert_eq!(p.dm.space.available(), free - 1);
}

/// All programs at every bound of the runtime, and each can still do all.
#[test]
fn programs_at_every_bound() {
    let mut p = Place::new();
    let mut all: Vec<_> = (1..=PROGRAMS as u32).map(|n| shell(&mut p, n)).collect();
    let mut badges = vec![];
    for (_, s, _) in &mut all {
        let cap = *s.of.channel.cap();
        while let Ok(copy) = s.of.channel.dup(&cap, Deadline::Inherit) {
            badges.push(copy);
            assert!(badges.len() < 200);
        }
    }
    for (_, s, pad) in &mut all {
        assert_eq!(s.state(), Ok(Some((*pad, false, 0, 0))));
        assert!(s.write(&[plain(b"x")]).is_ok());
        s.points();
        assert_eq!(s.changing("x"), Ok(1));
        s.session(1).unwrap_err();
        while p.work(Ok(0)).is_some() {}
        assert!(s.session(1).is_ok());
    }
}

/// Programs that die at any call, and lose answers, in any order. dm serves on,
/// and has no slot less when they are gone.
#[test]
fn programs_that_die_at_any_call() {
    let mut reached = Reached::default();
    // A server is there for good, so many runs share one. Each finds it as the
    // one before did.
    let mut place = None;
    for seed in 0..runs(1_000) {
        let rng = &mut Rng(seed);
        let (p, processes, free) = match &mut place {
            Some(place) if seed % 50 != 0 => place,
            place => {
                let mut p = Place::new();
                let free = p.dm.space.available();
                let processes: Vec<_> = (1..=4)
                    .map(|n| p.program(n, if n < 4 { ALL } else { &["program"] }))
                    .collect();
                place.insert((p, processes, free))
            }
        };
        p.dm(|p| p.errands.log_in());
        for whose in [For::Shell, For::Shell, For::Program(4)] {
            p.create(whose);
        }
        let mut holders: Vec<Option<Holder>> = processes.iter().map(|_| None).collect();
        for _ in 0..150 {
            let n = rng.below(4);
            p.node.pass(rng.next() % 40);
            if rng.one_in(3) {
                let answers = [Ok(0), Ok(2), Err(Cause::Denied), Err(Cause::NoAnswer)];
                p.work(*rng.pick(&answers));
            }
            let Some(s) = &mut holders[n] else {
                // One that was killed often, and whose sessions nobody ended, has
                // as many as it may have. That is its own trouble alone.
                let groups = Some(processes[n].groups);
                let bound = Holder::bind(&processes[n], groups).or_else(|e| {
                    assert!(e.contains("ResourceLimit"), "{e}");
                    reached.add("too many sessions");
                    p.end(n as u32 + 1);
                    Holder::bind(&processes[n], groups)
                });
                let mut s = bound.unwrap();
                s.open().unwrap();
                holders[n] = Some(s);
                continue;
            };
            let dies = rng.one_in(12);
            if dies {
                let faults = [
                    Fault::Refuse,
                    Fault::TimeOutBefore,
                    Fault::TimeOutAfter,
                    Fault::CancelAfter,
                    Fault::Exit,
                    Fault::Unreadable,
                ];
                s.k.fault([*rng.pick(&faults)]);
            }
            let long = vec![0x1b; 1 + rng.below(900)];
            let now = p.node.now();
            let what = match rng.below(12) {
                0 => s.write(&[plain(&long)]).err(),
                1 => s.replace(rng.next() % 9, "x").err(),
                2 => s.title(&long[..long.len().min(256)]).err(),
                3 => s.read(rng.next() % 3).err(),
                4 => s.mode(types::Mode(1 + rng.below(2) as u8)).err(),
                5 => s.keys(0).err(),
                6 | 7 => match s.session(rng.below(4) as u8) {
                    Ok((cap, _)) => {
                        processes[n].space.discard(&processes[n].k, cap);
                        reached.add("a session");
                        None
                    }
                    Err(e) => Some(e),
                },
                8 => s.changing("x").err(),
                9 => s.changed(1).err(),
                10 => s.input().err(),
                _ => s.state().err(),
            };
            assert!(dies || p.node.now() == now, "a call waited");
            if let Some(what) = what {
                // Only a fault brings an error of the call itself.
                let own = !what.starts_with("call:");
                assert!(dies || own || what == "call: method_not_granted", "{what}");
                reached.add(what);
            }
            if dies {
                s.k.no_faults();
                let s = holders[n].take().unwrap();
                // Killed, so it closes nothing. The root server hears of it, or
                // the next run comes first.
                s.of.channel.into_cap();
                if rng.one_in(2) {
                    p.end(n as u32 + 1);
                    reached.add("ended");
                } else {
                    reached.add("runs again");
                }
            }
        }
        p.dm(|p| {
            assert!(p.errands.is_bounded());
            let unknown = p.pads.iter().flat_map(|pad| last(pad, 999));
            let count = unknown
                .filter(|(w, l)| *w == Who::Dm && l.starts_with("It may"))
                .count();
            (0..count).for_each(|_| reached.add("unknown"));
        });
        // They all go, and the person too.
        p.dm(PadServer::log_out);
        for n in 1..=4 {
            p.end(n);
        }
        while p.work(Ok(0)).is_some() {}
        p.node.pass(200_000);
        for _ in 0..40 {
            p.end(1);
        }
        assert_eq!(p.dm.space.available(), *free - 4, "seed {seed}");
        p.dm(|p| assert_eq!((p.pads.iter().len(), p.pads.memory()), (0, 0)));
    }
    reached.all(
        50,
        &[
            "a session",
            "ended",
            "runs again",
            "unknown",
            "later",
            "denied",
            "cannot_replace",
            "change_is_open",
            "call: method_not_granted",
            "no_pad",
        ],
    );
}

/// dm's program has these tables (`programs/dm/src/served.rs`).
#[test]
fn the_programs_tables_have_room_for_the_root_servers_session() {
    let need = Tables::for_limits(&LIMITS_WITH_OFFER).unwrap();
    let is = [need.grants, need.accounts, need.badges, need.cells];
    assert_eq!(is, [16, 18, 85, 136]);
}
