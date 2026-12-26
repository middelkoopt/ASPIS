// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! People who use a node through the node manager (C39a), in the realm that the
//! ceremony founds (`programs/test-tree/src/founded.rs`): its first
//! administrator, and a guest, who has no right but what everybody has. Both
//! use one program ([`shows`](super::shows)).
//!
//! **Each does each task of the shell's with a session of its own,** as a
//! command does that somebody types. The log says how long the bind and the
//! first call took. In the end the guest can't shut the node down, and then the
//! administrator does.

use aspis_interfaces::aspis::node::v1::{self as node, errors::Error, methods as m, types as t};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_rt::window::Copier;
use aspis_session::{Binder, Long, NotBound, Rt, Session, Want};
use aspis_test_tree::{
    MARKER,
    founded::{ADMINISTRATOR, GUEST, PEOPLED, SCOPES, SHELL},
    tokens::Program,
};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, RpcError},
    view::{Str, Unknown},
};

use super::{
    By, CALL_MS, Orders, WAIT_MS, now,
    shows::{Opened, Shows, since},
    who::EVE,
};
use crate::{Process, sleep_ms, stay, until_ms};

/// The authority of every test build's node
/// (`aspis_storage::test_start::AUTHORITY`).
const NODE: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");
/// The octets of the longest answer, which is a page of the log.
const LONGEST: usize = 36_864;

type Client<'p> = node::Client<Session<'p, Rt>>;

/// What one person does with one session, and what the log says of it.
struct Task {
    /// The shell's command.
    name: &'static str,
    /// What its session has to be for.
    group: &'static str,
    /// Whether everybody may.
    is_everybodys: bool,
    first: fn(&Process<'_, '_>, &mut Client<'_>) -> Result<(), &'static str>,
}

const TASKS: [Task; 6] = [
    Task {
        name: "date",
        group: "time",
        is_everybodys: true,
        first: |_, node| date(node).map(drop),
    },
    Task {
        name: "netstat",
        group: "network",
        is_everybodys: true,
        first: |p, node| {
            let state = node.network(&options(), m::network::Request { unknown_: u() });
            let state = state.map_err(|e| named(&e))?;
            assert!(state.link_up);
            say!(
                p,
                "the link is up, with {} addresses",
                state.addresses.len()
            );
            Ok(())
        },
    },
    Task {
        name: "pst",
        group: "servers",
        is_everybodys: true,
        first: |p, node| {
            let from = 0;
            let page = node.servers(
                &options(),
                m::servers::Request {
                    from,
                    unknown_: u(),
                },
            );
            let page = page.map_err(|e| named(&e))?;
            assert!(page.next.is_none());
            let mut names = page.servers.iter().map(|s| s.name);
            assert!(names.any(|name| *name == *"node"));
            say!(p, "{} servers", page.servers.len());
            Ok(())
        },
    },
    Task {
        name: "calendar",
        group: "set_time",
        is_everybodys: false,
        first: |_, node| {
            let clock = node.clock(&options(), m::clock::Request { unknown_: u() });
            clock.map(drop).map_err(|e| named(&e))
        },
    },
    Task {
        name: "logs",
        group: "logs",
        is_everybodys: false,
        first: |p, node| {
            let request = m::logs::Request {
                last: 20,
                writer: None,
                level: None,
                since: None,
                from: None,
                unknown_: u(),
            };
            let page = node.logs(&options(), request).map_err(|e| named(&e))?;
            assert_eq!(page.lines.len(), 20);
            assert!(page.lines.iter().all(|line| line.time.is_some()));
            say!(p, "20 lines of the log, and {} lost", page.lost);
            Ok(())
        },
    },
    Task {
        name: "shut",
        group: "shutdown",
        is_everybodys: false,
        first: |_, node| {
            let kind = t::Kind::Off;
            let shutdown = m::shutdown::Request {
                kind,
                unknown_: u(),
            };
            let begun = node.shutdown(&options(), shutdown);
            begun.map(drop).map_err(|e| named(&e))
        },
    },
];

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn options() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

/// The name of an error.
fn named(e: &CallError<'_, Error<'_>>) -> &'static str {
    match (e.app(), e.rpc()) {
        (Some(Error::BeforeFloor(_)), _) => "before_floor",
        (Some(Error::BadMoment(_)), _) => "bad_moment",
        (Some(Error::NoAnswer(_)), _) => "no_answer",
        (Some(_), _) => "another error of the interface",
        (None, rpc) => rpc.and_then(RpcError::name).unwrap_or("?"),
    }
}

fn date(node: &mut Client<'_>) -> Result<t::Date, &'static str> {
    let time = node.time(&options(), m::time::Request { unknown_: u() });
    let time = time.map_err(|e| named(&e))?.time;
    Ok(time.unwrap_or_else(|| panic!("the node has no date")))
}

fn set_time(node: &mut Client<'_>, time: &t::Date, go_back: bool) -> Result<u64, &'static str> {
    let request = m::set_time::Request {
        time: time.clone(),
        at: now(),
        go_back,
        unknown_: u(),
    };
    let set = node.set_time(&options(), request);
    set.map(|set| set.number).map_err(|e| named(&e))
}

fn in_seconds(time: &t::Date, seconds: i64) -> t::Date {
    t::Date {
        seconds: time.seconds + seconds,
        ..time.clone()
    }
}

struct People<'p> {
    shell: Shows<'p>,
    node: ObjectId,
}

impl<'p> People<'p> {
    fn binds(&mut self, by: &mut Program, groups: &[Str<'_>]) -> Result<Opened<'p>, &'static str> {
        let want = Want {
            object: Some(self.node.octets()),
            groups: Some(groups),
            ..Want::all(&node::META, "p-people")
        };
        self.shell.binds(&want, by)
    }

    /// Does one task, and says how long it took.
    fn does(
        &mut self,
        p: &Process<'_, '_>,
        (name, by): (&str, &mut Program),
        task: &Task,
        long: &mut Option<Long<'p, Rt>>,
    ) -> Result<(), &'static str> {
        let opened = self.binds(by, &[task.group.into()])?;
        let Opened { ms, signed_ms, .. } = opened;
        let mut channel = opened.session;
        channel.set_long(long.take());
        let mut node = node::Client { channel };
        // Before the first call: the last one's caller is stopped before it can
        // say more, and the node manager says when it had the answer.
        say!(
            p,
            "{name}, {}: a session after {ms} ms, {signed_ms} of them for its own signature; \
             asks at {} ms",
            task.name,
            since(0)
        );
        let began = now();
        let done = (task.first)(p, &mut node);
        let first = since(began);
        *long = node.channel.set_long(None);
        done?;
        say!(p, "{name}, {}: the answer after {first} ms", task.name);
        Ok(())
    }
}

/// Nobody gets in without tokens, and neither does a program for nobody or for
/// somebody whom the realm doesn't know.
fn strangers(p: &Process<'_, '_>, people: &mut People<'_>) {
    let groups = ["time".into()];
    let mut plain = Binder::new(p.caller, p.named("node"));
    let want = Want {
        object: Some(people.node.octets()),
        groups: Some(&groups),
        ..Want::all(&node::META, "p-people")
    };
    match plain.bind(&want, until_ms(CALL_MS)) {
        Err(NotBound::Call(e)) if matches!(e.rpc(), Some(RpcError::BindRefused(_))) => {}
        Err(e) => panic!("without tokens: {e:?}"),
        Ok(_) => panic!("a session without tokens"),
    }
    for (n, person) in [(1, None), (2, Some(EVE))] {
        let mut by = people.shell.who(person, n);
        let refused = people.binds(&mut by, &groups).err();
        assert_eq!(refused, Some("no_such_object"), "{person:?}");
    }
    say!(p, "strangers get nothing");
}

/// The guest does what everybody may, and nothing else, in a session for it or
/// in one for something else.
fn a_guest<'p>(
    p: &Process<'_, '_>,
    people: &mut People<'p>,
    guest: &mut Program,
    long: &mut Option<Long<'p, Rt>>,
) {
    for task in &TASKS {
        let done = people.does(p, ("a guest", &mut *guest), task, long);
        if task.is_everybodys {
            assert_eq!(done, Ok(()), "{}", task.name);
        } else {
            assert_eq!(done, Err("bind_refused"), "{}", task.name);
            say!(p, "a guest, {}: bind_refused", task.name);
        }
    }
    let Ok(opened) = people.binds(guest, &["time".into()]) else {
        panic!("a guest may read the time");
    };
    let channel = opened.session;
    let mut node = node::Client { channel };
    let time = date(&mut node).unwrap_or_else(|e| panic!("no date: {e}"));
    let later = in_seconds(&time, 60);
    assert_eq!(
        set_time(&mut node, &later, false),
        Err("method_not_granted")
    );
    for task in &TASKS[1..] {
        assert_eq!((task.first)(p, &mut node), Err("method_not_granted"));
    }
    let after = date(&mut node).unwrap_or_else(|e| panic!("no date: {e}"));
    assert!(after.seconds < later.seconds, "the clock was set");
    say!(p, "a guest who may read the time sets no clock");
}

/// The administrator sets the clock, and says twice that it goes back.
fn the_clock(p: &Process<'_, '_>, people: &mut People<'_>, by: &mut Program) {
    let groups = ["time".into(), "set_time".into()];
    let Ok(opened) = people.binds(by, &groups) else {
        panic!("the administrator may set the clock");
    };
    let channel = opened.session;
    let mut node = node::Client { channel };
    let now = |node: &mut Client<'_>| date(node).unwrap_or_else(|e| panic!("no date: {e}"));
    let time = now(&mut node);
    let first = set_time(&mut node, &in_seconds(&time, 20), false);
    let first = first.unwrap_or_else(|e| panic!("the clock isn't set: {e}"));
    let ahead = now(&mut node);
    assert!(ahead.seconds >= time.seconds + 20);
    let back = in_seconds(&ahead, -10);
    assert_eq!(set_time(&mut node, &back, false), Err("before_floor"));
    assert!(now(&mut node).seconds >= ahead.seconds);
    let second = set_time(&mut node, &back, true);
    let second = second.unwrap_or_else(|e| panic!("the clock doesn't go back: {e}"));
    assert!(second > first && now(&mut node).seconds < ahead.seconds);
    say!(
        p,
        "the administrator sets the clock, and going back is a second question"
    );
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let p = &mut *p;
    let Some(node) = well_known::node_object(NODE) else {
        panic!("no node");
    };
    let mut people = People {
        shell: Shows::new(p, "node", SHELL, &SCOPES),
        node,
    };
    let pages = LONGEST.div_ceil(4_096) as u64;
    let mut long = Some(Long {
        copier: Copier::new(p.addresses(pages + 1)),
        answer: alloc::vec![0; LONGEST].leak(),
        out: None,
    });
    p.ready();
    Orders(None).serve(p, PEOPLED);
    let mut guest = people.shell.who(Some(GUEST), 3);
    // Until the decision point has the tree and the node manager has heard of
    // it, nobody's tokens are good.
    let by = By::ms(WAIT_MS);
    while let Err(e) = people.binds(&mut guest, &["time".into()]) {
        assert!(!by.is_over(), "nobody ever gets in: {e}");
        sleep_ms(200);
    }
    say!(p, "the node manager knows the realm");

    strangers(p, &mut people);
    a_guest(p, &mut people, &mut guest, &mut long);
    let mut administrator = people.shell.who(Some(ADMINISTRATOR), 4);
    let (last, others) = TASKS.split_last().unwrap_or_else(|| panic!("no tasks"));
    for task in others {
        let by = ("the administrator", &mut administrator);
        let done = people.does(p, by, task, &mut long);
        assert_eq!(done, Ok(()), "{}", task.name);
    }
    the_clock(p, &mut people, &mut administrator);

    say!(
        p,
        "all of it was as it should be, and now the node goes off"
    );
    let by = ("the administrator", &mut administrator);
    assert_eq!(people.does(p, by, last, &mut long), Ok(()));
    stay()
}
