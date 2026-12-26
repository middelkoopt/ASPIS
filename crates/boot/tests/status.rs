// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.status` says of the entries: each state, its texts, and the
//! pages.

use aspis_boot::ENTRIES;
use aspis_boot::cells::{Fault, Report, Row};
use aspis_boot::plan::{How, On, State, Step, View, Why};
use aspis_boot::status::{Names, ROOM, page};
use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_interfaces::aspis::status::v1::consts::{MAX_NAME, MAX_NOTE, MAX_PAGE};
use aspis_interfaces::aspis::status::v1::methods::entries::Reply;
use aspis_interfaces::aspis::status::v1::types::{Entry, ServerKind, ServerState};
use idl_rt::view::Unknown;
use idl_rt::wire::{EncodeCx, Writer};

const IDLE: View = View {
    state: State::Idle,
    run: 0,
    up: false,
    late: false,
    on_request: false,
    waits_on: None,
    last_end: None,
};

const NAMES: Names<'static> = Names {
    entries: &["gate", "store"],
    conditions: &["gate-open"],
};

/// An entry of an answer, with texts of its own.
#[derive(Debug)]
struct Said {
    name: String,
    kind: ServerKind,
    state: ServerState,
    since: Option<u64>,
    note: Option<String>,
    run: u16,
    restarts: u16,
    ended: Option<String>,
}

impl From<Entry<'_>> for Said {
    fn from(e: Entry<'_>) -> Said {
        Said {
            name: e.name.to_string(),
            kind: e.kind,
            state: e.state,
            since: e.since,
            note: e.note.map(|n| n.to_string()),
            run: e.run,
            restarts: e.restarts,
            ended: e.ended.map(|n| n.to_string()),
        }
    }
}

/// The first page of a node with one entry, `gate`, which B has shown so.
/// `store` is there for its name alone: without cells it isn't shown.
fn one(view: View, report: Option<Report>) -> Said {
    let row = Row::new();
    row.open(view.run);
    if let Some(r) = report {
        row.report(view.run, r);
    }
    row.show(view, 77);
    let mut room = [0; ROOM];
    let names = Names {
        entries: &["gate", "store"],
        ..NAMES
    };
    let (entries, next) = page(0, names, |n| (n == 0).then_some(&row), &mut room);
    assert_eq!((entries.len(), next), (1, None));
    let e = Said::from(entries.iter().next().unwrap());
    assert_eq!((&*e.name, e.kind), ("gate", ServerKind::SERVER));
    assert_eq!(e.since, Some(77));
    e
}

fn said(view: View, report: Option<Report>) -> (ServerState, Option<String>) {
    let e = one(view, report);
    (e.state, e.note)
}

#[test]
fn every_state_and_what_is_said_of_it() {
    let of = |state| View {
        state,
        run: 3,
        ..IDLE
    };
    let text = |s: &str| Some(s.to_string());
    let runs = of(State::Running);
    let up = View { up: true, ..runs };
    let late = View { late: true, ..runs };
    let waits = |on| View {
        waits_on: on,
        ..of(State::Waiting)
    };
    let on_request = View {
        on_request: true,
        ..IDLE
    };
    use ServerState as S;
    for (view, state, note) in [
        (IDLE, S::NOT_STARTED, text("its turn hasn't come")),
        (on_request, S::NOT_STARTED, text("starts on request")),
        (waits(None), S::WAITING, None),
        (waits(Some(On::Ready(1))), S::WAITING, text("for store")),
        (
            waits(Some(On::Condition(0))),
            S::WAITING,
            text("for the condition gate-open"),
        ),
        (of(State::Starting), S::STARTING, None),
        (runs, S::STARTING, None),
        (late, S::STARTING, text("not ready in time")),
        (up, S::RUNNING, None),
        (of(State::Ending), S::ENDING, None),
    ] {
        assert_eq!(said(view, None), (state, note), "{view:?}");
    }
    let fault = Fault {
        kind: 5,
        pc: 1,
        esr: 2,
    };
    let step = Step::Check { entry: 1 };
    for (how, state, note) in [
        (How::Exit(0), S::ENDED, "exit status 0"),
        (How::Stopped, S::ENDED, "stopped"),
        (How::Exit(101), S::FAILED, "exit status 101"),
        (How::Fault(fault), S::FAILED, "fault 5"),
        (How::Unanswering, S::FAILED, "it didn't answer in time"),
        (How::Failed(3), S::FAILED, "it failed, detail 3"),
        (How::CutOff, S::FAILED, "the memory server cut it off"),
        (
            How::Ungranted(1),
            S::FAILED,
            "store never gave it its grants again",
        ),
        (
            How::NotStarted(Why::Manager(1)),
            S::FAILED,
            "for want of store",
        ),
        (
            How::NotStarted(Why::Condition(0)),
            S::FAILED,
            "for want of the condition gate-open",
        ),
        (
            How::NotStarted(Why::TooFewCores(2)),
            S::FAILED,
            "it needs 2 cores, and this node has fewer",
        ),
        (
            How::NotStarted(Why::Step(step, 9)),
            S::FAILED,
            "the start failed",
        ),
        (
            How::NotStarted(Why::RunsUsedUp),
            S::FAILED,
            "it has had every run there is",
        ),
        (
            How::NotStarted(Why::NoMoreStarts),
            S::ENDED,
            "nothing starts any more",
        ),
    ] {
        let view = of(State::Stopped(how));
        assert_eq!(said(view, None), (state, text(note)), "{how:?}");
        // As the end before of one that runs now.
        let again = View {
            last_end: Some((2, how)),
            ..up
        };
        let e = one(again, None);
        assert_eq!((e.state, e.note), (S::RUNNING, None));
        assert_eq!(e.ended.as_deref(), Some(note));
        assert_eq!((e.run, e.restarts), (3, 2));
    }
}

/// What a run says of itself counts while it runs.
#[test]
fn what_a_run_says_of_itself() {
    let up = View {
        state: State::Running,
        run: 1,
        up: true,
        ..IDLE
    };
    let starts = View { up: false, ..up };
    let late = View {
        late: true,
        ..starts
    };
    let waits = |what| Report {
        waiting_for: Some(what),
        ..Report::new(Status::WAITING, 0)
    };
    use ServerState as S;
    for (view, report, state, note) in [
        (up, Report::new(Status::RUNNING, 4), S::RUNNING, None),
        (
            up,
            Report::new(Status::DEGRADED, 4),
            S::RUNNING,
            Some("degraded, detail 4"),
        ),
        (
            up,
            Report {
                waiting_for: Some(WaitingFor::NETWORK),
                ..Report::new(Status::DEGRADED, 4)
            },
            S::RUNNING,
            Some("degraded, detail 4, for the network"),
        ),
        (
            up,
            Report::new(Status::FAILED, 7),
            S::RUNNING,
            Some("failed, detail 7"),
        ),
        (starts, Report::new(Status::WAITING, 0), S::WAITING, None),
        (
            starts,
            waits(WaitingFor::ENTROPY),
            S::WAITING,
            Some("for entropy"),
        ),
        (
            up,
            waits(WaitingFor::OPERATOR),
            S::WAITING,
            Some("for an operator"),
        ),
        (
            late,
            waits(WaitingFor(99)),
            S::WAITING,
            Some("not ready in time, for 99"),
        ),
    ] {
        let (is, says) = said(view, Some(report));
        assert_eq!((is, says.as_deref()), (state, note), "{view:?} {report:?}");
    }
    // Nothing that a run said counts once it is over.
    let over = View {
        state: State::Stopped(How::Exit(0)),
        ..up
    };
    let (is, says) = said(over, Some(waits(WaitingFor::ENTROPY)));
    assert_eq!((is, says.as_deref()), (S::ENDED, Some("exit status 0")));
}

/// All pages from 0 on, each of which must fit a message. Each is full but the
/// last.
fn all(names: Names<'_>, rows: &[Row]) -> Vec<Vec<Said>> {
    let (mut pages, mut from) = (Vec::new(), 0);
    loop {
        let mut room = [0; ROOM];
        let (entries, next) = page(from, names, |n| rows.get(n), &mut room);
        let full = MAX_PAGE as usize;
        assert!(entries.len() == full || entries.len() < full && next.is_none());
        pages.push(entries.iter().map(Said::from).collect());
        let reply = Reply {
            entries,
            next,
            unknown_: Unknown::default(),
        };
        let mut size = Writer::measure();
        reply.encode(&mut size, &EncodeCx::ANY).unwrap();
        // A message's header, with room to spare.
        assert!(size.len() + 128 <= 960, "{} octets", size.len());
        match next {
            Some(n) => {
                assert!(n > from, "{n} after {from}");
                from = n;
            }
            None => return pages,
        }
    }
}

#[test]
fn the_pages_have_every_entry_once() {
    // The longest names, and texts that name the longest of them.
    let long: Vec<String> = (0..ENTRIES)
        .map(|n| format!("{n:0>width$}", width = MAX_NAME as usize))
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    let names = Names {
        entries: &long,
        conditions: &[],
    };
    let rows: Vec<Row> = (0..ENTRIES)
        .map(|n| {
            let row = Row::new();
            let how = How::Ungranted((n + 1) % ENTRIES);
            let ended = View {
                state: State::Stopped(how),
                run: 9,
                last_end: Some((9, how)),
                ..IDLE
            };
            row.show(ended, n as u64);
            row
        })
        .collect();
    let pages = all(names, &rows);
    let got: Vec<_> = pages.iter().flatten().collect();
    assert_eq!(got.len(), ENTRIES);
    for (n, e) in got.iter().enumerate() {
        assert_eq!((&*e.name, e.since), (long[n], Some(n as u64)));
        let next = long[(n + 1) % ENTRIES];
        let why = format!("{next} never gave it its grants again");
        assert!(why.len() <= MAX_NOTE as usize);
        assert_eq!(e.note.as_deref(), Some(&*why));
        assert_eq!(e.ended.as_deref(), Some(&*why));
    }

    // Short ones.
    let short: Vec<String> = (0..ENTRIES).map(|n| format!("e{n}")).collect();
    let mut short: Vec<&str> = short.iter().map(String::as_str).collect();
    let rows: Vec<Row> = (0..ENTRIES).map(|_| Row::new()).collect();
    for row in &rows {
        let up = View {
            state: State::Running,
            run: 1,
            up: true,
            ..IDLE
        };
        row.show(up, 1);
    }
    let names = Names {
        entries: &short,
        conditions: &[],
    };
    let pages = all(names, &rows);
    let lens: Vec<_> = pages.iter().map(Vec::len).collect();
    assert_eq!(lens, [[3; 10].as_slice(), &[2]].concat());

    // A manifest with fewer entries leaves the last places without names.
    short[20..].fill("");
    let names = Names {
        entries: &short,
        conditions: &[],
    };
    let lens: Vec<_> = all(names, &rows).iter().map(Vec::len).collect();
    assert_eq!(lens, [3, 3, 3, 3, 3, 3, 2]);
}

/// The runtime starts no server without memory for long answers if one of the
/// interface's may be longer than a message.
#[test]
fn no_answer_is_longer_than_a_message() {
    for m in aspis_interfaces::aspis::status::v1::META.methods {
        assert!(
            !m.reply.unwrap().may_spill && !m.request.may_spill,
            "{}",
            m.name
        );
    }
}

/// From behind the last entry on there is nothing, and neither is there before
/// B told the names. Before B looked at an entry, nobody knows since when.
#[test]
fn what_isnt_there() {
    let rows = [Row::new(), Row::new()];
    let mut room = [0; ROOM];
    for from in [2, 31, 32, u16::MAX] {
        let (entries, next) = page(from, NAMES, |n| rows.get(n), &mut room);
        assert_eq!((entries.len(), next), (0, None), "{from}");
    }
    let nobody = Names {
        entries: &[],
        conditions: &[],
    };
    let (entries, next) = page(0, nobody, |n| rows.get(n), &mut room);
    assert_eq!((entries.len(), next), (0, None));
    let (entries, next) = page(1, NAMES, |n| rows.get(n), &mut room);
    assert_eq!((entries.len(), next), (1, None));
    let e = entries.iter().next().unwrap();
    assert_eq!((&*e.name, e.state), ("store", ServerState::NOT_STARTED));
    assert_eq!((e.since, e.run, e.restarts), (None, 0, 0));
    assert!(e.ended.is_none());
}
