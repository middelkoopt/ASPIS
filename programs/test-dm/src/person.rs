// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two people who type the shell's commands at **the real node manager**
//! (C39a), which asks the policy decision point about each of them: a guest of
//! the realm that the ceremony founds, and its first administrator. dm shows
//! their tokens ([`crate::tokens`]).
//!
//! What the pad shows is this node's own: its date, its servers and its log. So
//! it isn't compared with `typed.txt`, as in [`crate::dm`]. Each command must
//! answer or be refused, and a word of its answer must be there. In the end the
//! guest can't shut the node down, and the administrator does.
//!
//! **What a stand-in alone can do stays there:** a clock without a date, an
//! answer that is lost, a server that is silent.

use alloc::{format, string::String, vec::Vec};

use aspis_driver::{Process, limit, opts, say, stay};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Rt, Session, Want};
use aspis_test_tree::{MARKER, founded::PEOPLED};
use idl_rt::view::Unknown;

use crate::desk::{Desk, LINE_MS};
use crate::dm::NEXT_MS;
use crate::errands::{Grants, Who};
use crate::interfaces::org::example::orders::v1 as orders;
use crate::tokens::Made;
use crate::{HEAP, SERVES};

/// What whoever may not do something reads: the node is there for them, and this
/// group of its methods isn't theirs.
const REFUSED: &str = " - You may not do this. (aspis.rpc)";
/// How long the decision point may take until it has the tree and the node
/// manager has heard of it, on a slow machine.
const KNOWN_MS: u64 = 60_000;
/// Between two tries.
const AGAIN_MS: u64 = 500;

/// A command, what its answer must have in it, and whether everybody may.
const LINES: [(&str, &str, bool); 8] = [
    ("date", " UTC", true),
    ("date -a", "It may be wrong by ", true),
    ("netstat", "link ", true),
    ("pst -s", "node ", true),
    ("pst -s -col name,state | fpat pdp", "running", true),
    ("logs -last 5", "  ", false),
    ("logs node -last 3", "", false),
    ("logs -last 20 | flen -l", "20", false),
];

pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    core::hint::black_box(&MARKER);
    assert!(HEAP.inner().claim(SERVES), "no heap");
    let (names, node) = (p.named("names"), p.named("node"));
    let grants = Grants {
        names,
        service: p.named("service"),
        node,
        guest: node,
        shows: Some(Made::new(p)),
    };
    let mut desk = Desk::new(p, bell, grants);
    p.ready();
    say!(p, "ready");
    has_people(p);
    desk.is_now(Who::Guest);
    desk.opens_a_pad();
    if !desk.wait(NEXT_MS, Desk::has_a_shell) {
        desk.fails(0, "no shell takes the pad");
    }
    is_known(&mut desk);
    say!(p, "the node manager knows the guest");
    for who in [Who::Guest, Who::Administrator] {
        desk.is_now(who);
        for (line, has, is_everybodys) in LINES {
            does(p, &mut desk, who, line, (has, is_everybodys));
        }
        let sets = in_a_moment(&mut desk);
        does(p, &mut desk, who, &sets, ("", false));
        let names = desk.runs("ld /");
        if !names.last().is_some_and(|l| l.ends_with(" entries")) {
            desk.fails(0, "ld");
        }
    }
    nobody_serves_people(p, &mut desk);
    shuts(p, &mut desk)
}

/// The realm's provider has made its people.
fn has_people(p: &mut Process<'_, '_>) {
    let mut binder = Binder::new(p.caller, p.named("orders"));
    let mut node: orders::Client<Session<'_, Rt>> =
        match binder.bind(&Want::all(&orders::META, "test-dm"), limit()) {
            Ok(channel) => orders::Client { channel },
            Err(e) => panic!("no session with the realm's stand-in: {e:?}"),
        };
    let req = orders::methods::serve::Request {
        epoch: PEOPLED,
        unknown_: Unknown::default(),
    };
    if let Err(e) = node.serve(&opts(), req) {
        panic!("nobody serves the realm's people: {e:?}");
    }
}

/// Until the node manager has heard of the tree, nobody's tokens are good.
fn is_known(desk: &mut Desk<'_>) {
    for _ in 0..KNOWN_MS / AGAIN_MS {
        // What was refused stays so for a login.
        desk.is_now(Who::Guest);
        if is_good(&desk.runs("date")) {
            return;
        }
        desk.wait(AGAIN_MS, |_| false);
    }
    desk.fails(0, "nobody ever gets in");
}

fn is_good(shown: &[String]) -> bool {
    !shown.iter().any(|l| l.starts_with('?'))
}

/// The command that sets the clock ahead by 20 seconds and more. If it went
/// back, the shell would ask first.
fn in_a_moment(desk: &mut Desk<'_>) -> String {
    let from = desk.end();
    let shown = desk.runs("date");
    let now = shown.iter().find_map(|l| l.strip_suffix(" UTC"));
    let next = now.and_then(|now| {
        // `2026-12-24 14:02:11`
        let (day, time) = now.trim().split_once(' ')?;
        let mut parts = time.split(':').map(|n| n.parse::<u32>().ok());
        let (h, m, s) = (parts.next()??, parts.next()??, parts.next()??);
        let then = (h * 3_600 + m * 60 + s + 20).min(86_399);
        let (h, m, s) = (then / 3_600, then / 60 % 60, then % 60);
        Some(format!("calendar {day} {h:02}:{m:02}:{s:02}"))
    });
    next.unwrap_or_else(|| desk.fails(from, "date"))
}

/// Somebody types a line, and it does what they may.
fn does(
    p: &Process<'_, '_>,
    desk: &mut Desk<'_>,
    who: Who,
    line: &str,
    (has, is_everybodys): (&str, bool),
) {
    let from = desk.end();
    let (shown, took) = desk.line(line, &[], None);
    if is_everybodys || who == Who::Administrator {
        if !is_good(&shown) || !(has.is_empty() || shown.iter().any(|l| l.contains(has))) {
            desk.fails(from, line);
        }
        say!(
            p,
            "{who:?}, {line}: {} lines after {} ms",
            shown.len(),
            took / 1_000_000
        );
    } else {
        if !shown.iter().any(|l| l.contains(REFUSED)) {
            desk.fails(from, line);
        }
        say!(p, "{who:?}, {line}: refused");
    }
}

/// Who is logged in is the login service's to say, which isn't there yet. The
/// shell says so, and goes on.
fn nobody_serves_people(p: &Process<'_, '_>, desk: &mut Desk<'_>) {
    let from = desk.end();
    let shown = desk.runs("lusr");
    if is_good(&shown) {
        desk.fails(from, "lusr");
    }
    say!(p, "lusr without a login service: {shown:?}");
}

/// The question comes once the node manager has given a session, so the guest
/// isn't even asked.
fn shuts(p: &Process<'_, '_>, desk: &mut Desk<'_>) -> ! {
    desk.is_now(Who::Guest);
    let from = desk.end();
    let shown = desk.runs("shut");
    if !shown.iter().any(|l| l.contains(REFUSED)) {
        desk.fails(from, "a guest shuts the node down");
    }
    say!(p, "a guest can't shut the node down");
    desk.is_now(Who::Administrator);
    let from = desk.end();
    let mut told = String::from(desk.title());
    desk.enters("shut");
    desk.hears("asks", &mut told, from, "shut");
    let asked: Vec<String> = desk.shown(from, usize::MAX);
    if !asked.iter().any(|l| l.ends_with("Shut down?")) {
        desk.fails(from, "no question");
    }
    say!(
        p,
        "all of it was as it should be, and now the node goes off"
    );
    desk.enters("y");
    desk.wait(LINE_MS, |desk| desk.typed(from) > 2);
    stay()
}
