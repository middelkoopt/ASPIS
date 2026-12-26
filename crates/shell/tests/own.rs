// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `wd`, `help`, `stcode` and `lo`, and what the shell remembers.

mod common;

use aspis_interfaces::aspis::node::v1::types::State;
use aspis_session::testing::Fault;
use aspis_shell::watch::End;
use aspis_words::shell::SHELL;
use common::{desk::Desk, stand_in::Instead};

/// A line of which nothing is left is no command, and `test-dm` types one to see
/// that the line before it has ended.
#[test]
fn an_empty_line_shows_nothing() {
    let mut desk = Desk::new();
    for line in ["", "  "] {
        assert_eq!(desk.line(line), [""; 0], "{line:?}");
    }
    assert!(desk.is_running());
}

#[test]
fn the_working_directory_is_where_the_path_leads() {
    let mut desk = Desk::new();
    assert_eq!(desk.line("wd"), ["/"]);
    assert_eq!(desk.line("crd lab lab/a 'lab/my notes'"), [""; 0]);
    assert_eq!(desk.line("crl in lab/a"), [""; 0]);
    assert_eq!(desk.line("wd lab"), [""; 0]);
    assert_eq!(desk.line("wd"), ["/lab"]);
    // Relative to it, up again, through a link, and with a blank.
    desk.line("wd a");
    assert_eq!(desk.line("wd"), ["/lab/a"]);
    desk.line("wd ..");
    assert_eq!(desk.line("wd"), ["/lab"]);
    desk.line("wd 'my notes'");
    assert_eq!(desk.line("wd"), ["\"/lab/my notes\""]);
    desk.line("wd /in");
    assert_eq!(desk.line("wd"), ["/lab/a"]);
    // What isn't there, or isn't a directory, changes nothing.
    for path in ["/nowhere", "/services/entropy"] {
        let shown = desk.line(&format!("wd {path}"));
        assert!(shown[0].starts_with("? (wd) "), "{shown:?}");
        assert_eq!(desk.line("wd"), ["/lab/a"]);
    }
    // Every other command starts there.
    desk.line("crd here");
    assert_eq!(desk.line("ld -tab -col name /lab/a"), ["here"]);
}

#[test]
fn every_command_has_its_help_its_usage_and_its_version() {
    let mut desk = Desk::new();
    let all = desk.line("help");
    for command in SHELL.commands {
        let begins = |line: &String| line.trim_start().starts_with(command.name);
        assert!(all.iter().any(begins), "{}: {all:#?}", command.name);
        let help = desk.line(&format!("help {}", command.name));
        assert!(help.len() > 3, "{help:?}");
        let name = command.name;
        // A filter has it behind a `|`.
        let first = match command.place {
            aspis_words::table::Place::First => "",
            aspis_words::table::Place::Behind => "ld | ",
        };
        if first.is_empty() {
            assert_eq!(desk.line(&format!("{name} -help")), help);
            let version = desk.line(&format!("{name} -version"));
            assert!(version[0].contains("0.1.0-test"), "{version:?}");
            let usage = desk.line(&format!("{name} -usage"));
            assert!(usage[0].contains(name), "{usage:?}");
        }
    }
    assert!(desk.shared.given.borrow().is_empty(), "it asks nobody");
    let keys = desk.line("help keys");
    assert!(
        keys.iter().any(|l| l.contains("F1") && l.contains("tdm")),
        "{keys:?}"
    );
    assert!(desk.line("help pipes").len() > 10);
}

#[test]
fn stcode_explains_the_last_error() {
    let mut desk = Desk::new();
    assert_eq!(
        desk.line("stcode"),
        ["Nothing has failed since this shell began."]
    );
    assert_eq!(
        desk.line("stcode -u"),
        ["Every change since this shell began has an answer."]
    );
    desk.line("ld /nowhere");
    desk.shared.node.pass(61_000);
    // What went well doesn't count.
    desk.line("date");
    assert_eq!(
        desk.line("stcode")[..4],
        [
            "command   ld /nowhere",
            "ended     error",
            "error     aspis.directory/1.no_such_entry",
            "says      One of the path's names isn't there.",
        ]
    );
    // The stand-in's date stands still, and the node's own count doesn't.
    let last = desk.line("stcode").pop().unwrap();
    assert_eq!(last, "time      2026-12-24 14:01:10 UTC");
    // Without a date it says how long ago it was.
    desk.town.stand.borrow_mut().state = State::UNSET;
    desk.town.stand.borrow_mut().now = None;
    let last = desk.line("stcode").pop().unwrap();
    assert_eq!(last, "time      61 s ago");
}

#[test]
fn what_nobody_knows_is_listed() {
    let mut desk = Desk::new();
    desk.line("crd /x");
    for name in ["a", "b c"] {
        desk.at_call(1, |_| Some(Fault::Exit));
        let shown = desk.line(&format!("crd '/x/{name}'"));
        assert!(shown[0].starts_with("?? (crd)"), "{shown:?}");
    }
    let shown = desk.line("stcode -u");
    assert_eq!(shown.len(), 2);
    assert!(shown[0].ends_with(" UTC   crd /x/a"), "{shown:?}");
    assert!(shown[1].ends_with(" UTC   crd '/x/b c'"), "{shown:?}");
    let last = desk.line("stcode");
    assert!(last.contains(&"changed   nobody knows".into()), "{last:?}");
    let request = last.iter().find_map(|l| l.strip_prefix("request   "));
    let request = request.expect("the server may have it");
    assert!(request.len() == 32 && request.chars().all(|c| c.is_ascii_hexdigit()));
    // A long list keeps the newest.
    desk.town.stand.borrow_mut().instead = Some(Instead::Fails);
    for _ in 0..31 {
        desk.at_call(0, |_| Some(Fault::Exit));
        let shown = desk.line("shut -nq");
        assert!(shown[0].starts_with("?? (shut)"), "{shown:?}");
    }
    desk.town.stand.borrow_mut().instead = None;
    let shown = desk.line("stcode -u");
    assert_eq!(shown[0], "1 older ones are gone");
    assert_eq!(shown.len(), 33);
}

/// Such a line may be a passphrase.
#[test]
fn stcode_says_nothing_of_a_line_that_could_not_be_read() {
    let mut desk = Desk::new();
    let shown = desk.line("correct horse battery");
    assert!(shown[0].starts_with("? (shell) - "));
    let shown = desk.line("stcode");
    assert_eq!(shown.len(), 2);
    assert!(shown[0].starts_with("A line couldn't be read"));
    assert!(!shown.concat().contains("horse"));
    // Of a text to look for it says nothing either.
    desk.town.stand.borrow_mut().instead = Some(Instead::Fails);
    desk.line("logs | fpat horse");
    let shown = desk.line("stcode");
    assert_eq!(shown[0], "command   logs");
    assert!(!shown.concat().contains("horse"));
}

#[test]
fn lo_ends_the_login_and_the_shell() {
    let mut desk = Desk::new();
    desk.line("date");
    desk.enter("lo");
    desk.enter("crd never");
    desk.run();
    assert_eq!(desk.ends[0].0, End::Closed);
    assert_eq!(desk.shared.pads.borrow().pads.iter().len(), 0);
    assert!(!desk.shared.pads.borrow().errands.is_logged_in());
    assert!(!desk.town.truth().iter().any(|l| l.contains("never")));
    // A new run waits for a pad, and the next login has nothing of this one.
    desk.start();
    desk.run();
    assert!(desk.is_running());
    desk.logs_in();
    assert_eq!(desk.line("wd"), ["/"]);
    assert_eq!(
        desk.line("stcode"),
        ["Nothing has failed since this shell began."]
    );
}

/// If dm's answer to `lo` is lost, the same call again says that it happened.
#[test]
fn an_lo_whose_answer_is_lost_has_happened() {
    let mut desk = Desk::new();
    desk.loses_the_log_out();
    desk.enter("lo");
    desk.run();
    assert_eq!(desk.ends[0].0, End::Closed);
    assert!(!desk.shared.pads.borrow().errands.is_logged_in());
}
