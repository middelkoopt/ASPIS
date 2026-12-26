// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Tab, from the key to the input line: names of any octets, the choices, and
//! servers that are slow or silent.

mod common;

use std::collections::BTreeSet;

use aspis_pad::{edit::Reach, taste::Action};
use aspis_session::testing::Fault;
use aspis_words::written::word;
use common::{Rng, desk::Desk, runs};

/// Types this and presses Tab. The input line afterwards, and what was shown.
fn tab(desk: &mut Desk, typed: &str) -> (String, Vec<String>) {
    desk.shared.types(desk.pad, typed);
    desk.shared.acts(desk.pad, Action::Complete);
    desk.run();
    (desk.shared.input(desk.pad).0, desk.shown())
}

/// Enters what stands in the input line.
fn enters(desk: &mut Desk) -> Vec<String> {
    desk.shared.acts(desk.pad, Action::Enter);
    desk.run();
    desk.shown()
}

/// Empties the input line.
fn clears(desk: &mut Desk) {
    desk.shared.acts(desk.pad, Action::Remove(Reach::Line));
    assert_eq!(desk.shared.input(desk.pad).0, "");
}

#[test]
fn a_command_an_option_a_server_and_a_path() {
    let mut groups = BTreeSet::new();
    for (typed, then) in [
        ("cal", "calendar "),
        ("ld -nh", "ld -nhd "),
        ("logs -level w", "logs -level warning "),
        ("logs net", "logs network-time "),
        ("logs k", "logs kernel "),
        ("ld /serv", "ld /services/"),
        ("ld lab/dr", "ld lab/drafts/"),
        ("help pi", "help pipes "),
        // What all have in common.
        ("ld lab/d", "ld lab/d"),
    ] {
        let mut desk = Desk::new();
        desk.line("crd lab lab/drafts lab/data");
        desk.shared.given.borrow_mut().clear();
        let (line, shown) = tab(&mut desk, typed);
        assert_eq!(line, then, "{typed}");
        let given = desk.shared.given.borrow();
        groups.extend(given.iter().flat_map(|(_, all)| all.clone()));
        drop(given);
        if line == typed {
            assert_eq!(shown, ["data/     drafts/"], "{typed}");
        } else {
            assert_eq!(shown, [""; 0], "{typed}");
        }
    }
    // Each asked for reading alone.
    assert!(
        groups.iter().eq(["list", "lookup", "servers"]),
        "{groups:?}"
    );
}

/// Whatever octets a name has, Tab puts it into the line so that the command
/// gets that name and no other.
#[test]
fn a_name_of_any_octets_goes_through_tab_and_back() {
    let mut reached = [0; 2];
    for seed in 0..runs(60) {
        let mut rng = Rng(seed);
        let mut desk = Desk::new();
        desk.line("crd lab");
        let mut names = BTreeSet::new();
        for _ in 0..1 + rng.below(5) {
            let len = 1 + rng.below(9);
            let name: Vec<u8> = (0..len)
                .map(|_| match rng.below(3) {
                    0 => *rng.of(b" '\"@|#-^$?*[]{}(),;:<>~`\\\n\t\x1b\x7f"),
                    1 => *rng.of(b"abcABC019._"),
                    _ => 1 + rng.below(255) as u8,
                })
                .filter(|c| *c != b'/')
                .collect();
            if !name.is_empty() && name != b"." && name != b".." {
                names.insert(name);
            }
        }
        let mut lab = desk.town.maker.open("lab").unwrap();
        for name in &names {
            lab.make_directory(name).unwrap();
        }
        while !names.is_empty() {
            let (line, shown) = tab(&mut desk, "dlt lab/");
            if names.len() == 1 {
                // It is a directory, so the path could go on. `dlt` takes it
                // without that.
                assert!(shown.is_empty(), "{seed}: {shown:?}");
                assert_ne!(line, "dlt lab/", "{seed}");
                reached[0] += 1;
            } else {
                // The person sees them, and types one as it stands there.
                let all: Vec<String> = names.iter().map(|n| word(n).unwrap() + "/").collect();
                let joined: Vec<&str> = shown.iter().map(|l| &l[..]).collect();
                for name in &all {
                    assert!(
                        joined.iter().any(|l| l.contains(&name[..])) || line != "dlt lab/",
                        "{seed}: {name} {shown:?}"
                    );
                }
                clears(&mut desk);
                let one = names.first().unwrap().clone();
                let path = [b"lab/", &one[..]].concat();
                desk.shared
                    .types(desk.pad, &format!("dlt {}", word(&path).unwrap()));
                reached[1] += 1;
            }
            let shown = enters(&mut desk);
            assert_eq!(shown, [""; 0], "{seed}");
            let left: BTreeSet<Vec<u8>> = desk
                .town
                .entries(b"/lab")
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            assert_eq!(left.len(), names.len() - 1, "{seed}");
            names = left;
        }
        assert_eq!(desk.holds(), 0);
    }
    assert!(reached.iter().all(|n| *n > 20), "{reached:?}");
}

/// It has 300 ms, whatever the servers do. The line stays, and can be entered.
#[test]
fn a_silent_server_costs_300_ms() {
    for bound in [false, true] {
        let mut desk = Desk::new();
        if bound {
            let silences = desk.town.silencer(true);
            desk.at_call(0, move |of| {
                silences();
                of.silent[0].set(true);
                None
            });
        } else {
            desk.shared.silent[0].set(true);
        }
        let began = desk.shared.node.now();
        let (line, shown) = tab(&mut desk, "wd /serv");
        assert_eq!((&line[..], &shown[..]), ("wd /serv", &[][..]));
        let took = desk.shared.node.now() - began;
        assert!((300..340).contains(&took), "{took}");
        assert!(desk.is_running());
        assert_eq!(desk.holds(), 0);
    }
}

/// The second page of a directory, or of the servers, doesn't come. What came is
/// shown, and nothing goes into the line: a single name would look like the only
/// one, and Enter would delete it.
#[test]
fn a_part_of_the_names_completes_nothing() {
    let more = "There may be more. Press Tab again.";
    for fault in [Fault::TimeOutAfter, Fault::Exit, Fault::Unreadable] {
        for (typed, whole, shows) in [
            ("dlt /da", "dlt /data-", "data-new/"),
            ("logs st", "logs storage ", "storage"),
        ] {
            let mut reached = [0; 2];
            // The first calls are for what holds the names.
            for n in 0..6 {
                let mut desk = Desk::new();
                desk.line("crd d0 d1 data-new data-old data-older");
                desk.at_call(n, move |_| Some(fault));
                let (line, shown) = tab(&mut desk, typed);
                assert!(desk.is_running(), "{typed} {n}");
                if line == whole {
                    // It was the close of a session, or came after all.
                    reached[0] += 1;
                    continue;
                }
                assert_eq!(line, typed, "{n} {fault:?}");
                if !shown.is_empty() {
                    assert_eq!(shown.last().unwrap(), more, "{n} {shown:?}");
                    assert!(shown[0].starts_with(shows), "{n} {shown:?}");
                    reached[1] += 1;
                }
                // The next press has them all.
                desk.shared.acts(desk.pad, Action::Complete);
                desk.run();
                assert_eq!(desk.shared.input(desk.pad).0, whole, "{n}");
            }
            assert!(reached.iter().all(|n| *n > 0), "{typed} {reached:?}");
        }
    }
}

/// A server of the node's that is refused, or silent, leaves no choice, and not
/// `kernel` as the only one.
#[test]
fn without_the_servers_there_is_no_kernel_either() {
    let mut desk = Desk::new();
    desk.shared.silent[1].set(true);
    let (line, shown) = tab(&mut desk, "logs ");
    assert_eq!((&line[..], &shown[..]), ("logs ", &[][..]));
}

/// Whoever types on isn't held up, and the line is theirs.
#[test]
fn a_line_that_changed_meanwhile_stays_as_it_is() {
    let mut desk = Desk::new();
    desk.shared.takes.set(100);
    let (of, pad) = (desk.shared.clone(), desk.pad);
    let node = desk.shared.node.clone();
    node.at(node.now() + 50, move || of.types(pad, "x"));
    assert_eq!(tab(&mut desk, "ld /serv").0, "ld /servx");
}

/// A Tab while a line runs is over with that line.
#[test]
fn a_tab_while_a_line_runs_does_nothing() {
    let mut desk = Desk::new();
    desk.shared.takes.set(100);
    let (of, pad) = (desk.shared.clone(), desk.pad);
    let node = desk.shared.node.clone();
    node.at(node.now() + 50, move || {
        of.types(pad, "ld /serv");
        of.acts(pad, Action::Complete);
    });
    desk.enter("date");
    desk.run();
    assert_eq!(desk.shared.input(pad).0, "ld /serv");
    // The next one works.
    assert_eq!(tab(&mut desk, "").0, "ld /services/");
}
