// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! STOP, a line's own time, and a shell that ends in the middle: at every step
//! of the second thread, what the pad says agrees with what the servers have.
//!
//! A count of the fake node is a millisecond.

mod common;

use aspis_dm::errands::Cause;
use aspis_pad::{taste::Action, transcript::Who};
use aspis_session::testing::Fault;
use aspis_shell::watch::End;
use common::desk::{Desk, LOOPS};

const STOPPED: &str = "Stopped.";

/// STOP is pressed after so many milliseconds.
fn stop_after(desk: &Desk, ms: u64) {
    let (of, pad) = (desk.shared.clone(), desk.pad);
    let node = &desk.shared.node;
    node.at(node.now() + ms, move || of.acts(pad, Action::Stop));
}

fn dms(all: &[(Who, String)]) -> Vec<&str> {
    let its = all.iter().filter(|(who, _)| *who == Who::Dm);
    its.map(|(_, text)| &text[..]).collect()
}

fn its(all: &[(Who, String)]) -> Vec<&str> {
    let its = all.iter().filter(|(who, _)| *who == Who::Program);
    its.map(|(_, text)| &text[..]).collect()
}

fn now(desk: &Desk) -> u64 {
    desk.shared.node.now()
}

/// A manager gives dm no answer to the bind, or none to the shell from its first,
/// second or third call on. Then the close of that session gets none either.
#[test]
fn a_stop_at_a_silent_server_gives_the_pad_back_at_once() {
    let mut reached = 0;
    for line in [
        "ld /services",
        "crd a",
        "wd services",
        "pst",
        "logs -last 3",
        "pst -r 1 | fpat x",
    ] {
        let is_names = !["pst", "logs"].contains(&line.split(' ').next().unwrap());
        for calls in [None, Some(0), Some(1), Some(2)] {
            let mut desk = Desk::new();
            let silent = usize::from(!is_names);
            let began = now(&desk);
            match calls {
                None => desk.shared.silent[silent].set(true),
                Some(n) => {
                    let silences = desk.town.silencer(is_names);
                    desk.at_call(n, move |of| {
                        silences();
                        of.silent[silent].set(true);
                        None
                    });
                }
            }
            stop_after(&desk, 700);
            desk.enter(line);
            // It is typed while the other one still waits.
            desk.enter("wd");
            desk.run();
            let all = desk.transcript();
            let shown = its(&all);
            assert!(desk.is_running());
            assert_eq!(desk.holds(), 0, "{line} {calls:?}");
            if !desk.shared.silent[silent].get() {
                // It makes fewer calls.
                continue;
            }
            assert_eq!(dms(&all), [STOPPED], "{line} {calls:?}");
            assert_eq!(shown.last(), Some(&"/"), "the next line runs");
            let says = shown.iter().find(|l| l.ends_with(" - You stopped it."));
            let unknown = says.expect("it was stopped").starts_with("??");
            assert!(!unknown || line == "crd a", "{line} {calls:?}: {shown:?}");
            // The bind that dm still waits for isn't the shell's.
            let took = now(&desk) - began;
            assert!((700..760).contains(&took), "{line} {calls:?}: {took}");
            reached += 1;
        }
    }
    assert!(reached >= 16, "{reached}");
}

/// A line that takes its time to show rows, ends a round, or asks a person.
#[test]
fn a_stop_ends_each_kind_of_wait() {
    let mut desk = Desk::new();
    for (line, ends) in [
        ("pst -r 3600", "? (pst) - You stopped it."),
        ("shut", "  nothing happened"),
    ] {
        let began = now(&desk);
        stop_after(&desk, 30_000);
        let shown = desk.line(line);
        assert_eq!(shown.last().unwrap(), ends, "{shown:?}");
        assert!((30_000..30_030).contains(&(now(&desk) - began)), "{line}");
        assert!(desk.is_running() && desk.town.stand.borrow().shut.is_none());
        desk.shown();
    }
}

#[test]
fn a_stop_with_nothing_to_stop_stops_nothing() {
    let mut desk = Desk::new();
    desk.shared.acts(desk.pad, Action::Stop);
    desk.enter("wd");
    desk.run();
    let all = desk.transcript();
    assert_eq!((dms(&all), its(&all)), (vec![STOPPED], vec!["/"]));
}

/// Wherever a STOP comes, also between two lines, it stops one line at most:
/// that which runs when the first thread sees it.
#[test]
fn a_stop_ends_no_later_line() {
    let mut reached = [0; 2];
    for n in 0.. {
        let mut desk = Desk::new();
        desk.at_step(n, |of| {
            let pad = of.pads.borrow().pads.iter().last().unwrap().number();
            of.acts(pad, Action::Stop);
            of.turns_now();
        });
        for _ in 0..3 {
            desk.enter("date");
        }
        desk.run();
        let all = desk.transcript();
        let stopped = its(&all).iter().filter(|l| l.starts_with('?')).count();
        assert!(stopped <= 1, "step {n}: {all:?}");
        // One that has shown its line may still be stopped before it has ended.
        let dates = its(&all).iter().filter(|l| l.ends_with("UTC")).count();
        assert!(dates + stopped >= 3 && dates >= 2, "step {n}: {all:?}");
        let said = dms(&all).len();
        if said == 0 {
            // The lines took fewer steps than that.
            break;
        }
        reached[stopped] += 1;
        assert!(desk.is_running() && desk.holds() == 0, "step {n}");
    }
    assert!(reached.iter().all(|n| *n > 5), "{reached:?}");
}

/// Of `text`, each quoted name behind `begins`.
fn names<'a>(shown: &[&'a str], begins: &str) -> Vec<&'a str> {
    let line = shown.iter().find_map(|l| l.trim().strip_prefix(begins));
    let rest = line.unwrap_or("");
    rest.split('"').skip(1).step_by(2).collect()
}

/// Which of the three names are there.
fn made(desk: &mut Desk) -> Vec<&'static str> {
    let all = desk.town.truth();
    let there = |name: &&str| all.iter().any(|l| *l == format!("/{name} 2"));
    ["a", "b", "c"].into_iter().filter(there).collect()
}

/// `crd a b c` is stopped at each of its steps, and the call that runs then is
/// canceled before or after the server has it.
#[test]
fn a_stopped_change_says_what_is_true() {
    let mut reached = [0; 4];
    for (fault, calls) in [(Fault::CancelBefore, 9), (Fault::CancelAfter, 9)] {
        for n in 0..calls {
            let mut desk = Desk::new();
            desk.at_call(n, move |of| {
                let pad = of.pads.borrow().pads.iter().last().unwrap().number();
                of.acts(pad, Action::Stop);
                Some(fault)
            });
            desk.enter("crd a b c");
            desk.run();
            let all = desk.transcript();
            says_what_is_true(&mut desk, &its(&all), n, &mut reached);
            assert!(desk.is_running() && desk.holds() == 0, "call {n}");
        }
    }
    for n in 0.. {
        let mut desk = Desk::new();
        desk.at_step(n, |of| {
            let pad = of.pads.borrow().pads.iter().last().unwrap().number();
            of.acts(pad, Action::Stop);
            of.turns_now();
        });
        desk.enter("crd a b c");
        desk.run();
        let all = desk.transcript();
        says_what_is_true(&mut desk, &its(&all), n, &mut reached);
        assert!(desk.is_running() && desk.holds() == 0, "step {n}");
        if dms(&all).is_empty() {
            break;
        }
    }
    println!("nothing, some, unknown, all: {reached:?}");
    assert!(reached.iter().all(|n| *n > 0), "{reached:?}");
}

fn says_what_is_true(desk: &mut Desk, shown: &[&str], n: usize, reached: &mut [usize; 4]) {
    let there = made(desk);
    let is_changing = desk
        .shared
        .pads
        .borrow()
        .pads
        .get(desk.pad)
        .unwrap()
        .is_changing();
    assert!(!is_changing, "{n}: {shown:?}");
    if shown.is_empty() {
        assert_eq!(there, ["a", "b", "c"], "{n}");
        reached[3] += 1;
        return;
    }
    let done = names(shown, "done: ");
    let not = names(shown, "not tried: ");
    let unknown = names(shown, "?? (crd) ");
    assert!(
        done.iter().all(|name| there.contains(name)),
        "{n}: {shown:?}"
    );
    assert!(
        !not.iter().any(|name| there.contains(name)),
        "{n}: {shown:?}"
    );
    for name in &there {
        assert!(
            done.contains(name) || unknown.contains(name),
            "{n}: {shown:?} {there:?}"
        );
    }
    if shown.contains(&"    nothing happened") || shown.contains(&"  nothing happened") {
        assert!(there.is_empty(), "{n}: {shown:?}");
        reached[0] += 1;
    }
    reached[1] += usize::from(!done.is_empty());
    reached[2] += usize::from(!unknown.is_empty());
}

/// The shell dies at each step of `crd a b c`. If the server may have a change
/// that nobody could speak of any more, dm says so and names it.
#[test]
fn a_shell_that_dies_in_a_change_leaves_it_unknown() {
    let mut said = Vec::new();
    for n in 0.. {
        let mut desk = Desk::new();
        desk.at_step(n, |of| of.kill());
        desk.enter("crd a b c");
        desk.run();
        if desk.is_running() {
            break;
        }
        let all = desk.transcript();
        let there = made(&mut desk);
        let unknown = its(&all).iter().find_map(|l| l.strip_prefix("?? crd "));
        let ends = dms(&all);
        assert_eq!(ends[ends.len() - 2..], ["The shell has ended.", NEXT]);
        let is_said =
            ends.contains(&"It may or may not have happened. The shell ended before it said.");
        assert_eq!(is_said, unknown.is_some());
        said.push((unknown.map(str::to_owned), there.len()));
        // The next run has the same pad, and its commands work there.
        desk.start();
        desk.run();
        assert_eq!(desk.line("wd"), ["/"], "step {n}");
        assert_eq!(desk.holds(), 0);
    }
    // Before the first change, then of each name: it is open, whether it
    // happened or not, and then it is known.
    let mut phases: Vec<_> = said.clone();
    phases.dedup();
    let open = |name: &str, there| (Some(name.to_owned()), there);
    let all = [
        (None, 0),
        open("a", 0),
        open("a", 1),
        (None, 1),
        open("b", 1),
        open("b", 2),
        (None, 2),
        open("c", 2),
        open("c", 3),
        (None, 3),
    ];
    assert_eq!(phases, all, "{said:?}");
}

/// What dm says of the next run after the first end in a row.
const NEXT: &str = "The next shell starts in at most 2 seconds.";

/// A command that loops and calls nobody.
#[test]
fn a_loop_ends_with_the_shell_two_seconds_after_the_stop() {
    let mut desk = Desk::new();
    desk.line("crd lab");
    let began = now(&desk);
    stop_after(&desk, 1_000);
    desk.enter(LOOPS);
    desk.enter("dlt lab");
    desk.run();
    let [(end, at)] = desk.ends[..] else {
        panic!("{:?}", desk.ends);
    };
    assert_eq!(end, End::Stopped);
    assert!((3_000..3_020).contains(&(at - began)), "{}", at - began);
    let all = desk.transcript();
    let ahead = "This line was typed ahead, and it wasn't run.";
    assert_eq!(dms(&all), [ahead, "The shell has ended.", NEXT]);
    // Another run has the same pad, and nothing of the one before.
    desk.start();
    desk.run();
    assert_eq!(desk.line("ld -tab -col name"), ["lab", "services"]);
}

#[test]
fn a_line_that_is_over_its_time_ends_the_shell() {
    let mut desk = Desk::new();
    let began = now(&desk);
    desk.enter(LOOPS);
    desk.run();
    let [(end, at)] = desk.ends[..] else {
        panic!("{:?}", desk.ends);
    };
    assert_eq!(end, End::Late);
    // Its 10 s and 2 more.
    assert!((12_000..12_020).contains(&(at - began)), "{}", at - began);
}

/// A closed pad, and one that another run of the shell has taken, end the shell
/// at each step, and no step fails.
#[test]
fn a_pad_that_is_gone_ends_the_shell_at_each_step() {
    for n in 0.. {
        let mut desk = Desk::new();
        desk.at_step(n, |of| {
            let pad = of.pads.borrow().pads.iter().last().unwrap().number();
            of.dm(|p| p.pads.close(pad));
        });
        desk.enter("crd a");
        desk.enter("pst -r 1");
        desk.run();
        // It ends with the first line, or in the second's first rounds.
        assert_eq!(desk.ends.len(), 1, "step {n}");
        assert_eq!(desk.ends[0].0, End::Closed, "step {n}");
        if n > 400 {
            break;
        }
    }
}

/// dm's refusals, as a person sees them: what a bind itself would have said.
#[test]
fn each_refusal_of_dms_is_said_as_the_managers() {
    let mut desk = Desk::new();
    for (cause, says) in [
        (Cause::Denied, "You may not do this."),
        (
            Cause::NoSuchObject,
            "It isn't there, or you may not see it.",
        ),
        (Cause::NoAnswer, "No answer came in time."),
        (Cause::Failed, "Something went wrong in the server."),
    ] {
        desk.shared.says.set(Some(cause));
        let shown = desk.line("date");
        assert_eq!(
            shown,
            [format!("? (date) - {says} (aspis.rpc)")],
            "{cause:?}"
        );
        let shown = desk.line("crd a");
        assert_eq!(shown[1].trim(), "nothing happened", "{cause:?}");
    }
    desk.shared.says.set(Some(Cause::NotServed));
    let shown = desk.line("date");
    assert!(shown[0].ends_with(" (aspis.rpc)"), "{shown:?}");
}

#[test]
fn a_slow_manager_is_waited_for() {
    let mut desk = Desk::new();
    desk.shared.takes.set(4_000);
    let began = now(&desk);
    assert_eq!(desk.line("ld -tab -col name"), ["services"]);
    assert!(now(&desk) - began >= 4_000);
}
