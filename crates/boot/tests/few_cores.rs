// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node with fewer cores than an entry needs: the boot goes on without the
//! entry, and the log says why. **That goes for a critical entry too:** no
//! reboot brings a core. Where it starts it is as critical as any other.

mod common;

use aspis_boot::cells::Want;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::Step;
use aspis_boot::settled::Settling;
use common::boot::*;
use common::*;

const LEFT_OUT: &str = "not started large: it needs 2 cores, and this node has fewer";

/// An entry that needs two cores, a client of its that does too, and one that
/// only waits for it, on `cores` cores.
fn node(cores: usize) -> Boot {
    let mut large = after("large", &[]);
    large.fewest_cores = 2;
    large.serves = seq(vec![served("main", 100)]);
    let mut client = after("client", &["large"]);
    client.fewest_cores = 2;
    client.grants = seq(vec![grant("g", "large", "main")]);
    let mut b = Boot::new(vec![large, client, after("last", &["large"])]);
    b.plan.on_cores(cores);
    b
}

fn count(b: &Boot, line: &str) -> usize {
    b.log.iter().filter(|l| l.contains(line)).count()
}

#[test]
fn a_node_with_one_core_goes_on_without_it() {
    let mut b = node(1);
    b.go();
    assert_eq!(b.run_of("last"), 1, "nothing holds it up");
    b.ready("last");
    b.pass(60_000);
    assert_eq!(count(&b, LEFT_OUT), 1, "{:?}", b.log);
    assert_eq!(count(&b, "not started client: it needs 2 cores"), 1);
    assert_eq!(count(&b, "boot complete: 1 entries"), 1, "{:?}", b.log);
    assert_eq!((b.run_of("large"), b.run_of("client")), (0, 0));

    // Somebody who asks for it gets the same answer.
    b.ask("large", Want::Restart);
    b.pass(60_000);
    assert_eq!(b.run_of("large"), 0);
    assert_eq!(count(&b, LEFT_OUT), 2, "{:?}", b.log);
}

#[test]
fn a_node_with_enough_starts_it() {
    let mut b = node(2);
    b.go();
    b.ready("large");
    b.ready("client");
    b.ready("last");
    b.pass(60_000);
    assert_eq!(count(&b, "this node has fewer"), 0);
    assert_eq!(count(&b, "boot complete: 3 entries"), 1, "{:?}", b.log);
}

/// The same node, whose entries are critical, with a watchdog.
fn critical_node(cores: usize) -> Boot {
    let mut dog = critical(after("dog", &[]));
    dog.serves = seq(vec![served("main", 100)]);
    let mut large = critical(after("large", &[]));
    large.fewest_cores = 2;
    large.serves = seq(vec![served("main", 100)]);
    // The server asks it whether it still answers.
    (large.lifecycle, large.liveness_ms) = (true, Some(10_000));
    large.stop_within_ms = 200;
    let mut client = critical(after("client", &["large"]));
    client.fewest_cores = 3;
    client.grants = seq(vec![grant("g", "large", "main")]);
    let last = critical(after("last", &["large"]));
    let mut m = manifest_of(vec![dog, large, client, last]);
    m.watchdog = Some(Watchdog {
        by: s("dog"),
        timeout_ms: 60_000,
    });
    let mut b = Boot::scaled(m, 1);
    b.plan.on_cores(cores);
    b.plan.may_arm(true, 0);
    b
}

fn pets(b: &mut Boot) -> usize {
    let steps = b.took();
    steps
        .iter()
        .filter(|s| matches!(s, Step::Pet { .. }))
        .count()
}

/// A critical entry is left out as any other: nothing restarts it, the node
/// doesn't reboot, the boot settles, and the watchdog gets its pets.
#[test]
fn a_critical_entry_is_left_out_too() {
    let mut b = critical_node(1);
    let mut settling = Settling::new(&b.m, 1, 0);
    b.go();
    b.ready("dog");
    b.pass(1_000);
    assert_eq!(b.run_of("last"), 1, "nothing holds it up: {:?}", b.log);
    b.ready("last");
    let before = pets(&mut b);
    b.pass(10 * 60_000);
    // One every 15 s, a quarter of the timeout.
    assert!(before + pets(&mut b) >= 40, "{:?}", b.log);
    assert_eq!(count(&b, LEFT_OUT), 1, "{:?}", b.log);
    assert_eq!(count(&b, "not started client: it needs 3 cores"), 1);
    assert_eq!(count(&b, "boot complete: 2 entries"), 1, "{:?}", b.log);
    assert_eq!((b.run_of("large"), b.run_of("client")), (0, 0));
    assert_eq!(count(&b, "boot stopped"), 0, "{:?}", b.log);
    assert!(b.plan.cause(&b.m).is_none());
    assert_eq!(b.plan.stuck(b.now), None);
    // What may still fail puts off that the boot has settled. It doesn't: the
    // watchdog's driver alone is asked again and again, from the start.
    assert_eq!(b.plan.tries_since(), Some(0));
    settling.tries(b.plan.tries_since());
    assert!(settling.settles(b.now));

    // Nor does it when somebody asks for it.
    b.ask("large", Want::Restart);
    b.pass(60_000);
    assert_eq!(count(&b, LEFT_OUT), 2, "{:?}", b.log);
    assert_eq!(count(&b, "boot stopped"), 0, "{:?}", b.log);
    assert!(pets(&mut b) >= 4);
}

/// With enough cores for it, it is as critical as any other.
#[test]
fn where_it_starts_it_is_critical() {
    for (cores, name) in [(2, "large"), (3, "client")] {
        let mut b = critical_node(cores);
        b.go();
        for name in ["dog", "large", "client", "last"] {
            if name != "client" || cores == 3 {
                b.ready(name);
            }
        }
        b.pass(1_000);
        assert_eq!(count(&b, "this node has fewer"), 3 - cores, "{:?}", b.log);
        let mut runs = 0;
        while count(&b, "boot stopped") == 0 {
            runs += 1;
            assert!(runs < 20, "{:?}", b.log);
            b.fault(name);
            b.pass(1);
            for _ in 0..200 {
                if b.plan.view(b.at(name)).unwrap().state == aspis_boot::plan::State::Running {
                    break;
                }
                b.pass(100);
            }
        }
        assert!(runs > 1, "it was started again first");
        let stopped = format!("boot stopped: {name} is critical");
        assert_eq!(count(&b, &stopped), 1, "{:?}", b.log);
        assert!(b.plan.cause(&b.m).is_some());
    }
}

/// A node that leaves its watchdog's driver out has no watchdog, and says so.
#[test]
fn a_watchdog_that_is_left_out() {
    let mut dog = critical(after("dog", &[]));
    dog.serves = seq(vec![served("main", 100)]);
    dog.fewest_cores = 2;
    let mut m = manifest_of(vec![dog, after("last", &["dog"])]);
    m.watchdog = Some(Watchdog {
        by: s("dog"),
        timeout_ms: 60_000,
    });
    let mut b = Boot::scaled(m, 1);
    b.plan.on_cores(1);
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("last");
    b.pass(10 * 60_000);
    assert_eq!(count(&b, "not started dog: it needs 2 cores"), 1);
    let may = "no run of dog said that the watchdog is off";
    assert_eq!(count(&b, may), 1, "{:?}", b.log);
    assert_eq!(count(&b, "boot complete: 1 entries"), 1, "{:?}", b.log);
    assert_eq!(count(&b, "boot stopped"), 0);
}
