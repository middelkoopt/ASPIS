// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `/services`: made and filled at a start, put right at the next, and what
//! others put there is left alone (C39a).

#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;

use std::{cell::Cell, rc::Rc};

use aspis_names::{
    server::turn,
    services::{SERVICES, Services},
    start::{Authority, Start},
    testing::stored::{Fault, Memory, node},
    tree::{DirId, Found, Refused, Tree},
};
use aspis_object_id::{Uuid, well_known};
use aspis_session::{Kernel as _, Turn, testing::Node};
use place::{MOST, Place, T};

const ID: [u8; 32] = [7; 32];
const THREE: [&str; 3] = ["entropy", "memory", "names"];

struct Known;

impl Authority for Known {
    fn node(&mut self) -> Option<Uuid> {
        Some(node())
    }
}

struct Run {
    p: Place<Memory>,
    start: Start,
}

impl Run {
    fn new(mut m: Memory, runs: &[&str]) -> Run {
        m.restart();
        let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
        tree.start_waiting(0);
        let services = Services::new(T, |name| runs.contains(&name));
        let p = Place::made(Node::new(), tree, |_| m, |d| d.with_services(services));
        let start = Start::new(T);
        Run { p, start }
    }

    /// Turns until nothing is due any more, or it `ends` with something to log
    /// of `/services`, which comes once.
    fn turns(&mut self, ends: bool) -> Option<Result<(), Refused>> {
        let mut filled = None;
        for _ in 0..200 {
            let (mut names, mut service) = (self.p.names.borrow_mut(), self.p.service.borrow_mut());
            let mut buf = [0; 960];
            let (turn, _) = turn(
                &mut names,
                &mut service,
                &mut self.start,
                &mut Known,
                &mut buf,
            );
            if let Some(what) = service.take_filled() {
                assert!(filled.replace(what).is_none(), "said twice");
            }
            if matches!(turn, Turn::Stop(_)) || ends && filled.is_some() {
                return filled;
            }
        }
        panic!("it is never done");
    }

    fn rest(&mut self) -> Option<Result<(), Refused>> {
        self.turns(false)
    }

    fn list(&self, path: &[u8]) -> Vec<(String, Option<[u8; 32]>)> {
        let service = self.p.service.borrow();
        let tree = service.tree();
        let Ok(w) = tree.walk(DirId::ROOT, path) else {
            return Vec::new();
        };
        let Found::Directory(dir) = w.found else {
            panic!("no directory");
        };
        let names = SERVICES.iter().map(|(name, _)| *name).chain(["own"]);
        let found = names.filter_map(|name| {
            let found = tree.walk(dir, name.as_bytes()).ok()?.found;
            let object = match found {
                Found::Object(id) => Some(*id),
                _ => None,
            };
            Some((name.to_string(), object))
        });
        found.collect()
    }

    fn store(&self) -> Memory {
        self.p.service.borrow().backing().clone()
    }
}

fn those(names: &[&str]) -> Vec<(String, Option<[u8; 32]>)> {
    let of = |name: &&str| {
        let (_, number) = SERVICES.iter().find(|(n, _)| n == name).unwrap();
        let id = well_known::reserved(*number).unwrap().octets();
        (name.to_string(), Some(id))
    };
    names.iter().map(of).collect()
}

/// It is made at the first start, and is there at each one after that with
/// nothing written.
#[test]
fn it_is_made_once() {
    let mut run = Run::new(Memory::new(), &THREE);
    assert_eq!(run.rest(), Some(Ok(())));
    assert_eq!(run.list(b"services"), those(&THREE));
    assert_eq!(run.rest(), None);
    let mut store = run.store();
    let commits = Rc::new(Cell::new(0));
    let count = commits.clone();
    store.at_commit = Some(Rc::new(move || count.set(count.get() + 1)));
    let mut run = Run::new(store, &THREE);
    assert_eq!(run.rest(), Some(Ok(())));
    assert_eq!(run.list(b"services"), those(&THREE));
    assert_eq!(commits.get(), 0);
}

/// What was taken away comes back, the name of a server that is gone goes, and
/// what somebody put there stays, also under a server's name.
#[test]
fn it_is_put_right() {
    let mut run = Run::new(Memory::new(), &["catalog", "entropy", "names"]);
    run.rest();
    {
        let client = run.p.client(MOST);
        let mut there = client.directory(MOST).open("services").unwrap();
        there.unlink(&"names", false).unwrap();
        there.unlink(&"entropy", false).unwrap();
        there.link(&"entropy", ID).unwrap();
        there.link(&"memory", ID).unwrap();
        there.link(&"own", ID).unwrap();
    }
    let mut run = Run::new(run.store(), &["entropy", "names"]);
    assert_eq!(run.rest(), Some(Ok(())));
    let mut want = those(&["names"]);
    for name in ["entropy", "memory", "own"] {
        want.push((name.into(), Some(ID)));
    }
    let mut found = run.list(b"services");
    found.sort();
    want.sort();
    assert_eq!(found, want);

    // Something else has the name of the directory itself.
    {
        let client = run.p.client(MOST);
        let mut root = client.directory(MOST);
        root.rename(&"services", &"mine").unwrap();
        root.link_symbolic(&"services", &"mine").unwrap();
    }
    let mut run = Run::new(run.store(), &THREE);
    assert_eq!(run.rest(), Some(Ok(())));
    let service = run.p.service.borrow();
    let w = service.tree().walk(DirId::ROOT, b"services").unwrap();
    assert!(matches!(w.found, Found::Link { .. }));
}

/// A store that fails for a while keeps nobody waiting: a few tries, and then
/// it says why, and the next start goes on from there.
#[test]
fn a_change_that_fails_is_tried_a_few_times() {
    let mut run = Run::new(Memory::new(), &THREE);
    run.rest();
    let mut store = run.store();
    store.restart();
    // Everything but the names is there.
    let mut run = Run::new(store, &["memory"]);
    run.rest();
    assert_eq!(run.list(b"services"), those(&["memory"]));

    let mut run = Run::new(run.store(), &THREE);
    // Until it is ready, nothing fails.
    while !run.p.service.borrow().tree().is_ready() {
        let (mut names, mut service) = (run.p.names.borrow_mut(), run.p.service.borrow_mut());
        turn(
            &mut names,
            &mut service,
            &mut run.start,
            &mut Known,
            &mut [0; 960],
        );
    }
    let faults = run.p.service.borrow().backing().faults.clone();
    faults.from(0, Fault::Fails);
    let before = run.p.server.k.now();
    // It never rests: a directory at which the store failed is looked at from
    // time to time.
    assert_eq!(run.turns(true), Some(Err(Refused::StorageFailed)));
    // Two waits between three tries.
    let took = run.p.server.k.now() - before;
    assert!((10_000..15_000).contains(&took), "{took}");
    faults.end();
    let mut run = Run::new(run.store(), &THREE);
    assert_eq!(run.rest(), Some(Ok(())));
    assert_eq!(run.list(b"services"), those(&THREE));
}

/// The names are those of ADR 0070, and each once.
#[test]
fn the_names_are_sorted_and_known() {
    assert!(SERVICES.is_sorted_by(|a, b| a.0 < b.0));
    for (name, number) in SERVICES {
        assert!(well_known::reserved(number).is_some(), "{name}");
    }
}
