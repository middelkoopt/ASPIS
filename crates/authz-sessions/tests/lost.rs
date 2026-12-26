// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each call to the storage server goes wrong once, in each way that the
//! kernel has, and the server starts again before each. Whatever happens, a
//! commit that is said to be done is on the disk, what isn't known is as
//! before or as after, and after a revert everything goes on.

mod common;

use aspis_authz::{
    limits::PAGE,
    world::{File, Files as _, StoreError},
};
use aspis_object_id::ObjectId;
use aspis_session::testing::{Fault, Op};
use common::store::{Disk, Files, World};

const P: u64 = PAGE as u64;
const LOG: File = File::Segment(0);
const NEXT: File = File::Segment(1);

/// What a run of the service has when it begins.
struct Ids {
    state: ObjectId,
    nodes: ObjectId,
    log: ObjectId,
}

/// The disk of a node that has worked for a while, whose last run ended in
/// the middle of a change.
fn old() -> (World, Ids) {
    let w = World::new();
    let mut files = w.stored();
    files.revert(w.until()).unwrap();
    let mut make = |file, size| files.create(file, [1; 5], size, w.until()).unwrap();
    let ids = Ids {
        state: make(File::State, 2 * P),
        nodes: make(File::Nodes, P),
        log: make(LOG, P),
    };
    for file in [File::State, File::Nodes, LOG] {
        files.write(file, 0, b"old");
    }
    let all = [File::State, File::Nodes, LOG];
    files.commit(&all, w.until()).unwrap();
    for file in all {
        files.write(file, 0, b"bad");
    }
    files.create(NEXT, [9; 5], P, w.until()).unwrap();
    files.create(File::Records, [9; 5], P, w.until()).unwrap();
    drop(files);
    w.asked();
    (w, ids)
}

/// A change with every kind of call. Says whether its commit was begun.
fn change(w: &World, files: &mut Files, ids: &Ids, commits: &mut bool) -> Result<(), StoreError> {
    let until = || w.until();
    for (file, id) in [
        (File::State, &ids.state),
        (File::Nodes, &ids.nodes),
        (LOG, &ids.log),
    ] {
        assert!(files.open(file, id, until())?.is_some(), "{file:?} is gone");
        let mut old = [0; 3];
        files.read(file, 0, &mut old);
        assert_eq!(&old, b"old", "{file:?}");
    }
    files.close(LOG, until())?;
    files.create(NEXT, [2; 5], P, until())?;
    files.write(NEXT, 9, b"new");
    files.resize(File::Nodes, 3 * P, until())?;
    files.write(File::Nodes, 2 * P, b"new");
    files.write(File::State, 0, b"new");
    files.open(LOG, &ids.log, until())?;
    files.delete(LOG, until())?;
    *commits = true;
    files.commit(&[File::State, File::Nodes, NEXT, LOG], until())
}

/// What the disk has after the change. The new segment's ID isn't always the
/// same.
fn is_new(disk: &Disk, ids: &Ids) -> bool {
    let nodes = &disk[&ids.nodes.octets()];
    let new = disk.get(&ids.state.octets()).unwrap().get(0, 3) == b"new";
    if new {
        assert_eq!(nodes.get(2 * P, 3), b"new");
        assert!(!disk.contains_key(&ids.log.octets()));
        assert_eq!(disk.len(), 3);
        let known = [ids.state.octets(), ids.nodes.octets()];
        let (_, next) = disk.iter().find(|(id, _)| !known.contains(id)).unwrap();
        assert_eq!(next.get(9, 3), b"new");
    }
    new
}

/// One run with something wrong. False: it was past the last call.
fn run(name: &str, w: &World, ids: &Ids, happened: impl Fn() -> bool) -> bool {
    let before = w.disk();
    let mut files = w.stored();
    let mut commits = false;
    let first = files.revert(w.until());
    let done = first.and_then(|()| change(w, &mut files, ids, &mut commits));
    let hit = happened();
    let disk = w.disk();
    match done {
        Ok(()) => assert!(is_new(&disk, ids), "{name}: said to be done"),
        Err(StoreError::Unknown) if commits => {}
        Err(e) => assert_eq!(disk, before, "{name}: {e:?}, and it changed"),
    }
    let was_new = is_new(&disk, ids);
    w.client.k.no_faults();
    // It goes on once everything is put back.
    let mut tries = 0;
    while files.revert(w.until()).is_err() {
        tries += 1;
        assert!(tries < 3, "{name}: no revert");
    }
    assert!(w.c.changed.borrow().is_empty(), "{name}: something is left");
    let mut state = [0; 3];
    let there = files.open(File::State, &ids.state, w.until());
    assert_eq!(there, Ok(Some(2 * P)), "{name}");
    files.read(File::State, 0, &mut state);
    assert_eq!(&state, if was_new { b"new" } else { b"old" }, "{name}");
    if !was_new {
        change(w, &mut files, ids, &mut commits).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(is_new(&w.disk(), ids), "{name}");
    }
    drop(files);
    w.check_after_faults();
    hit
}

/// No way for a change to take more calls than this.
const MOST: usize = 200;

#[test]
fn every_call_may_get_lost() {
    for fault in Fault::ALL {
        let mut n = 0;
        loop {
            let (w, ids) = old();
            let faults = (0..n).map(|_| None).chain([Some(fault)]);
            w.client.k.fault(faults);
            w.client.k.take_ops();
            let calls = w.client.k.clone();
            let hit = run(&format!("{fault:?} at {n}"), &w, &ids, || {
                let ops = calls.take_ops();
                let sent = ops.iter().filter(|op| is_message(op));
                sent.count() > n
            });
            if !hit {
                break;
            }
            n += 1;
            assert!(n < MOST);
        }
        assert!(n > 15, "{fault:?}: only {n} calls");
    }
}

fn is_message(op: &Op) -> bool {
    matches!(op, Op::Call(_) | Op::Send(_) | Op::NbSend(_))
}

#[test]
fn the_storage_server_may_start_again_before_every_call() {
    for (lingers, fault) in [
        (false, None),
        (true, None),
        (true, Some(Fault::Exit)),
        (false, Some(Fault::TimeOutBefore)),
    ] {
        let mut n = 0;
        loop {
            let (w, ids) = old();
            w.c.lingers.set(lingers);
            let calls = |op: &Op| matches!(op, Op::Call(_));
            w.client.k.take_ops();
            w.restart_before(n, calls, fault);
            let k = w.client.k.clone();
            let name = format!("a new run at {n}, {lingers}, {fault:?}");
            let hit = run(&name, &w, &ids, || {
                k.take_ops().iter().filter(|op| calls(op)).count() > n
            });
            if !hit {
                break;
            }
            n += 1;
            assert!(n < MOST);
        }
        assert!(n > 12, "only {n} calls");
    }
}
