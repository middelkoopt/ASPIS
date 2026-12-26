// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service's files over sessions of the storage server's, one thing at a
//! time. `lost.rs` breaks every call.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use aspis_authz::{
    limits::PAGE,
    world::{File, Files as _, StoreError},
};
use aspis_authz_sessions::SEGMENTS_OPEN;
use aspis_object_id::{Class, ObjectId, Uuid, well_known};
use aspis_session::{Kernel, testing::Fault};
use common::store::{Files, World, node};

const P: u64 = PAGE as u64;
const LOG: File = File::Segment(0);

/// A run of the service that has reverted, as each one begins.
fn begun(w: &World) -> Files {
    let mut files = w.stored();
    files.revert(w.until()).unwrap();
    files
}

/// Makes the state and the nodes with a mark in each, and commits them.
fn made(w: &World, files: &mut Files) -> (ObjectId, ObjectId) {
    let until = w.until();
    let state = files.create(File::State, [1; 5], 32 * P, until).unwrap();
    let nodes = files.create(File::Nodes, [2; 5], 2 * P, until).unwrap();
    files.write(File::State, 7, b"state");
    files.write(File::Nodes, P + 1, b"nodes");
    files.commit(&[File::State, File::Nodes], until).unwrap();
    (state, nodes)
}

fn read(files: &mut Files, file: File, at: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    files.read(file, at, &mut out);
    out
}

#[test]
fn a_later_run_finds_what_was_committed() {
    let w = World::new();
    let mut files = begun(&w);
    let (state, nodes) = made(&w, &mut files);
    assert_eq!(Some(state), well_known::authz_state(node()));
    assert_eq!(nodes.authority(), node());
    assert_eq!(nodes.sequence(), ObjectId::FIRST_MINTED);
    assert_eq!(nodes.class(), Class::GENERAL);
    drop(files);
    w.check();

    let mut files = begun(&w);
    let until = w.until();
    assert_eq!(files.open(File::State, &state, until), Ok(Some(32 * P)));
    assert_eq!(files.open(File::Nodes, &nodes, until), Ok(Some(2 * P)));
    assert_eq!(read(&mut files, File::State, 7, 5), b"state");
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
    // Again is allowed, and asks nobody.
    w.asked();
    assert_eq!(files.open(File::Nodes, &nodes, until), Ok(Some(2 * P)));
    assert_eq!(w.asked(), [""; 0]);
    let other = ObjectId::from_octets([7; 32]);
    assert_eq!(files.open(File::Records, &other, until), Ok(None));
    drop(files);
    w.check();
}

#[test]
fn numbers_come_in_blocks_and_under_the_node_that_is() {
    let w = World::new();
    let mut files = begun(&w);
    let until = w.until();
    w.asked();
    for row in 0..4 {
        let id = files.create(File::Segment(row), [0; 5], P, until).unwrap();
        assert_eq!(id.sequence(), ObjectId::FIRST_MINTED + u64::from(row));
    }
    let asked = w.asked();
    assert_eq!(asked.iter().filter(|a| **a == "reserve").count(), 1);
    // Another authority has no counter here, and no ID is made without one.
    files.set_node(Uuid::v8_from_hash(&[8; 16]));
    let refused = files.create(File::Nodes, [0; 5], P, until);
    assert_eq!(refused, Err(StoreError::Refused));
    assert!(!w.asked().contains(&"create"));
}

#[test]
fn nothing_works_before_the_first_revert() {
    let w = World::new();
    let mut files = w.stored();
    let until = w.until();
    let id = ObjectId::from_octets([7; 32]);
    let refused = Err(StoreError::Refused);
    assert_eq!(files.open(File::State, &id, until), refused.map(|()| None));
    assert_eq!(
        files.create(File::State, [0; 5], P, until),
        refused.map(|()| id)
    );
    assert_eq!(files.close(File::State, until), refused);
    assert_eq!(files.delete(File::State, until), refused);
    assert_eq!(files.resize(File::State, P, until), refused);
    assert_eq!(files.commit(&[], until), refused);
    assert_eq!(w.asked(), [""; 0]);
}

/// Everything that a run can leave is undone by the next one, whether or not
/// it knows of it.
#[test]
fn a_run_begins_with_what_was_committed() {
    let w = World::new();
    let mut files = begun(&w);
    let (state, nodes) = made(&w, &mut files);
    let segment = File::Segment(3);
    let until = w.until();
    let log = files.create(segment, [3; 5], P, until).unwrap();
    files.commit(&[segment], until).unwrap();
    let before = w.disk();

    files.write(File::State, 7, b"other");
    files.resize(File::Nodes, 5 * P, until).unwrap();
    files.delete(segment, until).unwrap();
    let new = files.create(File::Records, [4; 5], P, until).unwrap();
    drop(files);

    let mut files = begun(&w);
    assert!(w.c.changed.borrow().is_empty(), "something is left");
    assert_eq!(w.disk(), before);
    assert_eq!(files.open(File::State, &state, until), Ok(Some(32 * P)));
    assert_eq!(read(&mut files, File::State, 7, 5), b"state");
    assert_eq!(files.open(File::Nodes, &nodes, until), Ok(Some(2 * P)));
    assert_eq!(files.open(segment, &log, until), Ok(Some(P)));
    assert_eq!(files.open(File::Records, &new, until), Ok(None));
    drop(files);
    w.check();
}

/// The files that were open stay open, with what was committed: one that was
/// deleted comes back, and one that was new is gone.
#[test]
fn a_revert_brings_a_deleted_file_back() {
    let w = World::new();
    let mut files = begun(&w);
    made(&w, &mut files);
    let until = w.until();
    files.write(File::Nodes, P + 1, b"other");
    files.resize(File::State, 32 * P, until).unwrap();
    files.delete(File::Nodes, until).unwrap();
    files.create(File::Links, [4; 5], P, until).unwrap();
    files.revert(until).unwrap();
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
    assert_eq!(read(&mut files, File::State, 7, 5), b"state");
    let gone = files.commit(&[File::Links], until);
    assert_eq!(gone, Err(StoreError::Refused), "it isn't open");

    // A deletion that is committed is for good, and its place is free.
    files.delete(File::Nodes, until).unwrap();
    files.commit(&[File::Nodes], until).unwrap();
    files.revert(until).unwrap();
    assert_eq!(w.disk().len(), 1);
    files.create(File::Nodes, [5; 5], P, until).unwrap();
    assert_eq!(read(&mut files, File::Nodes, 0, 5), [0; 5]);
    drop(files);
    w.check();
}

/// Each object is reverted once, however many turns it takes, and only then
/// is anything mapped.
#[test]
fn a_revert_goes_on_in_the_next_turn() {
    let w = World::new();
    let mut files = begun(&w);
    made(&w, &mut files);
    let until = w.until();
    let segments: Vec<_> = (0..5).map(File::Segment).collect();
    for segment in &segments {
        files.create(*segment, [3; 5], P, until).unwrap();
    }
    files.commit(&segments, until).unwrap();
    files.write(File::Nodes, P + 1, b"other");
    w.asked();
    // Four calls of 7 s fit into the 30 s.
    w.c.takes.set(7_000);
    let mut turns = 0;
    while files.revert(w.until()).is_err() {
        turns += 1;
        assert!(turns < 20, "it doesn't get further");
        assert_eq!(
            files.commit(&[File::Nodes], w.until()),
            Err(StoreError::Refused)
        );
        assert_eq!(
            files.close(File::Nodes, w.until()),
            Err(StoreError::Refused)
        );
    }
    w.c.takes.set(0);
    assert!(turns >= 3, "{turns}");
    let asked = w.asked();
    let times = |what| asked.iter().filter(|a| **a == what).count();
    // A call whose answer came too late is made again.
    let late = turns as usize;
    assert!((7..=7 + late).contains(&times("revert")), "{asked:?}");
    assert!((7..=7 + late).contains(&times("open")), "{asked:?}");
    assert!(!asked.contains(&"commit"));
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
    drop(files);
    w.check();
}

/// What a turn has mapped is worth nothing once there is another run of the
/// storage server.
#[test]
fn a_revert_begins_anew_at_another_run() {
    for turns in 1..12 {
        let w = World::new();
        w.c.lingers.set(true);
        let mut files = begun(&w);
        let (state, nodes) = made(&w, &mut files);
        files.create(LOG, [3; 5], P, w.until()).unwrap();
        files.commit(&[LOG], w.until()).unwrap();
        // Two calls in each turn are answered, and the next one isn't.
        w.c.takes.set(14_000);
        let done = (0..turns).any(|_| files.revert(w.until()).is_ok());
        w.c.takes.set(0);
        w.restart();
        // It may have been done, and then a refusal says that there is
        // another run.
        let other = ObjectId::from_octets([7; 32]);
        if files.open(File::Links, &other, w.until()).is_err() {
            // The first may still find that the session is over.
            let done = files.revert(w.until());
            done.or_else(|_| files.revert(w.until())).unwrap();
        }
        files.write(File::State, 7, b"later");
        files.write(File::Nodes, P + 1, b"later");
        let both = [File::State, File::Nodes];
        files.commit(&both, w.until()).unwrap();
        assert_eq!(w.stored_as(&state).unwrap().get(7, 5), b"later");
        assert_eq!(w.stored_as(&nodes).unwrap().get(P + 1, 5), b"later");
        if done {
            assert!(turns > 3, "{turns}");
            return;
        }
    }
    panic!("no revert ends");
}

#[test]
fn a_page_that_never_comes_ends_the_program() {
    let w = World::new();
    let mut files = begun(&w);
    made(&w, &mut files);
    // The second page of the nodes, whose place is the third.
    w.never.borrow_mut().insert((2, 1));
    assert_eq!(read(&mut files, File::Nodes, 1, 5), [0; 5]);
    let mut access = |f: &mut dyn FnMut(&mut Files)| {
        assert!(catch_unwind(AssertUnwindSafe(|| f(&mut files))).is_err());
    };
    access(&mut |files| drop(read(files, File::Nodes, P + 1, 5)));
    access(&mut |files| files.write(File::Nodes, P + 1, b"x"));
    // So does one to a file that isn't open.
    access(&mut |files| drop(read(files, File::Records, 0, 5)));
}

/// The pages of the last run of the storage server may still take writes, and
/// none of them may be said to be stored.
#[test]
fn nothing_is_committed_at_another_run() {
    for lingers in [false, true] {
        let w = World::new();
        w.c.lingers.set(lingers);
        let mut files = begun(&w);
        let (_, nodes) = made(&w, &mut files);
        let before = w.disk();
        files.write(File::Nodes, P + 1, b"other");
        w.restart();
        for _ in 0..2 {
            let refused = files.commit(&[File::Nodes], w.until());
            assert_eq!(refused, Err(StoreError::Refused));
        }
        // Nor anything else, until it was all put back.
        let refused = files.open(File::Nodes, &nodes, w.until());
        assert_eq!(refused, Err(StoreError::Refused));
        assert_eq!(w.disk(), before);
        files.revert(w.until()).unwrap();
        assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");

        // With nothing changed, the call that finds out is refused, and the
        // next one maps the files anew.
        w.restart();
        let other = ObjectId::from_octets([7; 32]);
        let refused = files.open(LOG, &other, w.until());
        assert_eq!(refused, Err(StoreError::Refused));
        assert_eq!(files.open(LOG, &other, w.until()), Ok(None));
        files.create(LOG, [6; 5], P, w.until()).unwrap();
        files.write(File::Nodes, P + 1, b"later");
        files.commit(&[File::Nodes, LOG], w.until()).unwrap();
        assert_eq!(w.stored_as(&nodes).unwrap().get(P + 1, 5), b"later");
        drop(files);
        w.check();
    }
}

#[test]
fn what_could_not_be_written_back_is_tried_again() {
    let w = World::new();
    let mut files = begun(&w);
    let (_, nodes) = made(&w, &mut files);
    files.write(File::Nodes, P + 1, b"other");
    w.c.takes.set(6_000);
    w.c.unfinished.set(2);
    files.commit(&[File::Nodes], w.until()).unwrap();
    assert_eq!(w.stored_as(&nodes).unwrap().get(P + 1, 5), b"other");

    // A try that hasn't as long as the last one took isn't made.
    files.write(File::Nodes, P + 1, b"third");
    w.asked();
    w.c.takes.set(11_000);
    w.c.unfinished.set(9);
    let refused = files.commit(&[File::Nodes], w.until());
    assert_eq!(refused, Err(StoreError::Refused));
    assert_eq!(w.asked(), ["commit"; 2]);
    // One that takes no time isn't made for ever.
    w.c.takes.set(0);
    w.c.unfinished.set(1_000);
    let refused = files.resize(File::Nodes, 3 * P, w.until());
    assert_eq!(refused, Err(StoreError::Refused));
    assert!(w.asked().len() < 10);
    assert_eq!(w.stored_as(&nodes).unwrap().get(P + 1, 5), b"other");
}

#[test]
fn each_refusal_says_what_changed() {
    let w = World::new();
    let mut files = begun(&w);
    let (state, nodes) = made(&w, &mut files);
    w.c.full.set(true);
    let until = w.until();
    let full = files.create(File::Records, [0; 5], P, until);
    assert_eq!(full, Err(StoreError::Full));
    let full = files.resize(File::Nodes, 3 * P, until);
    assert_eq!(full, Err(StoreError::Full));
    w.c.full.set(false);

    w.c.offline.set(true);
    let refused = files.resize(File::Nodes, 3 * P, until);
    assert_eq!(refused, Err(StoreError::Refused));
    let refused = files.commit(&[File::Nodes], until);
    assert_eq!(refused, Err(StoreError::Refused));
    assert_eq!(files.revert(until), Err(StoreError::Refused));
    w.c.offline.set(false);
    files.revert(until).unwrap();

    // The disk fails in the middle of a commit: made or not.
    for made in [false, true] {
        let text: &[u8; 5] = if made { b"made." } else { b"lost." };
        files.write(File::Nodes, P + 1, text);
        w.c.breaks.set(Some(made));
        let failed = files.commit(&[File::Nodes], w.until());
        assert_eq!(failed, Err(StoreError::Unknown));
        assert_eq!(files.revert(w.until()), Err(StoreError::Refused));
        w.c.offline.set(false);
        files.revert(w.until()).unwrap();
        let now = read(&mut files, File::Nodes, P + 1, 5);
        assert_eq!(now, if made { b"made." } else { b"nodes" });
    }
    // No addresses: the object is there, and a revert ends it.
    w.refuses.set(true);
    let unknown = files.create(File::Records, [0; 5], P, w.until());
    assert_eq!(unknown, Err(StoreError::Unknown));
    w.refuses.set(false);
    files.revert(w.until()).unwrap();
    assert_eq!(w.disk().len(), 2);
    assert!(w.stored_as(&state).is_some() && w.stored_as(&nodes).is_some());
    drop(files);
    w.check();
}

/// An object that the damaged list leaves out may have an earlier run's
/// changes, and is put back before anybody reads it.
#[test]
fn what_the_list_leaves_out_is_reverted_too() {
    let w = World::new();
    let mut files = begun(&w);
    let (state, nodes) = made(&w, &mut files);
    files.write(File::Nodes, P + 1, b"other");
    drop(files);
    w.c.unlisted.borrow_mut().insert(nodes.octets());
    let mut files = begun(&w);
    assert!(!w.c.changed.borrow().is_empty() || !w.c.disk.borrow().is_empty());
    assert_eq!(files.open(File::State, &state, w.until()), Ok(Some(32 * P)));
    assert_eq!(files.open(File::Nodes, &nodes, w.until()), Ok(Some(2 * P)));
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
    // Once it is open, a revert knows of it.
    files.write(File::Nodes, P + 1, b"other");
    files.revert(w.until()).unwrap();
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
}

/// Another file under a name closes the one before.
#[test]
fn a_name_has_one_file() {
    let w = World::new();
    let mut files = begun(&w);
    let (_, nodes) = made(&w, &mut files);
    let until = w.until();
    let more = files.create(File::Records, [3; 5], P, until).unwrap();
    files.write(File::Records, 0, b"more");
    files.commit(&[File::Records], until).unwrap();
    assert_eq!(files.open(File::Nodes, &more, until), Ok(Some(P)));
    assert_eq!(read(&mut files, File::Nodes, 0, 4), b"more");
    assert_eq!(files.open(File::Nodes, &nodes, until), Ok(Some(2 * P)));
    assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
}

#[test]
fn there_is_room_for_the_segments_that_are_open_at_once() {
    let w = World::new();
    let mut files = begun(&w);
    let until = w.until();
    let most = SEGMENTS_OPEN as u8;
    for row in 0..most {
        files.create(File::Segment(row), [0; 5], P, until).unwrap();
    }
    files.close(File::Segment(2), until).unwrap();
    files.create(File::Segment(most), [0; 5], P, until).unwrap();
    // One more has no addresses, and doesn't take another's.
    let none = files.create(File::Segment(most + 1), [0; 5], P, until);
    assert_eq!(none, Err(StoreError::Unknown));
    files.write(File::Segment(most), 0, b"mine");
    assert_eq!(read(&mut files, File::Segment(1), 0, 4), [0; 4]);
}

/// What the service serves meanwhile has a deadline that is over. It bounds no
/// call, neither the binds nor the ones that change something. Each call's own
/// limit does.
#[test]
fn a_call_has_its_own_limit() {
    let w = World::new();
    let mut files = w.stored();
    let hurry = Some(w.node.now() + 5);
    {
        let _serving = w.client.k.serve(hurry);
        w.c.takes.set(10);
        w.node.pass(10);
        let until = w.until();
        files.revert(until).unwrap();
        let log = files.create(LOG, [1; 5], P, until).unwrap();
        files.write(LOG, 0, b"log");
        files.resize(LOG, 2 * P, until).unwrap();
        files.commit(&[LOG], until).unwrap();
        files.close(LOG, until).unwrap();
        files.open(LOG, &log, until).unwrap();
        files.delete(LOG, until).unwrap();
        files.revert(until).unwrap();
        assert_eq!(w.client.k.served_deadline(), hurry);
        let asked: std::collections::BTreeSet<_> = w.asked().into_iter().collect();
        let all = [
            "close", "commit", "create", "delete", "objects", "open", "reserve", "resize", "revert",
        ];
        assert!(asked.iter().eq(&all), "{asked:?}");
        // 1,000 counts a second.
        let limit = until.0 / 1_000_000;
        let deadlines = w.c.deadlines.take();
        assert!(deadlines.iter().all(|d| *d == Some(limit)), "{deadlines:?}");
    }
    // A server that takes longer than the limit.
    w.c.takes.set(40_000);
    files.write(LOG, 0, b"new");
    let done = files.commit(&[LOG], w.until());
    assert_eq!(done, Err(StoreError::Unknown));
}

/// Whether the object was closed isn't known, so its memory may be gone. It is
/// opened anew then, and a revert doesn't bring it back by itself.
#[test]
fn a_close_that_is_lost_leaves_nothing_mapped() {
    let w = World::new();
    let mut files = begun(&w);
    let until = w.until();
    made(&w, &mut files);
    let log = files.create(LOG, [1; 5], P, until).unwrap();
    files.write(LOG, 0, b"log");
    files.commit(&[LOG], until).unwrap();
    for reverts in [false, true] {
        w.client.k.fault([Some(Fault::TimeOutAfter)]);
        assert_eq!(files.close(LOG, w.until()), Err(StoreError::Unknown));
        if reverts {
            files.revert(w.until()).unwrap();
        }
        assert_eq!(w.client.k.mappings(), 2);
        w.asked();
        assert_eq!(files.open(LOG, &log, w.until()), Ok(Some(P)));
        assert_eq!(w.asked(), ["open"]);
        assert_eq!(read(&mut files, LOG, 0, 3), b"log");
    }
    drop(files);
    w.check_after_faults();
}

/// The session is over, though nothing was changed on it. The next call makes a
/// new one and maps every file again, and that goes wrong in the middle. The
/// service hears that nobody knows what is mapped, and the call after goes on.
#[test]
fn a_new_session_that_is_half_made_is_finished_later() {
    for fault in Fault::ALL {
        for n in 0.. {
            assert!(n < 50, "there is no end");
            let w = World::new();
            let mut files = begun(&w);
            let (state, nodes) = made(&w, &mut files);
            w.client.k.fault([Some(Fault::Exit)]);
            assert_eq!(
                files.close(File::Nodes, w.until()),
                Err(StoreError::Unknown)
            );
            // It has no session now. The close was the last call on it.
            let well = (0..n).map(|_| None);
            w.client.k.fault(well.chain([Some(fault); 3]));
            let first = files.open(File::Nodes, &nodes, w.until());
            let half = w.client.k.mappings() == 0;
            assert!(!half || first == Err(StoreError::Unknown), "{n}: {fault:?}");
            w.client.k.no_faults();
            let mut tries = 0;
            while files.open(File::Nodes, &nodes, w.until()) != Ok(Some(2 * P)) {
                tries += 1;
                assert!(tries < 3, "{n}: {fault:?} for good");
            }
            assert_eq!(files.open(File::State, &state, w.until()), Ok(Some(32 * P)));
            assert_eq!(read(&mut files, File::State, 7, 5), b"state");
            assert_eq!(read(&mut files, File::Nodes, P + 1, 5), b"nodes");
            if first == Ok(Some(2 * P)) {
                break;
            }
        }
    }
}
