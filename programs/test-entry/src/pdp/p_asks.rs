// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every kind of question, over the node's own tree and over what changes in
//! it (the boot test `pdp-serves`). The script starts the stand-in again when
//! this client says that it waits for that.

use aspis_authzen::{MAX_RESULTS, Principal, Resource, Semantic};
use aspis_call::MAX_INLINE;
use aspis_interfaces::aspis::pdp::v1::{
    methods as m,
    types::{Fate, Fault},
};
use aspis_object_id::ObjectId;
use aspis_rt::slots::CSlot;
use aspis_session::Kernel as _;
use idl_rt::{
    channel::CallOptions,
    view::{Array, Seq, Unknown},
};

use super::{
    Asker, By, LONG, Method, No, Orders, REQUEST, Thing, WAIT_MS, context, now, one, permits,
    who::{
        ANN, BOB, BOOK, BOX, CASE, ENDED, EVE, GIVEN, ITEM, LOOK, MANY, SHELF, TAKEN, WHOLE,
        may_look, object, one_of_many,
    },
};
use crate::{Process, sleep_ms, stay, until_ms};

/// The questions of the batch.
const BATCH: usize = 64;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let p = &mut *p;
    let mut searcher: Asker<'_, LONG> = Asker::new(p, ("searcher", &["decide", "search"]));
    let mut plain: Asker<'_> = Asker::new(p, ("plain", &["decide"]));
    let mut greedy: Asker<'_> = Asker::new(p, ("plain", &["decide", "search"]));
    let mut stranger: Asker<'_> = Asker::new(p, ("stranger", &["decide"]));
    let mut orders = Orders(None);
    let Some(text) = REQUEST.take() else {
        panic!("somebody has the room for requests");
    };
    p.ready();

    // The decision point is ready, and has no tree.
    let question = one(text, ANN, Thing(ITEM, BOOK), 0);
    match searcher.once(p, Method::One, question, |_| ()) {
        Err((No::Stale, _)) => say!(p, "before the tree: tree_too_stale"),
        other => panic!("before the tree: {other:?}"),
    }

    orders.serve(p, WHOLE);
    // The grant is to a group that Ann's group is in.
    assert!(searcher.looks(p, ANN, BOOK, WHOLE));
    say!(p, "ann looks at the book: permit");
    assert!(!searcher.looks(p, BOB, BOOK, WHOLE));
    say!(p, "bob looks at the book: deny");
    assert!(searcher.looks(p, BOB, BOX, WHOLE));
    assert!(searcher.looks(p, one_of_many(3), SHELF, WHOLE));
    assert!(!searcher.looks(p, EVE, SHELF, WHOLE));
    say!(p, "a grant, a policy, and somebody whom nobody knows");
    // The role isn't for the manager of this type.
    assert!(!searcher.may(p, BOB, Thing(CASE, BOX), WHOLE));
    say!(p, "another manager's type: deny");

    round_trip(p, &mut searcher);
    batch(p, &mut searcher, text);
    everybody(p, &mut searcher, text);
    actions(p, &mut searcher, text);
    match searcher.once(p, Method::One, "{\"subject\":", |_| ()) {
        Err((No::Bad(Fault::SYNTAX), _)) => say!(p, "half a request: bad_request, syntax"),
        other => panic!("half a request: {other:?}"),
    }

    // The same grant, with and without the searches.
    assert!(plain.looks(p, BOB, BOX, WHOLE));
    match greedy.bind(p) {
        Err(No::Refused) => say!(
            p,
            "a role that may not search: decides, and binds no search"
        ),
        other => panic!("a role that may not search: {other:?}"),
    }
    match stranger.bind(p) {
        Err(No::Refused) => say!(p, "an unknown role: no session"),
        other => panic!("an unknown role: {other:?}"),
    }

    // A manager that keeps what it was told.
    let mut keeper: Asker<'_> = Asker::new(p, ("searcher", &["follow", "place"]));
    let points = keeps(p, &mut keeper);
    let told = p.caller.kernel.count(points);

    // An epoch without the grant.
    orders.serve(p, TAKEN);
    let ms = is_heard(p, &mut searcher, ANN, TAKEN);
    let is_told = p.caller.kernel.count(points) > told;
    assert!(is_told, "the eventcount didn't advance");
    assert_eq!(follows(p, &mut keeper, WHOLE), TAKEN);
    say!(
        p,
        "a manager hears of the new epoch, and what became of a path"
    );
    say!(p, "ann looks at the book, whose grant is gone: deny");
    say!(p, "that was heard after {ms} ms, without a word of ours");

    // Another run of the service, and an epoch with another grant.
    say!(p, "waits for another run of the tree");
    let by = By::ms(WAIT_MS);
    while orders.once(p, TAKEN) {
        assert!(!by.is_over(), "it is the same run");
        sleep_ms(200);
    }
    orders.serve(p, GIVEN);
    assert!(searcher.looks(p, BOB, BOOK, GIVEN));
    say!(p, "bob looks at the book, by the next run's tree: permit");
    // The decision point has a session with that run now, and hears of its
    // changes too.
    orders.serve(p, ENDED);
    let ms = is_heard(p, &mut searcher, BOB, ENDED);
    say!(p, "bob looks at the book no more: deny, after {ms} ms");
    say!(p, "all of it was as it should be");
    stay()
}

/// The realm's own record, and one of its keys for tokens, which this one
/// doesn't have (ADR 0084, rule 1: the tree's number, and the key).
const PATHS: [[u8; 33]; 2] = {
    let mut paths = [[0; 33]; 2];
    paths[0][1] = 1;
    paths[1][1] = 2;
    paths[1][2] = 1;
    paths
};

/// A manager's directories. The decision point's test build has the first 64
/// objects in its table, which are no role's.
const DIRECTORIES: [ObjectId; 2] = [object(200), object(201)];

/// What a manager asks besides its questions, and says of its directories. It
/// returns the eventcount.
fn keeps<'p>(p: &Process<'p, '_>, asker: &mut Asker<'p>) -> CSlot {
    if let Err(e) = asker.bind(p) {
        panic!("no session to follow: {e:?}");
    }
    assert_eq!(follows(p, asker, WHOLE), WHOLE);
    let Some(session) = &mut asker.session else {
        panic!("no session");
    };
    let options = CallOptions::new(until_ms(WAIT_MS).deadline());
    let unknown_ = Unknown::default;
    let wait_points = m::wait_points::Request {
        unknown_: unknown_(),
    };
    let points = match session.wait_points(&options, wait_points) {
        Ok(mut got) => got.caps.take(got.reply.changed),
        Err(e) => panic!("no eventcount: {:?}", e.outcome),
    };
    let points: CSlot = match points {
        Some(points) => points,
        None => panic!("no eventcount came"),
    };
    // It is there to read alone.
    let count = p.caller.kernel.count(points);
    assert!(count.is_some_and(|n| n > 0) && !p.caller.kernel.advance(points));

    let place = |parent: Option<ObjectId>| m::place::Request {
        directory: DIRECTORIES[0].octets(),
        kind: ITEM.into(),
        parent: parent.map(|id| id.octets()),
        unknown_: unknown_(),
    };
    let begin_again = m::begin_again::Request {
        unknown_: unknown_(),
    };
    let done = m::done::Request {
        unknown_: unknown_(),
    };
    assert!(session.begin_again(&options, begin_again).is_ok());
    if let Err(e) = session.place(&options, place(None)) {
        panic!("a new directory: {:?} {:?}", e.outcome, e.app());
    }
    assert!(
        session
            .place(&options, place(Some(DIRECTORIES[0])))
            .is_err()
    );
    assert!(session.done(&options, done).is_ok());
    // A new one is no move, and a move is one more to hear of.
    assert_eq!(p.caller.kernel.count(points), count);
    assert!(session.place(&options, place(Some(DIRECTORIES[1]))).is_ok());
    // The answer comes before the server's next step.
    let by = By::ms(HEARD_MS);
    while p.caller.kernel.count(points) == count {
        assert!(!by.is_over(), "nobody heard of the move");
        sleep_ms(10);
    }
    say!(p, "a manager places its directories, and a move is told");
    points
}

/// The newest epoch, with what became of [`PATHS`] since an earlier one.
fn follows<'p>(p: &Process<'p, '_>, asker: &mut Asker<'p>, since: u64) -> u64 {
    let Some(session) = &mut asker.session else {
        panic!("no session");
    };
    let options = CallOptions::new(until_ms(WAIT_MS).deadline());
    let unknown_ = Unknown::default;
    let newest = m::newest::Request {
        unknown_: unknown_(),
    };
    let epoch = match session.newest(&options, newest) {
        Ok(newest) => newest.epoch,
        Err(e) => panic!("no newest tree: {:?}", e.outcome),
    };
    let realm = m::realm::Request {
        unknown_: unknown_(),
    };
    match session.realm(&options, realm) {
        Ok(realm) => {
            assert_eq!((realm.epoch, realm.keys.len()), (epoch, 0));
            say!(p, "the realm at epoch {epoch}: {}", &*realm.domain);
        }
        Err(e) => panic!("no realm: {:?}", e.outcome),
    }
    let paths = PATHS.each_ref().map(|path| Array(Seq::from(&path[..])));
    let fates = m::fates::Request {
        since,
        paths: Seq::from(&paths[..]),
        unknown_: unknown_(),
    };
    match session.fates(&options, fates) {
        Ok(got) => {
            assert_eq!((got.epoch, got.rules), (epoch, false));
            assert!(got.fates.iter().eq([Fate::SAME, Fate::GONE]));
        }
        Err(e) => panic!("no fates: {:?}", e.outcome),
    }
    epoch
}

/// How long the decision point may take to hear by itself that the tree changed.
/// It looks five times a second, and would ask within 30 s without that.
const HEARD_MS: u64 = 10_000;

/// Asks whether somebody may look at the book until the answer is this epoch's,
/// a denial, and says how many milliseconds went by. **The question names no
/// epoch:** one that did would have the decision point look for it.
fn is_heard<'p, const BUF: usize>(
    p: &Process<'p, '_>,
    asker: &mut Asker<'p, BUF>,
    who: ObjectId,
    epoch: u64,
) -> u64 {
    assert!(!may_look(&who, &BOOK, epoch) && may_look(&who, &BOOK, epoch - 1));
    let (from, by) = (now(), By::ms(HEARD_MS));
    while asker.may(p, who, Thing(ITEM, BOOK), 0) {
        assert!(!by.is_over(), "nobody heard of epoch {epoch}");
        sleep_ms(50);
    }
    (now() - from) * 1_000 / p.caller.timing.counts(1_000_000_000)
}

/// How long one small question takes, there and back, for people to read. An
/// account that is full, or a tree that is read, can make a question wait: such
/// a one isn't counted.
fn round_trip<'p, const BUF: usize>(p: &Process<'p, '_>, asker: &mut Asker<'p, BUF>) {
    let us = |from: u64| (now() - from) * 1_000 / p.caller.timing.counts(1_000_000);
    let mut text = [0; 1_024];
    let question = one(&mut text, ANN, Thing(ITEM, BOOK), WHOLE);
    let (mut least, mut most, mut count) = (u64::MAX, 0, 0);
    for _ in 0..ROUNDS {
        let began = now();
        if asker.once(p, Method::One, question, |_| ()).is_ok() {
            let took = us(began);
            (least, most, count) = (least.min(took), most.max(took), count + 1);
        }
    }
    say!(
        p,
        "a small question, there and back: {least} to {most} us, of {count}"
    );
}
const ROUNDS: usize = 32;

/// As many questions as a batch has. The request and its answer are both longer
/// than a message of the kernel's.
fn batch<'p>(p: &Process<'p, '_>, asker: &mut Asker<'p, LONG>, text: &mut [u8]) {
    const WHAT: [ObjectId; 3] = [BOOK, BOX, SHELF];
    let things = WHAT.map(|what| Thing(ITEM, what));
    let what = |n: usize| n % WHAT.len();
    let questions: [(&str, &dyn Resource); BATCH] =
        core::array::from_fn(|n| (LOOK, &things[what(n)] as &dyn Resource));
    let semantic = Semantic::ExecuteAll;
    let about = context(WHOLE);
    let request = aspis_authzen::evaluations(text, Principal(BOB), &about, semantic, &questions);
    let request = match request {
        Ok(request) => request,
        Err(e) => panic!("no batch: {e}"),
    };
    let length = asker.until_answered(p, Method::Several, request, |answer| {
        let all = match aspis_authzen::decisions(answer, &about.asked(), BATCH, semantic) {
            Ok(all) => all,
            Err(e) => panic!("no decisions: {e:?}"),
        };
        let mut count = 0;
        for (n, decision) in all.enumerate() {
            let permit = matches!(decision, aspis_authzen::Decision::Permit(_));
            assert_eq!(permit, may_look(&BOB, &WHAT[what(n)], WHOLE), "{n}");
            count += 1;
        }
        assert_eq!(count, BATCH);
        answer.len()
    });
    assert!(request.len() > MAX_INLINE && length > MAX_INLINE);
    let asked = request.len();
    say!(
        p,
        "a batch of {BATCH}, {asked} octets and an answer of {length}"
    );
}

/// Who may look at the shelf, in pages.
fn everybody<'p>(p: &Process<'p, '_>, asker: &mut Asker<'p, LONG>, text: &mut [u8]) {
    let mut found = [false; MANY as usize];
    let mut token = [0; aspis_authzen::MAX_PAGE_TOKEN];
    let (mut length, mut pages) = (0, 0);
    loop {
        let page = core::str::from_utf8(&token[..length]).ok();
        let page = page.filter(|page| !page.is_empty());
        let shelf = Thing(ITEM, SHELF);
        let request = aspis_authzen::search_subject(text, &context(WHOLE), LOOK, &shelf, page);
        let request = match request {
            Ok(request) => request,
            Err(e) => panic!("no search: {e}"),
        };
        let next = asker.until_answered(p, Method::Subjects, request, |answer| {
            let page = match aspis_authzen::subjects(answer) {
                Ok(page) => page,
                Err(e) => panic!("no page: {e:?}"),
            };
            for Principal(id) in page.results.take(MAX_RESULTS) {
                let n = (0..MANY).position(|n| one_of_many(n) == id);
                let there = n.and_then(|n| found.get_mut(n));
                let was = there.map(|there| core::mem::replace(there, true));
                assert_eq!(was, Some(false), "{id}");
            }
            page.next.map(|next| {
                let mut n = 0;
                for (c, to) in next.chars().zip(&mut token) {
                    assert!(c.is_ascii(), "a page's token");
                    *to = c as u8;
                    n += 1;
                }
                n
            })
        });
        pages += 1;
        match next {
            Some(n) => length = n,
            None => break,
        }
    }
    assert!(found.iter().all(|there| *there), "somebody is missing");
    assert_eq!(pages, 2);
    say!(p, "a search in {pages} pages: all {MANY} of them");
}

/// What Ann may do to the book.
fn actions<'p>(p: &Process<'p, '_>, asker: &mut Asker<'p, LONG>, text: &mut [u8]) {
    let book = Thing(ITEM, BOOK);
    let request = aspis_authzen::search_action(text, Principal(ANN), &context(WHOLE), &book, None);
    let request = match request {
        Ok(request) => request,
        Err(e) => panic!("no search: {e}"),
    };
    asker.until_answered(p, Method::Actions, request, |answer| {
        let page = match aspis_authzen::actions(answer) {
            Ok(page) => page,
            Err(e) => panic!("no page: {e:?}"),
        };
        assert!(page.next.is_none());
        assert_eq!(page.results.clone().count(), 1);
        assert!(page.results.into_iter().all(|action| action.is(LOOK)));
    });
    // The first question again, on the same session.
    let mut text = [0; 1_024];
    let question = one(&mut text, ANN, book, WHOLE);
    assert!(asker.until_answered(p, Method::One, question, |answer| permits(answer, WHOLE)));
    say!(p, "what ann may do: look, and nothing else");
}
