// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One case at a time: what a bind needs, and what becomes of a session when
//! the authorization tree changes, time passes, or the policy decision point
//! is away.

mod common;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    authorize::{Authorizer as _, GoesOn},
    session::Object,
};
use aspis_enforce::{Away, Bounds, limits, principal};
use common::{
    ANN, Ask, BOB, CARL, Desk, EDITOR, FRIENDS, HZ, Mood, NEXT_TOKEN_KEY, SHELL, STAFF, Said,
    Thing, Town, directory, file, id, many, path, person,
};
use idl_rt::rpc::v1::types::SessionEnd;

const EXPIRED: GoesOn = GoesOn::Over(SessionEnd::EXPIRED);
const REVOKED: GoesOn = GoesOn::Over(SessionEnd::REVOKED);

/// File 1 is Bob's, and Ann may read it. File 2 is Ann's own.
fn town() -> Rc<RefCell<Town>> {
    let town = Town::new();
    {
        let mut t = town.borrow_mut();
        for (n, owner) in [(1, BOB), (2, ANN)] {
            let thing = Thing {
                owner: Some(person(owner)),
                parent: None,
            };
            t.things.insert(file(n), thing);
        }
        t.right(100, person(ANN), file(1), false);
    }
    town
}

fn desk() -> (Rc<RefCell<Town>>, Desk) {
    let town = town();
    let desk = Desk::new(&town);
    (town, desk)
}

/// The calls since the last time.
fn calls(town: &Rc<RefCell<Town>>) -> Vec<&'static str> {
    std::mem::take(&mut town.borrow_mut().calls)
}

/// A server can ask about whoever a session is for. The person and what their
/// token says come from the tokens, and one that a method made has the same.
#[test]
fn whom_a_session_is_for() {
    let (_, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let bearer = desk.guard.bearer(ann.id).unwrap();
    assert_eq!(bearer.subject, person(ANN));
    assert_eq!(bearer.issuer, "https://realm.test");
    let token = bearer.token.unwrap();
    assert_eq!(*token.person(), person(ANN));
    assert_eq!(token.scopes().as_str(), "org.example.file/1/*");
    let made = desk.issue(&ann, Object::Id(file(1).octets())).unwrap();
    assert_eq!(desk.guard.bearer(made.id).unwrap().subject, person(ANN));
    // A client below the bootstrap line shows no tokens.
    let below = Ask {
        grant: 4,
        ..Ask::new(ANN, file(1))
    };
    let below = desk.bind_with(&below, None).unwrap();
    assert!(desk.guard.bearer(below.id).is_none());
    // Once it is over nobody is known by it.
    desk.end(ann.id, SessionEnd::CLOSED);
    assert!(desk.guard.bearer(ann.id).is_none());
}

// ---- Binds -----------------------------------------------------------------

/// The first bind right after a start has everything to ask. The second has
/// only what concerns itself.
#[test]
fn a_bind_right_after_the_start() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let all = ["connect", "newest", "realm", "fates", "evaluations"];
    assert_eq!(calls(&town), all);
    // The access token has 600 seconds and a leeway of 5.
    assert_eq!(ann.ends, Some((1_000 + 605) * HZ));
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.bind(&Ask::new(ANN, file(2))).unwrap();
    assert_eq!(calls(&town), ["fates", "evaluations"]);
    let scopes = &town.borrow().scopes;
    assert!(scopes.iter().all(|s| s == &["org.example.file/1/*"]));
}

/// What isn't allowed is refused, and the words are the same as without
/// tokens: who may not know of an object hears that there is none.
#[test]
fn a_refusal_tells_nothing() {
    let (_, mut desk) = desk();
    let writes = Ask {
        groups: Some(&["write"]),
        ..Ask::new(ANN, file(1))
    };
    let refused = |e: &str| Err(e.to_string());
    // Carl may not see it, and there is no file 9.
    let none = refused("no_such_object");
    assert_eq!(desk.bind(&Ask::new(CARL, file(1))), none);
    assert_eq!(desk.bind(&Ask::new(CARL, file(9))), none);
    // Ann may, but not write it.
    assert_eq!(desk.bind(&writes), refused("bind_refused"));
    let all = Ask {
        groups: None,
        ..writes
    };
    assert_eq!(desk.bind(&all), refused("bind_refused"));
    // Bob may, since it is his.
    let bobs = Ask {
        person: Some(BOB),
        ..all
    };
    assert!(desk.bind(&bobs).is_ok());
    // The program alone may do nothing: there is no token to bound it.
    let alone = Ask {
        person: None,
        ..Ask::new(ANN, file(1))
    };
    assert_eq!(desk.bind(&alone), none);
}

/// Without credentials, only a client below the bootstrap line gets in, and
/// nobody is asked about it. What a grant names and allows still holds.
#[test]
fn a_grant_and_its_tokens() {
    let (town, mut desk) = desk();
    let ask = |grant| Ask {
        grant,
        ..Ask::new(ANN, file(1))
    };
    let refused = Err("bind_refused".to_string());
    for grant in [1, 2, 3, 5] {
        assert_eq!(desk.bind_with(&ask(grant), None), refused);
    }
    let below = desk.bind_with(&ask(4), None).unwrap();
    assert_eq!(below.ends, None);
    assert_eq!(desk.call(&below), GoesOn::Yes);
    let made = desk.issue(&below, Object::Local(3)).unwrap();
    assert_eq!(desk.call(&made), GoesOn::Yes);
    assert_eq!(calls(&town), [""; 0]);
    // Even there there is no file 9.
    let gone = Ask {
        object: file(9),
        ..ask(4)
    };
    assert_eq!(
        desk.bind_with(&gone, None),
        Err("no_such_object".to_string())
    );
    // Grant 3 is for reading file 1. Bob may write it, but not here.
    let bob = Ask {
        person: Some(BOB),
        ..ask(3)
    };
    assert!(desk.bind(&bob).is_ok());
    let writes = Ask {
        groups: Some(&["write"]),
        ..bob
    };
    assert_eq!(desk.bind(&writes), refused);
    let other = Ask {
        object: file(2),
        ..bob
    };
    assert_eq!(desk.bind(&other), Err("no_such_object".to_string()));
    // Another node's client doesn't get in with tokens yet.
    assert_eq!(desk.bind(&ask(5)), refused);
}

/// **Nobody takes the places of others by leaving sessions open.** One more
/// than one person may have ends the one that they used longest ago, whether a
/// bind or a method made it, and nobody else's.
#[test]
fn one_person_has_a_few_sessions() {
    let town = town();
    let bounds = Bounds {
        sessions: 8,
        sessions_of_one: 3,
        ..Bounds::DEFAULT
    };
    let mut desk = Desk::with(&town, bounds);
    let ask = Ask::new(ANN, file(1));
    let bob = desk.bind(&Ask::new(BOB, file(1))).unwrap();
    let mut anns: Vec<_> = (0..3).map(|_| desk.bind(&ask).unwrap()).collect();
    assert_eq!(desk.call(&anns[0]), GoesOn::Yes);
    // The first was used after the second was opened.
    anns.push(desk.bind(&ask).unwrap());
    desk.idle(1);
    let open = |desk: &Desk, all: &[_]| all.iter().map(|s| desk.is_open(s)).collect::<Vec<_>>();
    assert_eq!(open(&desk, &anns), [true, false, true, true]);
    anns.push(desk.issue(&anns[0], Object::Id(file(2).octets())).unwrap());
    desk.idle(1);
    assert_eq!(open(&desk, &anns), [true, false, false, true, true]);
    for _ in 0..20 {
        anns.push(desk.bind(&ask).unwrap());
        desk.idle(1);
    }
    assert!(desk.bind(&Ask::new(CARL, file(1))).is_err());
    assert_eq!(desk.call(&bob), GoesOn::Yes);
    assert_eq!(desk.guard.sizes()[0], 4);
    assert_eq!(desk.guard.counts().made_room, 22);
}

/// The manager hears whose request goes on, and of none that doesn't.
#[test]
fn a_manager_hears_who_uses_it() {
    let (town, mut desk) = desk();
    let used = || std::mem::take(&mut town.borrow_mut().used);
    let by = |person| Ask {
        person,
        ..Ask::new(ANN, file(1))
    };
    let ann = desk.bind(&by(Some(ANN))).unwrap();
    let bob = desk.bind(&by(Some(BOB))).unwrap();
    let below = Ask {
        grant: 4,
        ..by(None)
    };
    let below = desk.bind_with(&below, None).unwrap();
    // A bind isn't a request.
    assert_eq!(used(), []);
    for open in [&ann, &bob, &below, &ann] {
        assert_eq!(desk.call(open), GoesOn::Yes);
    }
    let who = [Some(ANN), Some(BOB), None, Some(ANN)];
    assert_eq!(used(), who.map(|n| n.map(person)));
    // A session that a method made is for the same person.
    let made = desk.issue(&bob, Object::Id(file(1).octets())).unwrap();
    assert_eq!(desk.call(&made), GoesOn::Yes);
    assert_eq!(used(), [Some(person(BOB))]);
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(ANN)), false));
    assert_eq!(desk.call(&ann), REVOKED);
    assert_eq!(used(), []);
}

/// The server gives the root server a session by itself, of something that then
/// nobody can bind, not even by tokens that the policies are content with.
#[test]
fn what_only_the_server_gives_out() {
    let (town, mut desk) = desk();
    let by_ann = Ask {
        meta: many(),
        ..Ask::new(ANN, file(1))
    };
    let below = Ask {
        grant: 4,
        person: None,
        ..by_ann
    };
    // Without the server's word it is a session like any other's.
    let given = desk.give(1, false);
    assert_eq!(desk.call(&given), GoesOn::Over(SessionEnd::UNKNOWN));
    assert!(desk.bind(&by_ann).is_ok());
    assert!(desk.bind_with(&below, None).is_ok());

    desk.guard.keep(1);
    let given = desk.give(1, false);
    town.borrow_mut().used.clear();
    assert_eq!(desk.call(&given), GoesOn::Yes);
    assert_eq!(town.borrow().used, [None]);
    let refused = Err("bind_refused".to_string());
    assert_eq!(desk.bind(&by_ann).map(drop), refused);
    assert_eq!(desk.bind_with(&below, None).map(drop), refused);
    // It holds for that place alone, and for this node alone.
    let other = desk.give(0, false);
    assert_eq!(desk.call(&other), GoesOn::Over(SessionEnd::UNKNOWN));
    let remote = desk.give(1, true);
    assert_eq!(desk.call(&remote), GoesOn::Over(SessionEnd::UNKNOWN));
}

/// Each thing that a proof is for, and the key that it is made with.
#[test]
fn a_proof_is_for_this_bind() {
    let (town, mut desk) = desk();
    let good = Ask::new(ANN, file(1));
    let bad = Err("token_rejected 2".to_string());
    // Whoever has the tokens and not the program's key.
    let stolen = Ask {
        proof_key: Some("server"),
        ..good
    };
    let groups = Ask {
        proof_groups: Some(Some(&["read", "write"])),
        ..good
    };
    let all = Ask {
        proof_groups: Some(None),
        ..good
    };
    let label = Ask {
        proof_label: Some("another"),
        ..good
    };
    let word = Ask {
        proof_word: Some([9; 16]),
        ..good
    };
    for ask in [stolen, groups, all, label, word] {
        assert_eq!(desk.bind(&ask), bad, "{ask:?}");
    }
    let object = Ask {
        proof_object: Some(file(2)),
        ..good
    };
    assert_eq!(desk.bind(&object), Err("token_rejected 3".to_string()));
    // A renewal's proof isn't a bind's, whatever its number is.
    for number in [0, 1] {
        let renewal = desk.texts(&good, Some(number));
        assert_eq!(desk.bind_with(&good, Some(&renewal)), bad);
    }
    // Nobody was asked about any of them.
    assert!(!calls(&town).contains(&"evaluations"));
    assert!(desk.bind(&good).is_ok());
}

/// A proof counts once, for a bind that fails too, and also when nobody could
/// be asked.
#[test]
fn a_proof_counts_once() {
    let (town, mut desk) = desk();
    let bad = Err("token_rejected 2".to_string());
    let good = Ask::new(ANN, file(1));
    let texts = desk.texts(&good, None);
    assert!(desk.bind_with(&good, Some(&texts)).is_ok());
    assert_eq!(desk.bind_with(&good, Some(&texts)), bad);
    let carl = Ask::new(CARL, file(1));
    let texts = desk.texts(&carl, None);
    let none = Err("no_such_object".to_string());
    assert_eq!(desk.bind_with(&carl, Some(&texts)), none);
    assert_eq!(desk.bind_with(&carl, Some(&texts)), bad);
    town.borrow_mut().mood = Mood::Says(Away::Overloaded(SECOND));
    let texts = desk.texts(&good, None);
    let later = Err("overloaded".to_string());
    assert_eq!(desk.bind_with(&good, Some(&texts)), later);
    town.borrow_mut().mood = Mood::Well;
    // It is still told to wait, and its proof isn't looked at.
    let other = desk.texts(&good, None);
    assert_eq!(desk.bind_with(&good, Some(&other)), later);
    desk.idle(2);
    assert_eq!(desk.bind_with(&good, Some(&texts)), bad);
    assert!(desk.bind_with(&good, Some(&other)).is_ok());
}
const SECOND: u64 = limits::SECOND;

/// After the date stepped back far, new proofs would be taken for forgotten
/// ones. The manager begins anew with another word.
#[test]
fn a_date_that_steps_back() {
    let (town, mut desk) = desk();
    let good = Ask::new(ANN, file(1));
    desk.idle(300);
    let old = desk.texts(&good, None);
    desk.bind_with(&good, Some(&old)).unwrap();
    // It is forgotten.
    desk.idle(200);
    desk.bind(&good).unwrap();
    assert_eq!(desk.guard.counts().words, 0);
    town.borrow_mut().shift -= 200;
    let bad = Err("token_rejected 2".to_string());
    // The old one would hold by its dates.
    assert_eq!(desk.bind_with(&good, Some(&old)), bad);
    assert_eq!(desk.guard.counts().words, 1);
    assert_eq!(desk.bind_with(&good, Some(&old)), bad);
    assert!(desk.bind(&good).is_ok());
    assert_eq!(desk.guard.counts().words, 1);
    // Without a date nobody gets in.
    town.borrow_mut().has_date = false;
    assert_eq!(desk.bind(&good), Err("token_rejected 5".to_string()));
}

/// With another word no old proof is remembered, and none takes a place.
#[test]
fn another_word_makes_room_for_proofs() {
    let town = town();
    let bounds = Bounds {
        proofs_of_one: 2,
        proofs_kept: 0,
        ..Bounds::DEFAULT
    };
    let mut desk = Desk::with(&town, bounds);
    let ask = Ask::new(ANN, file(1));
    desk.bind(&ask).unwrap();
    desk.idle(200);
    let fill = |desk: &mut Desk| {
        for _ in 0..2 {
            desk.bind(&ask).unwrap();
        }
        assert_eq!(desk.bind(&ask).unwrap_err(), "resource_limit");
    };
    fill(&mut desk);
    assert_eq!(desk.guard.counts().words, 0);
    town.borrow_mut().shift -= 200;
    // This proof was made with the old word.
    assert_eq!(desk.bind(&ask).unwrap_err(), "token_rejected 2");
    assert_eq!(desk.guard.counts().words, 1);
    fill(&mut desk);
}

/// The realm's token keys. A token whose key is gone is worth nothing, and a
/// session that came of it ends.
#[test]
fn a_token_key_goes() {
    let (town, mut desk) = desk();
    let old = Ask::new(ANN, file(1));
    let new = Ask {
        token_key: NEXT_TOKEN_KEY,
        ..old
    };
    let unknown = Err("token_rejected 4".to_string());
    assert_eq!(desk.bind(&new), unknown);
    town.borrow_mut()
        .tree(|t| t.keys = vec![common::TOKEN_KEY, NEXT_TOKEN_KEY]);
    let first = desk.bind(&old).unwrap();
    let second = desk.bind(&new).unwrap();
    town.borrow_mut().tree(|t| t.keys = vec![NEXT_TOKEN_KEY]);
    assert_eq!(desk.call(&first), REVOKED);
    assert_eq!(desk.call(&second), GoesOn::Yes);
    assert_eq!(desk.bind(&old), unknown);
    town.borrow_mut().tree(|t| t.keys = vec![]);
    assert_eq!(desk.call(&second), REVOKED);
    assert_eq!(desk.bind(&new), unknown);
    assert_eq!(desk.guard.counts().unsigned, 2);
}

/// A program that was revoked gets nothing, whoever uses it.
#[test]
fn a_program_goes() {
    let (town, mut desk) = desk();
    let shell = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let with_editor = Ask {
        program: EDITOR,
        ..Ask::new(ANN, file(1))
    };
    let editor = desk.bind(&with_editor).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(SHELL)), false));
    assert_eq!(desk.call(&shell), REVOKED);
    assert_eq!(desk.call(&editor), GoesOn::Yes);
    let refused = "bind_refused";
    let ann = Ask::new(ANN, file(1));
    assert_eq!(desk.bind(&ann).unwrap_err(), refused);
    assert_eq!(desk.renew(&ann, &editor).unwrap_err(), refused);
    assert!(desk.bind(&with_editor).is_ok());
}

/// The same without a revocation: the program's record is gone from the tree.
/// The policy decision point is asked about the person alone, so it can't say
/// no. A record that only changed is no reason to end anything.
#[test]
fn a_programs_record_is_gone() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let shell = desk.bind(&ask).unwrap();
    let renewed = desk.bind(&ask).unwrap();
    let with_editor = Ask {
        program: EDITOR,
        ..ask
    };
    let editor = desk.bind(&with_editor).unwrap();
    town.borrow_mut().tree(|t| t.put(principal(&person(SHELL))));
    assert_eq!(desk.call(&shell), GoesOn::Yes);
    town.borrow_mut()
        .tree(|t| t.remove(principal(&person(SHELL))));
    assert_eq!(desk.bind(&ask).unwrap_err(), "bind_refused");
    let ended = Err("session_ended 2".to_string());
    assert_eq!(desk.renew(&ask, &renewed), ended);
    assert_eq!(desk.call(&shell), REVOKED);
    assert_eq!(desk.call(&editor), GoesOn::Yes);
    // A person's record that is gone is for the policy decision point.
    town.borrow_mut()
        .tree(|t| t.remove(principal(&person(ANN))));
    assert_eq!(desk.call(&editor), REVOKED);
    let counts = desk.guard.counts();
    assert_eq!((counts.revoked, counts.denied), (2, 1));
}

/// Every bound refuses, and nothing that is there is lost.
#[test]
fn what_does_not_fit_is_refused() {
    let full = Err("resource_limit".to_string());
    let ask = Ask::new(ANN, file(1));
    let try_with = |bounds: Bounds, most: usize| {
        let town = town();
        let mut desk = Desk::with(&town, bounds);
        let all: Vec<_> = (0..most).map(|_| desk.bind(&ask).unwrap()).collect();
        assert_eq!(desk.bind(&ask), full, "{bounds:?}");
        for session in &all {
            assert_eq!(desk.call(session), GoesOn::Yes);
        }
        (town, desk, all)
    };
    let default = Bounds::DEFAULT;
    let (_, mut desk, all) = try_with(
        Bounds {
            sessions: 3,
            ..default
        },
        3,
    );
    desk.close(&all[1]);
    assert!(desk.bind(&ask).is_ok());
    // Ann, the shell, Bob, the policy and the right are five paths.
    let (_, mut desk, all) = try_with(
        Bounds {
            tags: 12,
            ..default
        },
        2,
    );
    assert_eq!(desk.guard.sizes()[1..3], [5, 10]);
    desk.close(&all[0]);
    desk.close(&all[1]);
    assert_eq!(desk.guard.sizes(), [0, 0, 0, 3]);
    // Their proofs are used all the same.
    let one_grant = Bounds {
        proofs_of_one: 2,
        proofs_kept: 0,
        ..default
    };
    let (_, mut desk, _) = try_with(one_grant, 2);
    let other = Ask {
        program: EDITOR,
        ..ask
    };
    // Another program makes no difference. Another grant does.
    assert_eq!(desk.bind(&other), full);
    let other = Ask { grant: 2, ..other };
    assert!(desk.bind(&other).is_ok());
    let all = Bounds {
        proofs: 2,
        proofs_kept: 0,
        ..default
    };
    let (_, mut desk, _) = try_with(all, 2);
    assert_eq!(desk.bind(&other), full);
    desk.idle(130);
    assert!(desk.bind(&other).is_ok());
    // Room for no path beyond these.
    let bounds = Bounds {
        paths: 5,
        ..default
    };
    let mut desk = Desk::with(&town(), bounds);
    desk.bind(&ask).unwrap();
    assert_eq!(desk.bind(&other), full);
    // Without a memory of tokens, each is checked anew.
    let bounds = Bounds {
        access_tokens: 0,
        workload_tokens: 1,
        ..default
    };
    let mut desk = Desk::with(&town(), bounds);
    for ask in [&ask, &other, &ask] {
        desk.bind(ask).unwrap();
    }
}

/// A session that is asked about again, or renewed, needs no more room than it
/// has already, however full the table is.
#[test]
fn a_yes_in_a_full_table() {
    let ask = Ask::new(ANN, file(1));
    let default = Bounds::DEFAULT;
    let few_tags = Bounds {
        tags: 10,
        ..default
    };
    let few_paths = Bounds {
        paths: 5,
        ..default
    };
    for bounds in [few_tags, few_paths] {
        let town = town();
        let mut desk = Desk::with(&town, bounds);
        let both = [(); 2].map(|()| desk.bind(&ask).unwrap());
        for _ in 0..3 {
            assert_eq!(desk.guard.sizes()[1..3], [5, 10]);
            town.borrow_mut().tree(|t| t.rules = t.epoch);
            for session in &both {
                assert_eq!(desk.call(session), GoesOn::Yes, "{bounds:?}");
            }
            desk.renew(&ask, &both[0]).unwrap();
        }
        assert_eq!(desk.guard.counts().kept, 6);
        desk.close(&both[1]);
        // The file gets another owner, whose path takes the place of the old
        // one's.
        {
            let mut t = town.borrow_mut();
            t.things.get_mut(&file(1)).unwrap().owner = Some(person(CARL));
            t.changed.push_back(file(1));
        }
        assert_eq!(desk.call(&both[0]), GoesOn::Yes);
        assert_eq!(desk.guard.sizes()[1..3], [5, 5]);
    }
}

/// If a yes rests on more than there is room for, the manager can't follow what
/// becomes of it. So that session ends, and no other one.
#[test]
fn a_yes_that_does_not_fit() {
    let town = town();
    let bounds = Bounds {
        tags: 10,
        ..Bounds::DEFAULT
    };
    let mut desk = Desk::with(&town, bounds);
    let ask = Ask::new(ANN, file(1));
    let both = [(); 2].map(|()| desk.bind(&ask).unwrap());
    // Another right is one path more for each.
    town.borrow_mut().tree(|t| {
        t.right(101, person(ANN), file(1), false);
        t.put(path(100));
    });
    assert_eq!(desk.renew(&ask, &both[0]).unwrap_err(), "resource_limit");
    assert_eq!(desk.call(&both[0]), REVOKED);
    assert_eq!(desk.call(&both[1]), GoesOn::Yes);
    let counts = desk.guard.counts();
    assert_eq!((counts.no_room, counts.denied, counts.kept), (1, 0, 1));

    // The same with room for five different paths. Another owner is one more
    // as long as the other session still rests on the old one's.
    let few = Bounds {
        paths: 5,
        ..Bounds::DEFAULT
    };
    let town = self::town();
    let mut desk = Desk::with(&town, few);
    let both = [(); 2].map(|()| desk.bind(&ask).unwrap());
    {
        let mut t = town.borrow_mut();
        t.things.get_mut(&file(1)).unwrap().owner = Some(person(CARL));
        t.changed.push_back(file(1));
    }
    assert_eq!(desk.call(&both[0]), REVOKED);
    assert_eq!(desk.call(&both[1]), GoesOn::Yes);
    assert_eq!(desk.guard.sizes()[1..3], [5, 5]);
    // The four paths that stay are no room for a sixth.
    town.borrow_mut().tree(|t| {
        t.right(102, person(ANN), file(1), false);
        t.put(path(100));
    });
    assert_eq!(desk.call(&both[1]), REVOKED);
    assert_eq!(desk.guard.counts().no_room, 2);
    assert_eq!(desk.guard.sizes()[..3], [0; 3]);
}

/// How many proofs somebody may use up goes by the bind grant, since a program
/// can have as many keys as it has instances. And nobody can fill the memory for
/// all others: each grant has a few places of its own.
#[test]
fn a_full_memory_of_proofs() {
    let full = Err("resource_limit".to_string());
    let bounds = Bounds {
        proofs: 6,
        proofs_of_one: 4,
        proofs_kept: 2,
        ..Bounds::DEFAULT
    };
    let town = town();
    let mut desk = Desk::with(&town, bounds);
    // Bob has a session through grant 2.
    let bobs = Ask {
        grant: 2,
        program: EDITOR,
        ..Ask::new(BOB, file(1))
    };
    let bob = desk.bind(&bobs).unwrap();
    // One program with four keys, and no file 9. Two places of its own, and
    // two of those for all.
    let keys = ["workload", "peer", "node", "genesis"];
    let nothing = |desk: &mut Desk, grant, n: usize| {
        desk.bind(&Ask {
            grant,
            key: Some(keys[n % 4]),
            ..Ask::new(ANN, file(9))
        })
    };
    let none = Err("no_such_object".to_string());
    for n in 0..4 {
        assert_eq!(nothing(&mut desk, 1, n), none);
    }
    for n in 4..8 {
        assert_eq!(nothing(&mut desk, 1, n), full);
    }
    assert_eq!(desk.guard.sizes(), [1, 3, 3, 5]);
    // A second grant takes the rest: two of its own, and four for all.
    let mut wide = Desk::with(
        &town,
        Bounds {
            proofs: 2,
            proofs_of_one: 9,
            ..bounds
        },
    );
    let bob_too = wide.bind(&bobs).unwrap();
    let filled = (0..9).filter(|n| nothing(&mut wide, 1, *n) == none).count();
    assert_eq!(filled, 4);
    // Bob still has one place, for a bind or a renewal, and then none.
    let ends = wide.renew(&bobs, &bob_too).unwrap();
    assert!(ends > 0);
    assert_eq!(wide.renew(&bobs, &bob_too).unwrap_err(), "resource_limit");
    assert_eq!(wide.call(&bob_too), GoesOn::Yes);
    // What ended makes room again.
    wide.idle(130);
    wide.renew(&bobs, &bob_too).unwrap();
    assert_eq!(nothing(&mut wide, 1, 0), none);
    assert_eq!(desk.call(&bob), GoesOn::Yes);
}

/// An interface with 128 methods takes three calls, and more if the answer to
/// so many is too much for the policy decision point. A no in the first batch
/// takes as many as a yes.
#[test]
fn a_question_in_batches() {
    let (town, mut desk) = desk();
    let ask = Ask {
        meta: many(),
        ..Ask::new(ANN, file(1))
    };
    desk.bind(&ask).unwrap();
    let batches = |town| calls(town).iter().filter(|c| **c == "evaluations").count();
    assert_eq!(batches(&town), 3);
    let carl = Ask {
        person: Some(CARL),
        ..ask
    };
    desk.bind(&carl).unwrap_err();
    assert_eq!(batches(&town), 3);
    town.borrow_mut().batch = 20;
    desk.bind(&ask).unwrap();
    // Two that were too large, then 16 at a time.
    assert_eq!(batches(&town), 2 + 129usize.div_ceil(16));
    town.borrow_mut().batch = 0;
    let refused = Err("bind_refused".to_string());
    assert_eq!(desk.bind(&ask), refused);
    town.borrow_mut().batch = 64;
    town.borrow_mut().garbles = true;
    assert_eq!(desk.bind(&ask), refused);
}

/// An object with so much about it that each question takes a call of its own.
/// A bind makes as many as its time allows, not fewer.
#[test]
fn a_question_with_a_call_for_each_method() {
    let (town, mut desk) = desk();
    let ask = Ask {
        meta: many(),
        ..Ask::new(ANN, file(1))
    };
    town.borrow_mut().batch = 1;
    let ann = desk.bind(&ask).unwrap();
    let batches = |town| calls(town).iter().filter(|c| **c == "evaluations").count();
    // 64 at once, 32, and so on down to 2, and then one at a time.
    assert_eq!(batches(&town), 6 + 131);
    town.borrow_mut().tree(|t| t.put(path(100)));
    let mut goes_on = desk.call(&ann);
    for _ in 0..4 {
        if goes_on != GoesOn::Yes {
            goes_on = desk.call(&ann);
        }
    }
    assert_eq!(goes_on, GoesOn::Yes);
    // When the time is over, it is over.
    town.borrow_mut().slow = HZ / 10;
    let began = town.borrow().now;
    assert_eq!(desk.bind(&ask).unwrap_err(), "overloaded");
    assert!(town.borrow().now - began <= 11 * HZ);
}

/// The batches of one question may be answered differently. The session has the
/// earliest end, rests on the oldest tree, and the first no is what is told.
#[test]
fn batches_that_differ() {
    let (town, mut desk) = desk();
    let ask = Ask {
        meta: many(),
        ..Ask::new(ANN, file(1))
    };
    let says = |all: [Said; 3]| town.borrow_mut().says = all.into();
    let date = town.borrow().seconds();
    says([300, 100, 200].map(|after| Said {
        expires: Some(date + after),
        ..Said::default()
    }));
    let ann = desk.bind(&ask).unwrap();
    desk.idle(99);
    calls(&town);
    desk.idle(1);
    let batches = |town| calls(town).iter().filter(|c| **c == "evaluations").count();
    assert_eq!(batches(&town), 3);
    assert_eq!(desk.call(&ann), GoesOn::Yes);

    // Ann's right changes when the first batch was answered already.
    let changes = Some(town.borrow().rights[0].path);
    let none = Said::default();
    let second = Said { changes, ..none };
    says([none, second, none]);
    let ann = desk.bind(&ask).unwrap();
    assert_eq!(batches(&town), 3);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    // The first session is asked about because of that too.
    assert_eq!(batches(&town), 3);

    // She may not know of it, and may not write either.
    let no = |denies| Said {
        denies: Some(denies),
        ..none
    };
    says([no(0), no(3), none]);
    assert_eq!(desk.bind(&ask).unwrap_err(), "no_such_object");
    says([no(1), no(3), none]);
    assert_eq!(desk.bind(&ask).unwrap_err(), "bind_refused");
}

/// A yes from an older tree than the manager knows is none, and neither is one
/// about another object.
#[test]
fn a_yes_that_does_not_count() {
    let (town, mut desk) = desk();
    let ann = Ask::new(ANN, file(1));
    town.borrow_mut().says.push_back(Said {
        epoch: Some(4),
        ..Said::default()
    });
    assert_eq!(desk.bind(&ann).unwrap_err(), "overloaded");
    desk.idle(1);
    town.borrow_mut().now += HZ;
    assert!(desk.bind(&ann).is_ok());
    // The manager shows Bob's file as another one, which Ann may read.
    town.borrow_mut().shows = Some(file(1));
    town.borrow_mut().things.insert(file(9), Thing::default());
    let other = Ask::new(ANN, file(9));
    assert_eq!(desk.bind(&other).unwrap_err(), "no_such_object");
}

/// A method makes a session on one that is over already, before the server was
/// told of that. Nothing else would end the new one when the key that signed
/// the tokens is gone, since the policy decision point knows nothing of tokens.
#[test]
fn a_session_on_one_that_is_over() {
    let revoke = |t: &mut Town| t.tree(|t| t.revoke(principal(&person(ANN)), false));
    let forget = |t: &mut Town| {
        t.keys = vec![NEXT_TOKEN_KEY];
        t.tree(|_| {});
    };
    session_on_one_that_is_over(revoke);
    session_on_one_that_is_over(forget);
}

fn session_on_one_that_is_over(change: impl Fn(&mut Town)) {
    let (town, mut desk) = desk();
    let all = [(); 2].map(|()| desk.bind(&Ask::new(ANN, file(1))).unwrap());
    change(&mut town.borrow_mut());
    let mut told = None;
    while told.is_none() {
        let now = town.borrow().now;
        told = desk.guard.tend(now);
    }
    let (first, _) = told.unwrap();
    let other = all.iter().find(|s| s.id != first).unwrap();
    let made = desk.issue(other, Object::Id(file(1).octets())).unwrap();
    assert_eq!(desk.call(&made), REVOKED);
}

// ---- The tree --------------------------------------------------------------

/// Bob is removed. Ann may still read his file, so her session stays: he is
/// only named in an attribute. It stays with the next trees too.
#[test]
fn an_owner_is_removed() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let bob = desk.bind(&Ask::new(BOB, file(1))).unwrap();
    calls(&town);
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(BOB)), false));
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    // Asked about once, about her alone.
    assert_eq!(calls(&town), ["newest", "realm", "fates", "evaluations"]);
    assert_eq!(desk.call(&bob), REVOKED);
    for _ in 0..3 {
        town.borrow_mut().tree(|_| {});
        assert_eq!(desk.call(&ann), GoesOn::Yes);
    }
    let counts = desk.guard.counts();
    assert_eq!((counts.kept, counts.revoked, counts.denied), (1, 1, 0));
    assert_eq!(
        desk.bind(&Ask::new(BOB, file(1))),
        Err("no_such_object".to_string())
    );
}

/// The same in a realm whose policy wants a file to have an owner.
#[test]
fn an_owner_is_removed_who_was_needed() {
    let (town, mut desk) = desk();
    town.borrow_mut().wants_owner = true;
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let own = desk.bind(&Ask::new(ANN, file(2))).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(BOB)), false));
    assert_eq!(desk.call(&ann), REVOKED);
    assert_eq!(desk.call(&own), GoesOn::Yes);
    assert_eq!(desk.guard.counts().denied, 1);
}

/// Bob is suspended. That changes his record and leaves no marker, so both
/// sessions on his file are asked about, and do nothing until the answer. Then
/// Ann's goes on, also where a file has to have an owner, and Bob's own ends.
/// The end of the suspension doesn't bring it back: he binds again.
#[test]
fn an_owner_is_suspended() {
    for wants_owner in [false, true] {
        let (town, mut desk) = desk();
        town.borrow_mut().wants_owner = wants_owner;
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        let bob = desk.bind(&Ask::new(BOB, file(1))).unwrap();
        {
            let mut t = town.borrow_mut();
            t.undecided = Some(Away::Overloaded(SECOND / 2));
            t.tree(|t| t.suspend(BOB, true));
        }
        for session in [&bob, &ann] {
            assert!(matches!(desk.call(session), GoesOn::NotNow(_)));
        }
        desk.idle(5);
        assert!(desk.is_open(&bob) && desk.is_open(&ann));
        town.borrow_mut().undecided = None;
        desk.idle(2);
        assert_eq!(desk.why(&bob), Some(SessionEnd::REVOKED));
        assert_eq!(desk.call(&ann), GoesOn::Yes);
        let counts = desk.guard.counts();
        assert_eq!((counts.kept, counts.revoked, counts.denied), (1, 0, 1));
        assert_eq!(
            desk.bind(&Ask::new(BOB, file(1))),
            Err("no_such_object".to_string())
        );
        // Who comes only now gets in too, and the next tree asks nobody.
        let late = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        town.borrow_mut().tree(|_| {});
        for session in [&ann, &late] {
            assert_eq!(desk.call(session), GoesOn::Yes);
        }
        assert_eq!(desk.guard.counts().kept, 1);

        town.borrow_mut().tree(|t| t.suspend(BOB, false));
        for session in [&ann, &late] {
            assert_eq!(desk.call(session), GoesOn::Yes);
        }
        assert_eq!(desk.guard.counts().kept, 3);
        assert_eq!(desk.call(&bob), REVOKED);
        let bob = desk.bind(&Ask::new(BOB, file(1))).unwrap();
        assert_eq!(desk.call(&bob), GoesOn::Yes);
    }
}

/// Bob's whole branch is revoked. Nobody can say what else that meant, so
/// Ann's session ends, and she may bind anew.
#[test]
fn a_branch_goes() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(BOB)), true));
    assert_eq!(desk.call(&ann), REVOKED);
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    // What was revoked before a permit isn't newly revoked after it.
    town.borrow_mut().tree(|_| {});
    assert_eq!(desk.call(&ann), GoesOn::Yes);
}

/// Ann owns a file and is revoked: the attribute that names her saves nobody,
/// least of all herself.
#[test]
fn an_owner_loses_her_own() {
    let (town, mut desk) = desk();
    let own = desk.bind(&Ask::new(ANN, file(2))).unwrap();
    // Bob is gone in the same tree.
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut().tree(|t| {
        t.revoke(principal(&person(ANN)), false);
        t.revoke(principal(&person(BOB)), false);
    });
    assert_eq!(desk.call(&own), REVOKED);
    assert_eq!(desk.call(&ann), REVOKED);
    assert!(!calls(&town)[5..].contains(&"evaluations") || desk.guard.counts().kept == 0);
}

/// The node is a principal too. If it goes, an attribute that names it is no
/// excuse.
#[test]
fn the_node_goes() {
    let (town, mut desk) = desk();
    let node = person(common::THIS_NODE);
    town.borrow_mut().things.get_mut(&file(1)).unwrap().owner = Some(node);
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&node), false));
    assert_eq!(desk.call(&ann), REVOKED);
}

/// Ann has her right through two groups. Leaving one is a change, after which
/// she still has it through the other. If her membership was revoked, that is
/// a path of the session's, and no attribute named it, so it ends.
#[test]
fn somebody_leaves_one_of_two_groups() {
    for revoked in [false, true] {
        let (town, mut desk) = desk();
        {
            let mut t = town.borrow_mut();
            t.things.insert(file(3), Thing::default());
            for (n, group) in [(1, STAFF), (2, FRIENDS)] {
                let group_id = id(aspis_object_id::Class::PRINCIPAL, group);
                t.right(200 + n, group_id, file(3), false);
                t.member(210 + n, group, ANN);
            }
        }
        let ann = desk.bind(&Ask::new(ANN, file(3))).unwrap();
        let leave = |t: &mut Town, n| match revoked {
            true => t.revoke(path(n), false),
            false => t.remove(path(n)),
        };
        town.borrow_mut().tree(|t| leave(t, 211));
        let ann = if revoked {
            assert_eq!(desk.call(&ann), REVOKED);
            desk.bind(&Ask::new(ANN, file(3))).unwrap()
        } else {
            assert_eq!(desk.call(&ann), GoesOn::Yes);
            ann
        };
        town.borrow_mut().tree(|t| leave(t, 212));
        assert_eq!(desk.call(&ann), REVOKED);
        let none = Err("no_such_object".to_string());
        assert_eq!(desk.bind(&Ask::new(ANN, file(3))), none);
    }
}

/// A new policy can take a right away, though no path of the session changed.
#[test]
fn a_policy_changes() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(BOB)), false));
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    town.borrow_mut().tree(|t| {
        t.rules = t.epoch;
        t.wants_owner = true;
    });
    assert_eq!(desk.call(&ann), REVOKED);
}

/// The server changes a file itself: it gets another owner.
#[test]
fn an_attribute_changes() {
    let (town, mut desk) = desk();
    let bob = desk.bind(&Ask::new(BOB, file(1))).unwrap();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let own = desk.bind(&Ask::new(ANN, file(2))).unwrap();
    calls(&town);
    {
        let mut t = town.borrow_mut();
        t.things.get_mut(&file(1)).unwrap().owner = Some(person(CARL));
        t.changed.push_back(file(1));
    }
    assert_eq!(desk.call(&own), GoesOn::Yes);
    assert_eq!(calls(&town), [""; 0]);
    assert_eq!(desk.call(&bob), REVOKED);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    assert!(desk.bind(&Ask::new(CARL, file(1))).is_ok());
    // It is gone.
    {
        let mut t = town.borrow_mut();
        t.things.remove(&file(1));
        t.changed.push_back(file(1));
    }
    assert_eq!(desk.call(&ann), REVOKED);
}

/// A right on a directory holds for what is below it, wherever the directory
/// is moved to, and not before the policy decision point knows where it is.
#[test]
fn a_directory_moves() {
    let (town, mut desk) = desk();
    {
        let mut t = town.borrow_mut();
        t.right(300, person(CARL), directory(1), false);
        let thing = Thing {
            owner: None,
            parent: Some(directory(2)),
        };
        t.things.insert(file(4), thing);
    }
    let none = Err("no_such_object".to_string());
    let carl = Ask::new(CARL, file(4));
    assert_eq!(desk.bind(&carl), none);
    {
        let mut t = town.borrow_mut();
        t.place(directory(1), None);
        t.place(directory(3), None);
        t.place(directory(2), Some(directory(1)));
    }
    let session = desk.bind(&carl).unwrap();
    let other = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    calls(&town);
    // Directory 2 is moved out from under directory 1.
    town.borrow_mut().place(directory(2), Some(directory(3)));
    assert_eq!(desk.call(&other), GoesOn::Yes);
    // No tree, so nothing about paths. And nobody was asked about file 1,
    // which is in nothing.
    assert_eq!(calls(&town), ["newest"]);
    assert_eq!(desk.call(&session), REVOKED);
    assert_eq!(desk.bind(&carl), none);
    town.borrow_mut().place(directory(3), Some(directory(1)));
    let session = desk.bind(&carl).unwrap();
    town.borrow_mut().place(directory(1), Some(directory(5)));
    assert_eq!(desk.call(&session), REVOKED);
}

/// After a fork the newest tree may have the same epoch or a lower one. What
/// was known of the old one says nothing.
#[test]
fn another_tree_with_a_lower_epoch() {
    for back in [0, 3] {
        let (town, mut desk) = desk();
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        let carl = Ask::new(CARL, file(2));
        town.borrow_mut()
            .tree(|t| t.right(400, person(CARL), file(2), false));
        let carl = desk.bind(&carl).unwrap();
        {
            // The fork never had Carl's right.
            let mut t = town.borrow_mut();
            t.epoch -= back;
            t.root = [99; 32];
            t.records.remove(&path(400));
            t.remembers = u64::MAX;
            t.count += 1;
        }
        assert_eq!(desk.call(&ann), GoesOn::Yes);
        assert_eq!(desk.call(&carl), REVOKED);
    }
}

// ---- Time ------------------------------------------------------------------

/// Nobody confirms the tree any more. A dead policy decision point lets
/// nobody in, and the sessions go on until 600 seconds after the last word,
/// though their tokens hold.
#[test]
fn a_dead_policy_decision_point() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let ann = desk.bind(&ask).unwrap();
    town.borrow_mut().confirms = false;
    desk.idle(300);
    assert_eq!(desk.renew(&ask, &ann), Ok((1_000 + 905) * HZ));
    town.borrow_mut().mood = Mood::Dead;
    let later = Err("overloaded".to_string());
    for _ in 0..29 {
        desk.idle(10);
        assert_eq!(desk.call(&ann), GoesOn::Yes);
        assert_eq!(desk.bind(&ask), later);
    }
    desk.idle(9);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.idle(1);
    assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
    town.borrow_mut().mood = Mood::Well;
    desk.idle(5);
    // The tree itself is too old, until somebody confirms it.
    let stale = Err("tree_too_stale".to_string());
    assert_eq!(desk.bind(&ask), stale);
    town.borrow_mut().confirms = true;
    desk.idle(2);
    assert!(desk.bind(&ask).is_ok());
}

/// A call to a policy decision point that has ended waits for its next run. The
/// manager serves nobody meanwhile, so it doesn't call all the time: whoever
/// binds hears that at once, and an open session can be used.
#[test]
fn a_dead_policy_decision_point_takes_a_fifth_of_the_time() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let ann = desk.bind(&ask).unwrap();
    {
        let mut town = town.borrow_mut();
        (town.mood, town.slow) = (Mood::Dead, HZ);
        town.link = None;
    }
    let began = town.borrow().now;
    let before = calls(&town).len();
    desk.idle(100);
    let tried = (calls(&town).len() - before) as u64;
    let took = town.borrow().now - began;
    assert!((15..=20).contains(&tried), "{tried} calls in {took}");
    // One call may be made for it, and then none for four seconds.
    let _ = desk.bind(&ask);
    let now = town.borrow().now;
    for _ in 0..10 {
        assert_eq!(desk.bind(&ask), Err("overloaded".to_string()));
        assert_eq!(desk.call(&ann), GoesOn::Yes);
    }
    assert_eq!(town.borrow().now, now);
    town.borrow_mut().mood = Mood::Well;
    town.borrow_mut().slow = 0;
    desk.idle(5);
    assert!(desk.bind(&ask).is_ok());
}

/// The same if it hangs, and each call takes as long as a call may.
#[test]
fn a_policy_decision_point_that_hangs_takes_a_fifth_too() {
    for ends_its_session in [false, true] {
        let (town, mut desk) = desk();
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        let call = limits::CALL / SECOND * HZ;
        {
            let mut t = town.borrow_mut();
            (t.mood, t.slow) = (Mood::Says(Away::Gone), call);
            if ends_its_session {
                (t.mood, t.link) = (Mood::Dead, None);
            }
        }
        let began = town.borrow().now;
        calls(&town);
        desk.idle(500);
        let waited = calls(&town).len() as u64 * call;
        let took = town.borrow().now - began;
        assert!(waited > 0 && waited * 9 / 2 <= took, "{waited} of {took}");
        assert_eq!(desk.call(&ann), GoesOn::Yes);
        // It is asked again not long after it is well.
        let mut t = town.borrow_mut();
        (t.mood, t.slow) = (Mood::Well, 0);
        drop(t);
        desk.idle(20);
        assert!(desk.bind(&Ask::new(ANN, file(1))).is_ok());
    }
}

/// No call begins when the time of a bind or of a use is over. So one takes no
/// longer than that and one call more.
#[test]
fn the_longest_bind_and_use() {
    let call = limits::CALL / SECOND * HZ - 1;
    for slow in [HZ, 19 * HZ / 10, 3 * HZ, call] {
        let (town, mut desk) = desk();
        let ask = Ask::new(ANN, file(1));
        let ann = desk.bind(&ask).unwrap();
        town.borrow_mut().tree(|t| t.put(path(100)));
        town.borrow_mut().slow = slow;
        let began = town.borrow().now;
        assert!(matches!(desk.call(&ann), GoesOn::NotNow(_)));
        let took = town.borrow().now - began;
        assert!(took < 2 * HZ + slow, "one use took {took}");
        let mut other = Desk::new(&town);
        town.borrow_mut().link = None;
        let began = town.borrow().now;
        let _ = other.bind(&ask);
        let took = town.borrow().now - began;
        assert!(took < 10 * HZ + slow, "a bind took {took}");
    }
}

/// How long nobody has to confirm the tree is the realm's choice.
#[test]
fn a_realm_chooses_how_old_a_tree_may_be() {
    for bound in [120, 600, 3_600] {
        let (town, mut desk) = desk();
        town.borrow_mut().staleness = bound;
        let ask = Ask {
            program: EDITOR,
            ..Ask::new(ANN, file(1))
        };
        let ann = desk.bind(&ask).unwrap();
        let until = (1_000 + bound) * HZ;
        town.borrow_mut().confirms = false;
        // The access token has 605 seconds, and is renewed.
        while town.borrow().now + 300 * HZ < until {
            desk.idle(290);
            desk.renew(&ask, &ann).unwrap();
        }
        let left = (until - town.borrow().now) / HZ;
        desk.idle(left - 1);
        assert_eq!(desk.call(&ann), GoesOn::Yes, "{bound}");
        assert!(desk.bind(&ask).is_ok());
        desk.idle(1);
        assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED), "{bound}");
        assert_eq!(desk.bind(&ask).unwrap_err(), "tree_too_stale");
    }
    // It changes its mind, and the manager hears of that with the tree.
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut().confirms = false;
    desk.idle(100);
    town.borrow_mut().tree(|t| t.staleness = 120);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.idle(119);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.idle(1);
    assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
}

/// The policy decision point has too much to do when Bob binds, and doesn't say
/// for how long. That is nothing to Ann, whose session goes on, also if the
/// policy decision point ends right after.
#[test]
fn somebody_elses_bind_stops_nobody() {
    for wait in [SECOND / 2, limits::AGAIN, 2 * SECOND] {
        let (town, mut desk) = desk();
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        let bob = Ask::new(BOB, file(1));
        town.borrow_mut().undecided = Some(Away::Overloaded(wait));
        assert_eq!(desk.bind(&bob).unwrap_err(), "overloaded");
        assert_eq!(desk.call(&ann), GoesOn::Yes, "{wait}");
        town.borrow_mut().mood = Mood::Dead;
        for _ in 0..4 {
            desk.idle(60);
            assert_eq!(desk.call(&ann), GoesOn::Yes, "{wait}");
        }
    }
}

/// An answer from another tree than the policy decision point named is another
/// thing: nobody knows which tree holds. Nothing goes on until that is known,
/// and everything ends if it never is.
#[test]
fn an_answer_from_another_tree() {
    for dies in [false, true] {
        let (town, mut desk) = desk();
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        town.borrow_mut().says.push_back(Said {
            epoch: Some(4),
            ..Said::default()
        });
        let bob = Ask::new(BOB, file(1));
        assert_eq!(desk.bind(&bob).unwrap_err(), "overloaded");
        assert!(matches!(desk.call(&ann), GoesOn::NotNow(_)));
        if dies {
            town.borrow_mut().mood = Mood::Dead;
            desk.idle(59);
            assert!(matches!(desk.call(&ann), GoesOn::NotNow(_)));
            desk.idle(2);
            assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
        } else {
            desk.idle(2);
            assert_eq!(desk.call(&ann), GoesOn::Yes);
            assert!(desk.bind(&bob).is_ok());
        }
    }
}

/// A policy decision point that starts again has a session of its own with
/// the manager. What was open goes on, and only what is in a directory waits
/// until the server has said where that is.
#[test]
fn the_policy_decision_point_starts_again() {
    let (town, mut desk) = desk();
    {
        let mut t = town.borrow_mut();
        t.right(300, person(CARL), directory(1), false);
        t.place(directory(1), None);
        let thing = Thing {
            owner: None,
            parent: Some(directory(1)),
        };
        t.things.insert(file(4), thing);
    }
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let carl = desk.bind(&Ask::new(CARL, file(4))).unwrap();
    {
        let mut t = town.borrow_mut();
        t.mood = Mood::Dead;
        t.link = None;
    }
    desk.idle(5);
    for session in [&ann, &carl] {
        assert_eq!(desk.call(session), GoesOn::Yes);
    }
    {
        let mut t = town.borrow_mut();
        t.restart();
        t.place(directory(1), None);
        t.mood = Mood::Well;
    }
    calls(&town);
    desk.idle(2);
    // The same tree: only Carl's session is asked about.
    assert_eq!(calls(&town), ["connect", "newest", "evaluations"]);
    for session in [&ann, &carl] {
        assert_eq!(desk.call(session), GoesOn::Yes);
    }
    // Now without the directory.
    {
        let mut t = town.borrow_mut();
        t.link = None;
        t.restart();
    }
    desk.idle(3);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    assert_eq!(desk.call(&carl), REVOKED);
}

/// A new tree, and no answer. The session does nothing, and ends after 60
/// seconds. More trees don't begin the time anew.
#[test]
fn no_answer_after_a_tree() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let begun = town.borrow().now;
    town.borrow_mut().tree(|t| t.put(path(100)));
    for i in 0..29 {
        if i % 5 == 0 {
            town.borrow_mut().tree(|_| {});
        }
        town.borrow_mut().mood = Mood::Says(Away::Overloaded(SECOND / 2));
        let GoesOn::NotNow(wait) = desk.call(&ann) else {
            panic!("it goes on after {i}");
        };
        assert!(wait > 0 && wait <= SECOND);
        desk.idle(2);
    }
    assert!(desk.is_open(&ann));
    desk.idle(3);
    assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
    assert!(town.borrow().now <= begun + 62 * HZ);
    // It would have been a yes.
    town.borrow_mut().mood = Mood::Well;
    desk.idle(1);
    assert!(desk.bind(&Ask::new(ANN, file(1))).is_ok());
}

/// Everything about the trees is known, and only the question itself gets no
/// answer, tree after tree.
#[test]
fn no_answer_while_trees_come() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    let begun = town.borrow().now;
    town.borrow_mut().undecided = Some(Away::Overloaded(SECOND / 2));
    for _ in 0..4 {
        assert!(desk.is_open(&ann));
        town.borrow_mut().tree(|t| t.put(path(100)));
        assert!(matches!(desk.call(&ann), GoesOn::NotNow(_)));
        desk.idle(15);
    }
    desk.idle(2);
    assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
    assert!(town.borrow().now <= begun + 63 * HZ);
}

/// A question in several batches goes on where it stopped.
#[test]
fn no_answer_to_the_question() {
    let (town, mut desk) = desk();
    let many = Ask {
        meta: many(),
        ..Ask::new(ANN, file(1))
    };
    let ann = desk.bind(&many).unwrap();
    {
        let mut t = town.borrow_mut();
        t.tree(|t| t.put(path(100)));
        // Three calls to learn the tree, then two of the three batches.
        t.slow = 7 * HZ / 10;
    }
    let GoesOn::NotNow(_) = desk.call(&ann) else {
        panic!("it goes on");
    };
    // It goes on where it stopped.
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    let batches = calls(&town).iter().filter(|c| **c == "evaluations").count();
    assert_eq!(batches, 6);
}

/// A right that ends on a date. The session is asked about at that moment,
/// and nothing is done with it before the answer.
#[test]
fn a_right_that_ends() {
    for alive in [true, false] {
        let (town, mut desk) = desk();
        let until = town.borrow().seconds() + 100;
        town.borrow_mut().rights[0].until = Some(until);
        let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
        desk.idle(99);
        assert_eq!(desk.call(&ann), GoesOn::Yes);
        if !alive {
            town.borrow_mut().mood = Mood::Says(Away::Overloaded(SECOND));
            town.borrow_mut().now += HZ;
            for _ in 0..9 {
                assert!(matches!(desk.call(&ann), GoesOn::NotNow(_)));
                town.borrow_mut().now += HZ;
            }
            town.borrow_mut().now += HZ;
            assert_eq!(desk.call(&ann), EXPIRED);
            continue;
        }
        calls(&town);
        desk.idle(1);
        assert_eq!(calls(&town), ["evaluations"]);
        assert_eq!(desk.why(&ann), Some(SessionEnd::REVOKED));
    }
    // Longer than before: the session stays, and is asked about again.
    let (town, mut desk) = desk();
    let until = town.borrow().seconds() + 100;
    town.borrow_mut().rights[0].until = Some(until);
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut().rights[0].until = Some(until + 50);
    desk.idle(120);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.idle(31);
    assert_eq!(desk.why(&ann), Some(SessionEnd::REVOKED));
}

/// A session ends with the first of its tokens, though its date is gone or
/// has stepped back since.
#[test]
fn tokens_end() {
    let (town, mut desk) = desk();
    let ann = desk.bind(&Ask::new(ANN, file(1))).unwrap();
    town.borrow_mut().has_date = false;
    town.borrow_mut().shift -= 5_000;
    for minute in 0..10 {
        assert_eq!(desk.call(&ann), GoesOn::Yes, "{minute}");
        desk.idle(60);
    }
    desk.idle(4);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    desk.idle(1);
    assert_eq!(desk.why(&ann), Some(SessionEnd::EXPIRED));
}

// ---- Renewals --------------------------------------------------------------

#[test]
fn a_renewal() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let ann = desk.bind(&ask).unwrap();
    desk.idle(590);
    let ends = desk.renew(&ask, &ann).unwrap();
    // A token that was issued at 300 seconds, and lives for 600.
    assert_eq!(ends, (1_000 + 905) * HZ);
    desk.idle(300);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    // By Bob, whose file it is, by Ann with another program, by a bind's
    // proof, by one for another session, and through another grant.
    let refused = Err("bind_refused".to_string());
    let bad = Err("token_rejected 2".to_string());
    let bob = Ask {
        person: Some(BOB),
        ..ask
    };
    let nobody = Ask {
        person: None,
        ..ask
    };
    let editor = Ask {
        program: EDITOR,
        ..ask
    };
    for other in [bob, nobody, editor] {
        assert_eq!(desk.renew(&other, &ann), refused, "{other:?}");
    }
    let texts = desk.texts(&ask, None);
    assert_eq!(desk.renew_with(1, ann.number, &texts), bad);
    let texts = desk.texts(&ask, Some(ann.number + 1));
    assert_eq!(desk.renew_with(1, ann.number, &texts), bad);
    let unknown = Err("session_ended 4".to_string());
    let texts = desk.texts(&ask, Some(ann.number));
    assert_eq!(desk.renew_with(2, ann.number, &texts), unknown);
    // That one wasn't looked at, so it still counts. Once.
    desk.renew_with(1, ann.number, &texts).unwrap();
    assert_eq!(desk.renew_with(1, ann.number, &texts), bad);
    // A refusal leaves the session as it was.
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    // A token that was made after Ann was removed brings her nothing back.
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(ANN)), false));
    assert_eq!(desk.renew(&ask, &ann), Err("session_ended 2".to_string()));
    assert_eq!(desk.guard.counts().renewed, 2);
}

/// A renewal asks anew, so it answers for a tree that came meanwhile too. If
/// it says no, the session is asked about by itself.
#[test]
fn a_renewal_after_a_change() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let ann = desk.bind(&ask).unwrap();
    town.borrow_mut().tree(|t| t.put(path(100)));
    calls(&town);
    desk.renew(&ask, &ann).unwrap();
    assert_eq!(calls(&town), ["newest", "realm", "fates", "evaluations"]);
    assert_eq!(desk.call(&ann), GoesOn::Yes);
    assert_eq!(calls(&town), [""; 0]);
    town.borrow_mut().tree(|t| t.remove(path(100)));
    let none = Err("no_such_object".to_string());
    assert_eq!(desk.renew(&ask, &ann), none);
    assert_eq!(desk.call(&ann), REVOKED);
}

// ---- Sessions that a method makes ------------------------------------------

/// A session that comes of another one is for the same person, and is asked
/// about when it is used.
#[test]
fn a_method_gives_a_session() {
    let (town, mut desk) = desk();
    let ask = Ask::new(ANN, file(1));
    let ann = desk.bind(&ask).unwrap();
    let object = |n| Object::Id(file(n).octets());
    let own = desk.issue(&ann, object(2)).unwrap();
    town.borrow_mut().things.insert(file(3), Thing::default());
    let none = desk.issue(&ann, object(3)).unwrap();
    let local = desk.issue(&ann, Object::Local(1)).unwrap();
    calls(&town);
    // Unused, it isn't asked about, not even after a new tree.
    town.borrow_mut().tree(|t| t.put(principal(&person(ANN))));
    desk.idle(100);
    assert_eq!(
        calls(&town).iter().filter(|c| **c == "evaluations").count(),
        1
    );
    assert_eq!(desk.call(&own), GoesOn::Yes);
    assert_eq!(desk.call(&none), REVOKED);
    assert_eq!(desk.call(&local), REVOKED);
    // It isn't renewed by itself, but with the one that it came of.
    let refused = Err("bind_refused".to_string());
    assert_eq!(desk.renew(&ask, &own), refused);
    desk.idle(400);
    let ends = desk.renew(&ask, &ann).unwrap();
    assert_eq!(ends, (1_000 + 905) * HZ);
    // The new token may allow less, so it is asked about with that.
    calls(&town);
    assert_eq!(desk.call(&own), GoesOn::Yes);
    assert_eq!(calls(&town), ["evaluations"]);
    desk.idle(200);
    assert_eq!(desk.call(&own), GoesOn::Yes);
    // It goes on without that one, and ends with Ann.
    desk.close(&ann);
    assert_eq!(desk.call(&own), GoesOn::Yes);
    let unused = desk.issue(&own, object(1)).unwrap();
    town.borrow_mut()
        .tree(|t| t.revoke(principal(&person(ANN)), false));
    desk.idle(2);
    assert!(!desk.is_open(&own) && !desk.is_open(&unused));
    assert_eq!(desk.guard.sizes()[..3], [0; 3]);
}
