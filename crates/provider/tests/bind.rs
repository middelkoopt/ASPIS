// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! From a login to a bind: the provider's tokens, as a manager takes them
//! (ADR 0099, rules 10 and 21). The manager is that of aspis-enforce's own
//! tests, with its real check.

// Each has aspis-crypto's test reader.
#[allow(clippy::duplicate_mod)]
#[path = "../../enforce/tests/common/mod.rs"]
mod manager;
#[allow(clippy::duplicate_mod)]
mod world;

use aspis_call::authorize::Authorizer;
use aspis_enforce::principal;
use aspis_object_id::ObjectId;
use aspis_provider::numbers::SECOND;
use aspis_token::{Bind, Now, ProofSpec, Request, TokenHash, TokenId, Word};
use manager::{Ask, Desk, HZ, NOON, Texts, Thing, Town};
use world::{ADAS, DISCOVER, PAD, PROGRAM_KEY, Stand, ada, program, public};

/// The proof that belongs to the two tokens, made with the program's key.
fn proof(desk: &Desk, ask: &Ask, access: &str, wit: &str, issued: u64) -> String {
    let interface = ObjectId::from_octets(ask.meta.id);
    let bind = Bind::new(ask.object, interface, 1, 0).unwrap();
    let word = Word::from_random(desk.guard.word().unwrap());
    let request = Request::bind(bind, word, ask.groups, ask.label).unwrap();
    let spec = ProofSpec {
        request: &request,
        workload_token: TokenHash::of(wit.as_bytes()),
        access_token: Some(TokenHash::of(access.as_bytes())),
        issued,
        life: 60,
        id: TokenId::from_random([1; 16]),
    };
    let unsigned = spec.unsigned(public(PROGRAM_KEY)).unwrap();
    manager::sign(unsigned, PROGRAM_KEY).into_string()
}

#[test]
fn a_manager_takes_the_tokens_of_a_login() {
    let mut stand = Stand::founded(1);
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    let key = public(PROGRAM_KEY).to_bytes();
    let scopes = format!("{DISCOVER} org.example.file/1/*");
    let access = stand
        .call(|p| p.renew(&PAD, login, &key[..], &scopes))
        .unwrap();
    let wit = stand
        .call(|p| p.renew_program(&PAD, login, &key[..]))
        .unwrap();

    // The manager's node has the same date, and Ada a file there.
    let now = {
        let world = stand.world.borrow();
        world.date.unwrap() as u64 + world.now.0 / SECOND
    };
    let town = Town::new();
    let ask = Ask::new(1, manager::file(1));
    {
        let mut t = town.borrow_mut();
        t.shift = now as i64 - NOON as i64 - (t.now / HZ) as i64;
        t.put(principal(&ada()));
        t.put(principal(&program()));
        let thing = Thing {
            owner: Some(ada()),
            parent: None,
        };
        t.things.insert(ask.object, thing);
        assert_eq!(t.seconds(), now);
    }
    let mut desk = Desk::new(&town);
    let texts = Texts {
        proof: proof(&desk, &ask, &access.text, &wit.text, now),
        access: Some(access.text.to_string()),
        wit: wit.text.to_string(),
    };
    let got = desk.bind_with(&ask, Some(&texts)).unwrap();
    assert_eq!(desk.call(&got), aspis_call::authorize::GoesOn::Yes);
    // The decision point was asked about her, with these scopes.
    let town = town.borrow();
    assert!(town.told.iter().all(|told| told.subject == ada()));
    assert_eq!(town.told.len(), 1);
    assert!(town.scopes.iter().all(|s| s.join(" ") == scopes));
    // The session ends with the token, and not with the login.
    let left = access.ends - Now::new(now, 0).unwrap().seconds() as i64;
    let ends = town.now + (left as u64 + 5) * HZ;
    assert_eq!(got.ends, Some(ends));
}
