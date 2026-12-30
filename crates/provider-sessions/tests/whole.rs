// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider's server as its program joins it: from a login to a bind with
//! its tokens, and who gets what.

mod common;

use std::collections::BTreeSet;

use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    login::v1::{
        self as login,
        errors::Error,
        methods as asked,
        types::{Method, TypedPassphrase},
    },
    people::v1::{self as people, methods as asks},
};
use aspis_object_id::well_known;
use aspis_session::Until;
use common::{
    outside::{ADAS, BAD, DISCOVER, PROGRAM_KEY, ada, administrators, first_code, public},
    serving::{NOBODY, On, PAD, SHELL, STRANGER, Serving, Tokens, opts, u},
    town::authority,
    wrong::{before, each, sent},
};
use idl_rt::{channel::CallOptions, view::Bytes};

type Pad = login::Client<On>;

const SCOPES: &str = "aspis.people/1/*";

fn first_passphrase(pad: &mut Pad) -> u64 {
    let code = first_code().text().as_str().to_owned();
    let req = asked::first_passphrase::Request {
        name: "ada".into(),
        code: (&*code).into(),
        passphrase: ADAS.into(),
        unknown_: u(),
    };
    let got = pad.first_passphrase(&opts(), req).unwrap();
    assert_eq!(got.opened.person, ada().octets());
    got.opened.login
}

fn log_in(pad: &mut Pad, passphrase: &str) -> Result<u64, String> {
    let req = asked::log_in::Request {
        name: "ada".into(),
        method: Method::Passphrase(TypedPassphrase {
            text: passphrase.into(),
        }),
        unknown_: u(),
    };
    match pad.log_in(&opts(), req) {
        Ok(got) => Ok(got.opened.login),
        Err(e) => Err(match e.app() {
            Some(own) => name_of(own),
            None => e.rpc().unwrap().name().unwrap().to_owned(),
        }),
    }
}

fn name_of(e: &Error<'_>) -> String {
    let text = format!("{e:?}");
    text.split(['(', ' ']).next().unwrap().to_owned()
}

/// Both tokens for a login.
fn tokens(serving: &Serving, pad: &mut Pad, login: u64, scopes: &str) -> Tokens {
    let key = public(PROGRAM_KEY).to_bytes();
    let req = asked::renew::Request {
        login,
        key: Bytes::from(&key[..]),
        scopes: scopes.into(),
        unknown_: u(),
    };
    let got = pad.renew(&opts(), req).unwrap();
    let access = got.token.text.to_string();
    let req = asked::renew_program::Request {
        login,
        key: Bytes::from(&key[..]),
        unknown_: u(),
    };
    let wit = pad.renew_program(&opts(), req).unwrap();
    let wit = wit.token.text.to_string();
    Tokens::new(Some(access), wit, serving.town.date())
}

#[test]
fn a_login_a_token_and_a_bind() {
    let serving = Serving::new();
    let pad = serving.program(PAD);
    let mut at_pad = pad.login();
    let login = first_passphrase(&mut at_pad);
    assert_eq!(log_in(&mut at_pad, BAD), Err("Wrong".into()));
    let second = log_in(&mut at_pad, ADAS).unwrap();
    assert_ne!(login, second);

    let mut by = tokens(
        &serving,
        &mut at_pad,
        login,
        &format!("{DISCOVER} {SCOPES}"),
    );
    let shell = serving.program(SHELL);
    let (mut people, _) = shell.people(&mut by).unwrap();
    let req = asks::me::Request {
        after: None,
        unknown_: u(),
    };
    let me = people.me(&opts(), req).unwrap();
    assert_eq!(me.person, ada().octets());
    assert_eq!(me.name.as_deref(), Some("ada"));
    assert_eq!(me.logins.iter().count(), 2);
    assert!(me.logins.iter().all(|at| at.node == authority().octets()));
    let groups: Vec<_> = me.groups.iter().map(|group| group.group).collect();
    assert_eq!(groups, [administrators().octets()]);

    let req = asks::logins::Request {
        after: 0,
        unknown_: u(),
    };
    let all = people.logins(&opts(), req).unwrap();
    assert_eq!(all.logins.iter().count(), 2);
    assert!(all.logins.iter().all(|at| at.person == ada().octets()));
    let req = asks::accounts::Request {
        after: None,
        unknown_: u(),
    };
    let all = people.accounts(&opts(), req).unwrap();
    assert_eq!(all.accounts.iter().count(), 1);
    // The decision point was asked with what her token says.
    let town = serving.town.pdp.c.town.borrow();
    assert!(town.told.iter().all(|told| told.subject == ada()));
    assert!(town.scopes.iter().all(|s| s.join(" ").contains(SCOPES)));
    drop(town);

    // The logins of the pad's session end with it.
    drop(at_pad);
    serving.idle(1);
    let req = asks::logins::Request {
        after: 0,
        unknown_: u(),
    };
    let left = people.logins(&opts(), req).unwrap();
    assert_eq!(left.logins.iter().count(), 0);
}

/// What a client does with a login besides, each over its session.
#[test]
fn a_login_from_its_begin_to_its_end() {
    const ANOTHER: &str = "a passphrase that she takes instead";
    let serving = Serving::new();
    let mut pad = serving.program(PAD).login();
    let login = first_passphrase(&mut pad);

    let change = |pad: &mut Pad, old: &str, new: &str| {
        let req = asked::change_passphrase::Request {
            login,
            old: old.into(),
            new: new.into(),
            unknown_: u(),
        };
        let done = pad.change_passphrase(&opts(), req).map(drop);
        done.map_err(|e| name_of(e.app().unwrap()))
    };
    assert_eq!(change(&mut pad, ADAS, "ada"), Err("BadPassphrase".into()));
    assert_eq!(change(&mut pad, ADAS, ANOTHER), Ok(()));
    assert_eq!(log_in(&mut pad, ADAS), Err("Wrong".into()));
    log_in(&mut pad, ANOTHER).unwrap();

    let clock = |pad: &mut Pad, seconds: i64, go_back: bool| {
        let time = login::types::u1::Date { seconds, nanos: 0 };
        let req = asked::confirm_time::Request {
            login,
            time,
            at: serving.town.node.now(),
            go_back,
            unknown_: u(),
        };
        let done = pad.confirm_time(&opts(), req).map(drop);
        done.map_err(|e| name_of(e.app().unwrap()))
    };
    assert_eq!(clock(&mut pad, serving.town.date(), false), Ok(()));
    assert_eq!(serving.town.clock.c.confirms.borrow().len(), 1);

    // Another program's session has no use of the login's number.
    let mut other = serving.program(PAD).login();
    let renew = |pad: &mut Pad, key: &[u8]| {
        let req = asked::renew::Request {
            login,
            key: Bytes::from(key),
            scopes: DISCOVER.into(),
            unknown_: u(),
        };
        let done = pad.renew(&opts(), req).map(drop);
        done.map_err(|e| name_of(e.app().unwrap()))
    };
    let key = public(PROGRAM_KEY).to_bytes();
    assert_eq!(renew(&mut other, &key[..]), Err("Ended".into()));
    assert_eq!(renew(&mut pad, &vec![0; key.len()]), Err("BadKey".into()));
    assert_eq!(renew(&mut pad, &key[..]), Ok(()));
    let req = asked::log_out::Request {
        login,
        unknown_: u(),
    };
    pad.log_out(&opts(), req).unwrap();
    assert_eq!(renew(&mut pad, &key[..]), Err("Ended".into()));
}

/// Every other caller is refused, whatever its grant allows.
#[test]
fn a_login_is_for_the_programs_alone() {
    let serving = Serving::new();
    for grant in [STRANGER, NOBODY, SHELL] {
        let other = serving.program(grant);
        let refused = other.bind(&login::META, None).map(drop).unwrap_err();
        assert_eq!(refused, "bind_refused", "{grant}");
    }
    // Nobody but the root server has this one, which no grant allows.
    for grant in [PAD, STRANGER, NOBODY, SHELL] {
        let other = serving.program(grant);
        let refused = other.bind(&lifecycle::META, None).map(drop).unwrap_err();
        assert_eq!(refused, "bind_refused", "{grant}");
    }
}

/// People are shown to whoever policy lets, and a grant alone is no reason. Not
/// even that of a program that logs people in.
#[test]
fn people_are_for_those_with_tokens() {
    let serving = Serving::new();
    for grant in [PAD, STRANGER, NOBODY, SHELL] {
        for object in [None, Some(well_known::people_type())] {
            let other = serving.program(grant);
            let refused = other.bind(&people::META, object).map(drop).unwrap_err();
            assert_eq!(refused, "bind_refused", "{grant}");
        }
    }
    // Tokens without a person who may see them, and of a person who may not.
    let mut at_pad = serving.program(PAD).login();
    let login = first_passphrase(&mut at_pad);
    let mut by = tokens(
        &serving,
        &mut at_pad,
        login,
        &format!("{DISCOVER} {SCOPES}"),
    );
    let shell = serving.program(SHELL);
    let access = by.access.take();
    assert!(shell.people(&mut by).is_err());
    by.access = access;
    serving.town.pdp.c.town.borrow_mut().rights.clear();
    assert!(shell.people(&mut by).is_err());
}

/// The realm's policy changes under an open session.
#[test]
fn a_session_shows_nothing_once_policy_says_no() {
    let serving = Serving::new();
    let mut at_pad = serving.program(PAD).login();
    let login = first_passphrase(&mut at_pad);
    let mut by = tokens(
        &serving,
        &mut at_pad,
        login,
        &format!("{DISCOVER} {SCOPES}"),
    );
    let shell = serving.program(SHELL);
    let (mut people, _) = shell.people(&mut by).unwrap();
    let mut me = || {
        let req = asks::me::Request {
            after: None,
            unknown_: u(),
        };
        match people.me(&opts(), req) {
            Ok(_) => "shown".to_owned(),
            Err(e) => e.rpc().unwrap().name().unwrap().to_owned(),
        }
    };
    assert_eq!(me(), "shown");
    serving.town.pdp.c.town.borrow_mut().rights.clear();
    assert_eq!(me(), "method_not_granted");
    serving.town.pdp.c.busy.set(true);
    assert_eq!(me(), "overloaded");
}

/// Each message of the provider's own while it serves `me` gets lost in every
/// way, and the policy decision point starts again before each. **Nobody whom
/// policy refuses is ever shown anything,** and whoever it lets is shown it at
/// the next try, on a new session if the old one had to end.
#[test]
fn a_lost_answer_of_policy_shows_nobody_anything() {
    let serving = Serving::new();
    let mut at_pad = serving.program(PAD).login();
    let login = first_passphrase(&mut at_pad);
    let scopes = format!("{DISCOVER} {SCOPES}");
    let mut by = tokens(&serving, &mut at_pad, login, &scopes);
    let shell = serving.program(SHELL);
    let pdp = &serving.town.pdp;
    let k = serving.town.us.k.clone();
    let mut people = shell.people(&mut by).unwrap().0;
    let me = |people: &mut people::Client<On>| {
        // What the provider said first, and not after the runtime asked again.
        people.channel.set_auto_retries(0);
        let req = asks::me::Request {
            after: None,
            unknown_: u(),
        };
        match people.me(&opts(), req) {
            Ok(me) => {
                assert_eq!(me.person, ada().octets());
                "shown".to_owned()
            }
            Err(e) => e.rpc().unwrap().name().unwrap().to_owned(),
        }
    };
    let mut met = BTreeSet::new();
    for is_allowed in [true, false] {
        each(1, |wrong| {
            // The last run may have ended the session, or its tokens.
            if me(&mut people) != "shown" {
                by = tokens(&serving, &mut at_pad, login, &scopes);
                people = shell.people(&mut by).unwrap().0;
                assert_eq!(me(&mut people), "shown", "{wrong:?}");
            }
            let rights = pdp.c.town.borrow().rights.clone();
            if !is_allowed {
                pdp.c.town.borrow_mut().rights.clear();
            }
            let again = pdp.clone();
            wrong.arm(&k, move || again.restart());
            let said = me(&mut people);
            let sent = sent(&k);
            if !is_allowed {
                assert_ne!(said, "shown", "{wrong:?}");
                assert_ne!(me(&mut people), "shown", "{wrong:?}");
            }
            met.insert((is_allowed, said));
            pdp.c.town.borrow_mut().rights = rights;
            sent
        });
    }
    assert!(met.contains(&(true, "shown".into())), "{met:?}");
    assert!(met.contains(&(true, "overloaded".into())), "{met:?}");
    assert!(
        met.contains(&(false, "method_not_granted".into())),
        "{met:?}"
    );
}

#[test]
fn the_root_server_asks_whether_it_is_alive() {
    let serving = Serving::new();
    let mut root = serving.lifecycle();
    let req = lifecycle::methods::alive::Request { unknown_: u() };
    root.alive(&opts(), req).unwrap();
    let req = lifecycle::methods::stop::Request { unknown_: u() };
    root.stop(&opts(), req).unwrap();
}

/// The caller's time passes at each message that the provider sends while it
/// checks a passphrase. **The login that nobody hears of isn't there:** with one
/// for each, she would soon have no room for another until the next day. The
/// session with the program goes on all the while, so its end closes none.
#[test]
fn a_program_that_gave_up_has_no_login() {
    let serving = Serving::new();
    let mut pad = serving.program(PAD).login();
    first_passphrase(&mut pad);
    let k = serving.town.us.k.clone();
    let node = serving.town.node.clone();
    let mut given_up = 0;
    for n in 0..usize::MAX {
        assert!(n < 100, "it never ends");
        let clock = node.clone();
        before(n, k.clone(), move || {
            clock.pass(5_000);
            None
        });
        let by = Until::At(node.now() + 4_000).deadline();
        let req = asked::log_in::Request {
            name: "ada".into(),
            method: Method::Passphrase(TypedPassphrase { text: ADAS.into() }),
            unknown_: u(),
        };
        let done = pad.log_in(&CallOptions::new(by), req);
        let login = done.map(|got| got.opened.login).ok();
        sent(&k);
        if login.is_some() {
            // The time passed after the answer, and this one is heard.
            break;
        }
        given_up += 1;
        serving.idle(1);
    }
    assert!(given_up >= 6, "{given_up}");
    let own = aspis_provider::numbers::OWN_LOGINS;
    for n in 2..own {
        assert!(log_in(&mut pad, ADAS).is_ok(), "{n} of {own}");
    }
    assert_eq!(log_in(&mut pad, ADAS), Err("NotNow".into()));
}

/// The provider's next run knows the passphrase, and no login of the last.
#[test]
fn the_provider_starts_again() {
    let mut serving = Serving::new();
    let pad = serving.program(PAD);
    let mut at_pad = pad.login();
    first_passphrase(&mut at_pad);
    serving.restart();
    let mut at_pad = pad.login();
    let login = log_in(&mut at_pad, ADAS).unwrap();
    let mut by = tokens(
        &serving,
        &mut at_pad,
        login,
        &format!("{DISCOVER} {SCOPES}"),
    );
    let (mut people, _) = serving.program(SHELL).people(&mut by).unwrap();
    let req = asks::logins::Request {
        after: 0,
        unknown_: u(),
    };
    let all = people.logins(&opts(), req).unwrap();
    assert_eq!(all.logins.iter().count(), 1);
}
