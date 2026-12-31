// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! People who use a node's names (C39a; ADR 0078, rule 6), in the realm that
//! the ceremony founds (`programs/test-tree/src/founded.rs`): its first
//! administrator, and a guest, who has no right. Both use one program
//! ([`shows`](super::shows)).
//!
//! **Each does what the shell's `ld`, `crd` and `obty` do, each time with a
//! session of its own,** as a command does that somebody types. The log says
//! how long the bind and the first call took. Then the policy decision point is
//! stopped, and started again, and then the name service is, and a directory two levels down is
//! the administrator's as before. In the end the administrator is let go.

use aspis_interfaces::aspis::{
    base::v1::{self as base, methods as describing},
    collection::v1::{self as collection, methods as listing},
    directory::v1::{self as directory, methods as m, types as t},
};
use aspis_names::{
    client::{Failed, From, Namespace},
    resolve::Variables,
};
use aspis_object_id::{ObjectId, well_known};
use aspis_session::{Binder, NotBound, Rt, Session, Want, shown::NotShown};
use aspis_test_tree::{
    MARKER,
    founded::{ADMINISTRATOR, DISMISSED, GUEST, PEOPLED, SCOPES, SHELL, founder},
    tokens::Program,
};
use idl_rt::{
    channel::CallOptions,
    error::{AppError, CallError, Disposition, RpcError},
    meta::InterfaceMeta,
    view::{Bytes, Str, Unknown},
};

use super::{
    By, CALL_MS, Orders, WAIT_MS, now,
    shows::{Opened, Shows, since},
    who::EVE,
};
use crate::names::trusted::OVER;
use crate::{Process, sleep_ms, stay, until_ms};

const LIST: &[Str<'static>] = &[Str::Borrowed("lookup"), Str::Borrowed("list")];
const CHANGE: &[Str<'static>] = &[Str::Borrowed("lookup"), Str::Borrowed("change")];
const LOOK: &[Str<'static>] = &[Str::Borrowed("lookup")];
/// How long somebody tries while there is no decision point.
const GONE_MS: u64 = 15_000;
/// What a call that has to come again, or bind again, ended with.
const LATER: &str = "later";
const ENDED: &str = "ended";

type Names<'p> = Namespace<'p, Rt, 1>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn options() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

/// The name of an error, or what is to be done about it.
fn named<E: AppError>(e: &CallError<'_, E>) -> &'static str {
    let raw = e.raw.as_ref();
    if raw.is_some_and(|raw| raw.retry_after.is_some()) {
        return LATER;
    }
    match e.rpc() {
        Some(RpcError::SessionEnded(_) | RpcError::Indeterminate(_)) => ENDED,
        rpc => rpc.and_then(RpcError::name).unwrap_or("its own error"),
    }
}

fn failed(e: Failed) -> &'static str {
    match e {
        Failed::Call { disposition, .. } if disposition == Disposition::LATER => LATER,
        Failed::Call { .. } | Failed::Session => ENDED,
        Failed::Path(e) => e.name(),
    }
}

/// Does it until it isn't told to come again.
fn until_done<T>(mut what: impl FnMut() -> Result<T, &'static str>) -> Result<T, &'static str> {
    let by = By::ms(WAIT_MS);
    while !by.is_over() {
        match what() {
            Err(LATER) => sleep_ms(20),
            done => return done,
        }
    }
    panic!("it is never the time");
}

struct People<'p> {
    shell: Shows<'p>,
    caller: &'p aspis_session::Caller<'p, Rt>,
    root: ObjectId,
}

impl<'p> People<'p> {
    fn binds(
        &mut self,
        by: &mut Program,
        interface: &'static InterfaceMeta,
        object: ObjectId,
        groups: Option<&[Str<'_>]>,
    ) -> Result<Opened<'p>, &'static str> {
        let want = Want {
            object: Some(object.octets()),
            groups,
            ..Want::all(interface, "p-names")
        };
        self.shell.binds(&want, by)
    }

    /// Whether one try to bind the root gets a session, and not word to come
    /// again, since nobody can decide.
    fn is_answered(&mut self, by: &mut Program) -> bool {
        let want = Want {
            object: Some(self.root.octets()),
            groups: Some(LOOK),
            ..Want::all(&directory::META, "p-names")
        };
        match self.shell.once(&want, by) {
            Ok(_) => true,
            Err(NotShown::Call {
                retry_after: Some(_),
                ..
            }) => false,
            Err(e) => panic!("without a decision point: {e:?}"),
        }
    }

    /// The names from the root on.
    fn names(
        &mut self,
        by: &mut Program,
        groups: &[Str<'_>],
    ) -> Result<(Names<'p>, u64, u64), &'static str> {
        let opened = self.binds(by, &directory::META, self.root, Some(groups))?;
        let Opened { ms, signed_ms, .. } = opened;
        let names = Namespace::given(self.caller, opened.session, Variables::default());
        Ok((names, ms, signed_ms))
    }

    /// `ld`: how many names there are in the directory at a path.
    fn ld(
        &mut self,
        p: &Process<'p, '_>,
        by: &mut Program,
        path: &str,
    ) -> Result<usize, &'static str> {
        let (mut names, ms, signed_ms) = self.names(by, LIST)?;
        let mut times = [0; 2];
        let mut found = 0;
        for time in &mut times {
            let began = now();
            found = until_done(|| list(p, &mut names, path))?;
            *time = since(began);
        }
        let [first, again] = times;
        say!(
            p,
            "the administrator, ld {path}: a session after {ms} ms, {signed_ms} of them for its own \
             signature; the first answer after {first}, and again after {again}"
        );
        Ok(found)
    }

    /// `crd`: a new directory with this name in the one at a path.
    fn crd(
        &mut self,
        p: &Process<'_, '_>,
        by: &mut Program,
        path: &str,
        name: &str,
    ) -> Result<(), &'static str> {
        let (mut names, ms, signed_ms) = self.names(by, CHANGE)?;
        let began = now();
        let mut open = || names.open(path.as_bytes(), From::Table, until_ms(CALL_MS));
        let mut parent = until_done(|| open().map_err(failed))?.client;
        until_done(|| {
            let request = m::make_directory::Request {
                name: Bytes::Borrowed(name.as_bytes()),
                unknown_: u(),
            };
            let made = parent.make_directory(&options(), request);
            made.map(drop).map_err(|e| named(&e))
        })?;
        let first = since(began);
        say!(
            p,
            "the administrator, crd {name} in {path}: a session after {ms} ms, {signed_ms} of them for its \
             own signature; done after {first}"
        );
        Ok(())
    }

    /// `obty`: the type of the object with this ID.
    fn obty(
        &mut self,
        p: &Process<'_, '_>,
        by: &mut Program,
        object: ObjectId,
    ) -> Result<(), &'static str> {
        let opened = self.binds(by, &base::META, object, None)?;
        let Opened { ms, signed_ms, .. } = opened;
        let channel = opened.session;
        let mut client = base::Client { channel };
        let began = now();
        until_done(|| {
            let request = describing::describe::Request { unknown_: u() };
            let info = client.describe(&options(), request);
            let info = info.map_err(|e| named(&e))?.info;
            assert_eq!(info.object, object.octets());
            let ty = info.r#type.map(ObjectId::from_octets);
            assert_eq!(ty, Some(well_known::directory_type()));
            Ok(())
        })?;
        let first = since(began);
        say!(
            p,
            "the administrator, obty: a session after {ms} ms, {signed_ms} of them for its own signature; \
             the answer after {first}"
        );
        Ok(())
    }

    /// The ID of the directory at a path.
    fn finds(&mut self, by: &mut Program, path: &str) -> Result<ObjectId, &'static str> {
        let (mut names, ..) = self.names(by, LOOK)?;
        let found = until_done(|| {
            let found = names.walk(path.as_bytes(), From::Table, true, until_ms(CALL_MS));
            found.map_err(failed)
        })?;
        found.object.map(ObjectId::from_octets).ok_or("no ID")
    }
}

/// The names in the directory at a path.
fn list<'p>(p: &Process<'p, '_>, names: &mut Names<'p>, path: &str) -> Result<usize, &'static str> {
    let caller = p.caller;
    let opened = names.open(path.as_bytes(), From::Table, until_ms(CALL_MS));
    let opened = opened.map_err(|e| {
        let what = failed(e);
        if what != LATER {
            say!(p, "a listing of {path} doesn't begin: {e:?}");
        }
        what
    });
    let mut dir = opened?.client;
    let request = m::open_collection::Request {
        path: Bytes::Borrowed(b""),
        min_minor: 0,
        unknown_: u(),
    };
    let mut got = dir.open_collection(&options(), request).map_err(|e| {
        let what = named(&e);
        if what != LATER {
            say!(p, "a listing of {path} doesn't go on: {e:?}");
        }
        what
    })?;
    assert!(matches!(got.reply.result, t::Opened::Directory(_)));
    let (minor, session) = (got.reply.minor.unwrap_or(0), got.reply.session);
    let taken = session.map(|s| got.caps.take_bound(s, &collection::META, 0, minor));
    let Some(Ok((cap, minor))) = taken else {
        panic!("a session that lacks something");
    };
    let channel: Session<'_, Rt> = Session::new(caller, cap, minor);
    let mut list = collection::Client { channel };
    until_done(|| {
        let request = listing::list::Request {
            after_key: None,
            limit: None,
            unknown_: u(),
        };
        let page = list.list(&options(), request).map_err(|e| named(&e))?;
        Ok(page.rows.iter().count())
    })
}

/// Nobody gets in without tokens, and neither does a program for nobody, or for
/// somebody whom the realm doesn't know.
fn strangers(p: &Process<'_, '_>, people: &mut People<'_>) {
    let mut plain = Binder::new(p.caller, p.named("names"));
    let want = Want {
        object: Some(people.root.octets()),
        groups: Some(LOOK),
        ..Want::all(&directory::META, "p-names")
    };
    match plain.bind(&want, until_ms(CALL_MS)) {
        Err(NotBound::Call(e)) if matches!(e.rpc(), Some(RpcError::BindRefused(_))) => {}
        Err(e) => panic!("without tokens: {e:?}"),
        Ok(_) => panic!("a session without tokens"),
    }
    for (n, person) in [(1, None), (2, Some(EVE))] {
        let mut by = people.shell.who(person, n);
        let refused = people.names(&mut by, LOOK).err();
        assert_eq!(refused, Some("no_such_object"), "{person:?}");
    }
    say!(p, "strangers get nothing");
}

const DEEP: &str = "/people/ann";

/// What the administrator does, and the guest may not.
fn below_the_root<'p>(
    p: &Process<'p, '_>,
    people: &mut People<'p>,
    administrator: &mut Program,
    guest: &mut Program,
) -> ObjectId {
    let services = people.ld(p, administrator, "/services");
    assert_eq!(services, Ok(2), "the servers that run");
    assert!(
        people
            .ld(p, administrator, "/")
            .is_ok_and(|names| names >= 1)
    );
    assert_eq!(people.crd(p, administrator, "/", "people"), Ok(()));
    assert_eq!(people.crd(p, administrator, "/people", "ann"), Ok(()));
    assert_eq!(people.ld(p, administrator, "/people"), Ok(1));
    let ann = match people.finds(administrator, DEEP) {
        Ok(id) => id,
        Err(e) => panic!("{DEEP}: {e}"),
    };
    for object in [people.root, ann] {
        let done = people.obty(p, administrator, object);
        assert_eq!(done, Ok(()));
        // It isn't said that there is such a directory.
        for meta in [&directory::META, &base::META] {
            let groups = (meta.id == directory::ID).then_some(LOOK);
            let refused = people.binds(guest, meta, object, groups).err();
            assert_eq!(refused, Some("no_such_object"));
        }
    }
    say!(p, "a guest gets nothing");
    ann
}

/// Two levels down all is as before, on new sessions.
fn still<'p>(
    p: &Process<'p, '_>,
    people: &mut People<'p>,
    administrator: &mut Program,
    guest: &mut Program,
    ann: ObjectId,
) {
    assert_eq!(people.finds(administrator, DEEP), Ok(ann));
    assert_eq!(people.ld(p, administrator, DEEP), Ok(0));
    assert_eq!(people.obty(p, administrator, ann), Ok(()));
    let refused = people.binds(guest, &directory::META, ann, Some(LOOK)).err();
    assert_eq!(refused, Some("no_such_object"));
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let p = &mut *p;
    let root = founder().ok();
    let root = root.and_then(|node| well_known::root_directory(node.authority()));
    let Some(root) = root else {
        panic!("no root");
    };
    let mut people = People {
        shell: Shows::new(p, "names", SHELL, &SCOPES),
        caller: p.caller,
        root,
    };
    p.ready();
    let mut orders = Orders(None);
    orders.serve(p, PEOPLED);
    let mut guest = people.shell.who(Some(GUEST), 3);
    let mut administrator = people.shell.who(Some(ADMINISTRATOR), 4);
    // Until the decision point has the tree and the name service its
    // directories, nobody gets in.
    let by = By::ms(WAIT_MS);
    while let Err(e) = people.names(&mut administrator, LOOK) {
        assert!(!by.is_over(), "nobody ever gets in: {e}");
        sleep_ms(200);
    }
    say!(p, "the name service knows the realm");

    strangers(p, &mut people);
    let ann = below_the_root(p, &mut people, &mut administrator, &mut guest);

    // Without the decision point nobody gets a session. One that is there goes
    // on when there is a new one.
    let Ok((mut names, ..)) = people.names(&mut administrator, LIST) else {
        panic!("no session to keep");
    };
    let mut goes_on = || until_done(|| list(p, &mut names, DEEP));
    assert_eq!(goes_on(), Ok(0));
    say!(p, "waits for the decision point to stop");
    let by = By::ms(WAIT_MS);
    while people.is_answered(&mut administrator) {
        assert!(!by.is_over(), "it doesn't end");
        sleep_ms(100);
    }
    // `trusted` says what the others wait meanwhile.
    let by = By::ms(GONE_MS);
    let mut tries = 0;
    while !by.is_over() {
        assert!(!people.is_answered(&mut administrator), "by nobody");
        tries += 1;
    }
    say!(
        p,
        "nobody gets in without a decision point, in {tries} tries"
    );
    // The guest hears a no once there is a new one. Then the session that is
    // there comes before all new ones: a person has four at most, one more ends
    // the one that was used least recently, and a slow name service hears late
    // that others are closed.
    let refused = people.binds(&mut guest, &directory::META, ann, Some(LOOK));
    assert_eq!(refused.err(), Some("no_such_object"));
    let mut goes_on = || until_done(|| list(p, &mut names, DEEP));
    assert_eq!(goes_on(), Ok(0));
    still(p, &mut people, &mut administrator, &mut guest, ann);
    say!(p, "a new decision point knows where the directories are");

    // For the same reason this is another one.
    let Ok((mut names, ..)) = people.names(&mut administrator, LIST) else {
        panic!("no session for a name service that ends");
    };
    say!(p, "waits for the name service to start again");
    let by = By::ms(WAIT_MS);
    while until_done(|| list(p, &mut names, DEEP)) != Err(ENDED) {
        assert!(!by.is_over(), "it doesn't end");
        sleep_ms(100);
    }
    // The root server gives the new run its grants again one by one (ADR 0082,
    // rule 4). Until it has this one, a bind is told that the old is over.
    let by = By::ms(WAIT_MS);
    while people.names(&mut administrator, LOOK).err() == Some("session_ended") {
        assert!(!by.is_over(), "it never has this grant again");
        sleep_ms(100);
    }
    still(p, &mut people, &mut administrator, &mut guest, ann);
    assert_eq!(people.crd(p, &mut administrator, DEEP, "box"), Ok(()));
    assert_eq!(people.ld(p, &mut administrator, "/services"), Ok(2));
    assert_eq!(people.crd(p, &mut administrator, "/", OVER), Ok(()));
    say!(p, "a new name service has the directories, and says so");

    let Ok((mut names, ..)) = people.names(&mut administrator, LIST) else {
        panic!("no session to lose");
    };
    assert_eq!(until_done(|| list(p, &mut names, DEEP)), Ok(1));
    orders.serve(p, DISMISSED);
    let by = By::ms(WAIT_MS);
    while until_done(|| list(p, &mut names, DEEP)) != Err(ENDED) {
        assert!(!by.is_over(), "the session never ends");
        sleep_ms(100);
    }
    let refused = people.names(&mut administrator, LOOK).err();
    assert_eq!(refused, Some("no_such_object"));
    say!(p, "all of it was as it should be");
    stay()
}
