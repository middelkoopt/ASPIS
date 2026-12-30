// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the clients of the boot test `chain` share: who and what is in their
//! realm, and a session with `founder`, who founded it (`crate::authz::founder`).
//!
//! **The realm's authority is the node's,** another one on each disk. So no
//! program can have these IDs in its text, and nobody passes them on either:
//! `founder` says which realm it is, and all of them follow from that.

use aspis_object_id::ObjectId;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::{channel::CallOptions, view::Unknown};

use crate::{
    Process,
    authz::realm::{object, person},
    interfaces::org::example::founder::v1::{self as founder, methods as m, types::Server},
    pdp::By,
    sleep_ms, until_ms,
};

/// How long a call to the founder may take: a set of changes waits for all that
/// the authorization service waits for.
const CALL_MS: u64 = 110_000;
/// How often somebody asks whether another run of a server is there, and for
/// how long. The runner's steps are shorter.
const LOOK_MS: u64 = 250;
const RESTART_MS: u64 = 400_000;

/// Where people log in: Ann is suspended.
#[cfg(feature = "login")]
pub const SUSPEND: u32 = 10_000;

/// The changes that `c-buys` asks for, by their numbers. A higher one than
/// these is a new person, whom no session is about.
pub const GIVE: u32 = 1;
pub const TAKE: u32 = 2;

/// Who and what is in the realm besides what a founding puts there.
#[derive(Clone, Copy)]
pub struct Cast {
    /// Both use the program. Each gets a right on the outer box, and Ann's is
    /// taken away.
    pub ann: ObjectId,
    pub bob: ObjectId,
    pub program: ObjectId,
    /// It is in [`Self::near`], and that in [`Self::far`]. No record names the
    /// first two: the manager and the name service say so.
    pub thing: ObjectId,
    pub near: ObjectId,
    pub far: ObjectId,
}

impl Cast {
    pub fn of(realm: &ObjectId) -> Self {
        let cast = Self {
            ann: person(realm, 1),
            bob: person(realm, 2),
            program: person(realm, 50),
            thing: object(realm, 110),
            near: object(realm, 111),
            far: object(realm, 112),
        };
        // Where people log in, Ann is the administrator, and the program the
        // one that logs them in.
        #[cfg(feature = "login")]
        let cast = crate::login::cast(realm, cast);
        cast
    }
}

/// Somebody whom no session is about.
pub fn newcomer(realm: &ObjectId, change: u32) -> ObjectId {
    person(realm, 1_000 + u64::from(change))
}

/// What `founder` says of the realm.
#[derive(Clone, Copy)]
pub struct Realm {
    pub id: ObjectId,
    /// An earlier boot of this disk founded it.
    pub again: bool,
    pub epoch: u64,
}

/// A wait for another run of a server.
pub struct Wait {
    which: Server,
    by: By,
}

impl Wait {
    pub fn new(which: Server) -> Self {
        let by = By::ms(RESTART_MS);
        Self { which, by }
    }
}

/// A session with `founder`.
pub struct Founder<'p>(founder::Client<Session<'p, Rt>>);

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn options() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

impl<'p> Founder<'p> {
    pub fn new(p: &Process<'p, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("founder"));
        match binder.bind(&Want::all(&founder::META, p.name), until_ms(CALL_MS)) {
            Ok(channel) => Self(founder::Client { channel }),
            Err(e) => panic!("no session with the founder: {e:?}"),
        }
    }

    pub fn realm(&mut self) -> Realm {
        match self
            .0
            .realm(&options(), m::realm::Request { unknown_: u() })
        {
            Ok(realm) => Realm {
                id: ObjectId::from_octets(realm.id),
                again: realm.again,
                epoch: realm.epoch,
            },
            Err(e) => panic!("the founder says no realm: {e:?}"),
        }
    }

    /// Has the tree changed, and returns the epoch.
    pub fn change(&mut self, number: u32) -> u64 {
        let request = m::change::Request {
            number,
            unknown_: u(),
        };
        match self.0.change(&options(), request) {
            Ok(done) => done.epoch,
            Err(e) => panic!("the change {number}: {e:?}"),
        }
    }

    /// Whether another run of a server is there than the one that the founder
    /// called last. Whoever hears no may ask again, until the wait is over.
    pub fn sees_a_new_run_of(&mut self, wait: &mut Wait) -> bool {
        let which = wait.which;
        assert!(!wait.by.is_over(), "no other run of {which:?} comes");
        let request = m::has_ended::Request {
            which,
            unknown_: u(),
        };
        match self.0.has_ended(&options(), request) {
            Ok(ended) if ended.yes => return true,
            Ok(_) => sleep_ms(LOOK_MS),
            Err(e) => panic!("whether {which:?} has ended: {e:?}"),
        }
        false
    }
}
