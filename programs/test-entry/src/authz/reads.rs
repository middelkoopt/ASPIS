// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What readers see: a replica of the whole tree, the status of one
//! certificate for a program that keeps no tree, and the audit log.

use super::alloc::{rc::Rc, vec, vec::Vec};

use aspis_interfaces::aspis::{
    audit::v1::{self as audit, methods as logged, types::Kind},
    tree::v1 as tree,
};
use aspis_object_id::ObjectId;
use aspis_rt::{slots::CSlot, window::Copier};
use aspis_session::{Kernel as _, Rt, Session};
use aspis_time::{SECOND, client::Time as Dates};
use aspis_tree::Path;
use aspis_tree_replica::{
    Bounds, Certificates, Next, Pins, Replica, Roots, Seen, Time, Tree,
    bell::Bell,
    client::{Client, ROOM},
    source::{Both, Clock, Source as _},
};
use aspis_x509::{
    EnterpriseNumber,
    path::{Lookup, TreeStatuses},
};

use super::{
    LOOK_MS, PAGE, bound, opts,
    papers::{DOMAIN, ROOT, need},
    u,
};
use crate::{Process, sleep_ms};

/// The node's date, or none.
pub struct Date<'p>(Dates<'p, Rt>);

impl<'p> Date<'p> {
    fn new(p: &Process<'p, '_>) -> Self {
        Self(Dates::new(p.caller, p.named("time")))
    }
}

impl Clock for Date<'_> {
    fn date(&mut self) -> Option<i64> {
        let deadline = super::until_ms(10_000);
        let aspis_session::Until::At(deadline) = deadline else {
            return None;
        };
        let now = self.0.now(deadline).ok()?;
        let seconds = now.time.as_nanos().div_euclid(i128::from(SECOND));
        seconds.try_into().ok()
    }
}

type Tell<'p> = super::alloc::boxed::Box<dyn FnMut(CSlot) + 'p>;
type World<'p> = Both<Client<'p, Rt, Tell<'p>>, Date<'p>>;

fn source<'p>(p: &mut Process<'p, '_>, grant: &str, tell: Tell<'p>) -> World<'p> {
    let copier = Copier::new(p.addresses((ROOM.div_ceil(PAGE) + 1) as u64));
    let room = vec![0; ROOM].leak();
    Both {
        source: Client::new(p.caller, p.named(grant), copier, room, tell),
        clock: Date::new(p),
    }
}

/// The root that both trust is the realm's, whose certificate a person has
/// compared on a real node.
fn roots(world: World<'_>, realm: ObjectId) -> Roots<World<'_>> {
    let pins = Pins {
        realm,
        domain: DOMAIN,
        root_certificate: ROOT,
        seen: Seen::default(),
    };
    need(
        "the realm's root",
        Roots::new(world, Some(EnterpriseNumber::example()), &pins, 1),
    )
}

/// The node's monotonic clock.
fn now(p: &Process<'_, '_>) -> Time {
    let count = p.caller.kernel.now();
    Time(p.caller.timing.nanoseconds(count))
}

/// A copy of the tree, whose owner looks at the service's eventcount.
pub struct Copy<'p> {
    replica: Replica<World<'p>>,
    bell: Rc<Bell<Rt>>,
}

impl<'p> Copy<'p> {
    pub fn new(p: &mut Process<'p, '_>, realm: ObjectId) -> Self {
        let bell = Rc::new(Bell::new(p.caller.kernel));
        let rings = bell.clone();
        let world = source(
            p,
            "replica",
            super::alloc::boxed::Box::new(move |c| rings.tell(c)),
        );
        // Many times what this test's tree has.
        let bounds = Bounds {
            nodes: 1_024,
            octets: 262_144,
        };
        let replica = Replica::new(roots(world, realm), bounds, 1);
        Self { replica, bell }
    }

    /// Follows until it has this epoch, for 60 s at the most, and returns the
    /// tree.
    pub fn follow(&mut self, p: &Process<'_, '_>, epoch: u64) -> &Tree {
        let end = now(p).after(60 * SECOND);
        loop {
            let at = now(p);
            let has = self.replica.decide_on(at).map(Tree::epoch);
            if has == Ok(epoch) {
                break;
            }
            assert!(
                at < end,
                "the replica has {has:?} and not {epoch}: {:?}, {:?}",
                self.replica.problem(),
                self.replica.roots_mut().world().source.trouble(),
            );
            match self.bell.next(self.replica.next(at), at) {
                Next::At(next) if next > at => {
                    sleep_ms((next.since(at) / 1_000_000).clamp(1, LOOK_MS));
                }
                _ => self.bell.step(&mut self.replica, at),
            }
        }
        need("a tree", self.replica.decide_on(now(p)))
    }

    /// It has no tree to decide from, however often it asks, and says after
    /// which time to ask again.
    pub fn has_nothing(&mut self, p: &Process<'_, '_>) {
        let at = now(p);
        self.replica.changed();
        for _ in 0..4 {
            self.replica.step(at);
        }
        match self.replica.decide_on(at) {
            Err(stale) => assert!(
                (1_000..=30_000).contains(&stale.retry_after_ms),
                "{stale:?}"
            ),
            Ok(tree) => panic!("a tree of epoch {} to decide from", tree.epoch()),
        }
    }

    /// The octets of the newest signed root, straight from the service, or
    /// none.
    pub fn newest(&mut self) -> Option<Vec<u8>> {
        let source = &mut self.replica.roots_mut().world().source;
        need("the newest root", source.newest()).root
    }
}

/// A program that asks about single certificates.
pub struct Asker<'p>(Certificates<World<'p>>);

impl<'p> Asker<'p> {
    pub fn new(p: &mut Process<'p, '_>, realm: ObjectId) -> Self {
        let world = source(p, "network", super::alloc::boxed::Box::new(|_| {}));
        Self(Certificates::new(roots(world, realm), 1))
    }

    /// What the tree of this epoch, the newest, says of the certificates.
    pub fn ask(&mut self, p: &Process<'_, '_>, lookup: &Lookup<'_>, epoch: u64) -> TreeStatuses {
        self.0.changed();
        for _ in 0..super::LOOKS {
            if let Ok(status) = self.0.ask(lookup, now(p)) {
                assert_eq!(status.epoch, epoch, "an answer from another epoch");
                return status.statuses;
            }
            sleep_ms(LOOK_MS);
        }
        panic!("no status: {:?}", self.0.problem());
    }
}

/// A reader of the audit log.
pub struct Log<'p>(audit::Client<Session<'p, Rt>>);

impl<'p> Log<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let groups = ["read".into()];
        let channel = bound(p, "ceremony", &audit::META, Some(&groups));
        Self(audit::Client { channel })
    }

    /// The number of the newest entry.
    pub fn newest(&mut self) -> u64 {
        let req = logged::info::Request { unknown_: u() };
        need("the log", self.0.info(&opts(), req)).newest.number
    }

    /// The kinds of all entries.
    pub fn kinds(&mut self) -> Vec<Kind> {
        let req = logged::links::Request {
            from: 1,
            unknown_: u(),
        };
        let links = need("the log's links", self.0.links(&opts(), req)).links;
        links.iter().map(|link| link.kind).collect()
    }

    /// The first octets of a part of an entry, 8,192 at the most.
    pub fn part(&mut self, number: u64, part: audit::types::Part) -> Vec<u8> {
        let req = logged::entry::Request {
            number,
            part,
            from: 0,
            unknown_: u(),
        };
        need("an entry", self.0.entry(&opts(), req)).octets.to_vec()
    }
}

/// Whether this grant's role lets it read the tree, and not single proofs alone.
pub fn may_list(p: &mut Process<'_, '_>, grant: &str, epoch: u64) -> bool {
    let channel: Session<'_, Rt> = bound(p, grant, &tree::META, None);
    let mut client = tree::Client { channel };
    let req = tree::methods::list::Request {
        epoch,
        under: Default::default(),
        after: None,
        unknown_: u(),
    };
    let listed = client.list(&opts(), req);
    match listed {
        Ok(_) => true,
        Err(e) => match e.app() {
            Some(tree::errors::Error::NotYours(_)) => false,
            _ => panic!("the list: {e:?}"),
        },
    }
}

/// Whether this path is in the log's octets.
pub fn names(octets: &[u8], path: &Path) -> bool {
    octets.windows(Path::LEN).any(|w| w == path.as_octets())
}
