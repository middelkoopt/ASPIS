// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the library needs of the world, for a program on ASPIS: [`Client`], a
//! session of `aspis.pdp/1`, and [`Clock`], the node's count with the date of
//! the time service.
//!
//! **Every call here is the manager's own.** Most are made while it serves a
//! request, and that request's deadline doesn't bound them. Otherwise a client
//! that gives a manager no time would make it think that nobody answers, and
//! keep all other clients waiting. [`CALL`], [`CONNECT`] and [`DATE`]
//! bound them.
//!
//! **One session is kept,** and [`Pdp::connect`] alone makes one. It asks for
//! the groups `decide` and `follow`, and for a manager of directories also for
//! `place` ([`Client::placing`]). The session comes with an eventcount of
//! the same run of the service. When that can't be read, that run is over, and
//! so is the session.
//!
//! **Nothing is tried twice.** The enforcer knows when to ask again, and has
//! other work until then.

use alloc::{boxed::Box, string::String, vec::Vec};

use aspis_authzen::TreeKey;
use aspis_call::{MAX_HEADER_WORDS, header::WORD};
use aspis_interfaces::aspis::pdp::v1::{
    self as pdp,
    errors::Error,
    methods::{begin_again, done, evaluations, fates, newest, place, realm, remove, wait_points},
    types::Fault,
};
use aspis_object_id::ObjectId;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, NotBound, Session, Until, Want};
use aspis_time::client::{Now as Dated, Time};
use aspis_token::Now;
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, RpcError},
    view::{Array, Seq, Str, Unknown},
};

use crate::{
    limits::{AGAIN, CALL, CONNECT, SECOND},
    pdp::{Away, Fates, Heard, Newest, Node, Pdp, Placer, Realm},
};

/// The longest request without its header, in octets: 512 paths. A batch of
/// questions that is longer is halved, down to one question.
pub const BODY: usize = pdp::consts::MAX_PATHS as usize * 33 + 64;
/// The same with its header. It lies in the session, which is on the heap.
pub const REQUEST: usize = BODY + MAX_HEADER_WORDS as usize * WORD;
/// The longest answer in octets: the room that a [`Client`] needs.
pub const ROOM: usize = pdp::consts::MAX_ANSWER as usize + 8;

/// How long the time service has for the date.
pub const DATE: u64 = SECOND;
/// How long the last date is good, with the count's help. If the realm's date
/// steps, the manager hears of it so much later.
pub const DATED: u64 = 5 * SECOND;

/// The client's name in the service's log.
const LABEL: &str = "aspis-enforce";
const GROUPS: [Str<'static>; 2] = [Str::Borrowed("decide"), Str::Borrowed("follow")];
/// Those of a manager of directories.
const PLACING: [Str<'static>; 3] = [
    Str::Borrowed("decide"),
    Str::Borrowed("follow"),
    Str::Borrowed("place"),
];

type Asks<'a, K> = pdp::Client<Session<'a, K, REQUEST>>;

/// A session with the policy decision point (module docs).
#[derive(Debug)]
pub struct Client<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    /// What it binds for.
    groups: &'static [Str<'static>],
    /// On the heap, since it has a request's 17 KiB, and an enforcer that is
    /// moved into its server would take them along.
    session: Option<Box<Asks<'a, K>>>,
    /// The session's eventcount.
    changed: Option<CSlot>,
    /// Which session it is.
    link: u64,
    /// What long messages need, while no session has it.
    long: Option<Long<'a, K>>,
    /// The last answer to a question.
    answer: String,
    trouble: Option<&'static str>,
}

/// How a call ended, if not with an answer, and whether its session is over.
struct Ended(Away, bool);

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

impl<'a, K: Kernel> Client<'a, K> {
    /// Over a bind grant on the policy decision point, which stays the
    /// caller's. Nothing is called yet. `long` has room for an answer of
    /// [`ROOM`] octets, and a buffer for a request of [`BODY`].
    ///
    /// Should the kernel ever refuse to unmap what the copier copied, no more
    /// long answers arrive. That is no, and only a new process has a cure.
    pub const fn new(caller: Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        Self {
            caller,
            grant,
            groups: &GROUPS,
            session: None,
            changed: None,
            link: 0,
            long: Some(long),
            answer: String::new(),
            trouble: None,
        }
    }

    /// The same for a manager of directories, whose role may say where they are
    /// ([`Placer`]). Any other role's bind is refused then.
    pub const fn placing(caller: Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        let mut client = Self::new(caller, grant, long);
        client.groups = &PLACING;
        client
    }

    /// The name of the last call's error, for a log, or None if there was none.
    /// Empty for one that this client doesn't know. It names nobody.
    pub const fn trouble(&self) -> Option<&'static str> {
        self.trouble
    }

    /// The eventcount of the session that is there, which a server may wait
    /// for. It is the client's.
    pub const fn changed(&self) -> Option<CSlot> {
        self.changed
    }

    /// The count so many nanoseconds from now.
    fn after(&self, nanoseconds: u64) -> u64 {
        let now = self.caller.kernel.now();
        now.saturating_add(self.caller.timing.counts(nanoseconds))
    }

    /// One call on the session that is there, which has [`CALL`].
    fn call<T>(
        &mut self,
        ask: impl FnOnce(
            &mut Asks<'a, K>,
            &CallOptions,
            &mut String,
        ) -> Result<T, (Ended, &'static str)>,
    ) -> Result<T, Away> {
        self.call_until(self.after(CALL), ask)
    }

    /// The same until this count.
    fn call_until<T>(
        &mut self,
        end: u64,
        ask: impl FnOnce(
            &mut Asks<'a, K>,
            &CallOptions,
            &mut String,
        ) -> Result<T, (Ended, &'static str)>,
    ) -> Result<T, Away> {
        let kernel = self.caller.kernel.clone();
        let _serving = kernel.serve(None);
        let options = CallOptions::new(Until::At(end).deadline());
        let session = self.session.as_mut().ok_or(Away::Gone)?;
        let got = ask(session, &options, &mut self.answer);
        self.trouble = got.as_ref().err().map(|e| e.1);
        got.map_err(|(Ended(away, is_over), _)| {
            if is_over {
                self.forget();
            }
            away
        })
    }

    /// Lets go of the session, and of what came with it.
    fn forget(&mut self) {
        if let Some(changed) = self.changed.take() {
            self.caller.space.discard(&self.caller.kernel, changed);
        }
        if let Some(mut session) = self.session.take() {
            self.long = session.channel.set_long(None);
            // Its drop closes it.
        }
    }

    /// Binds. The session is large, and this frame has it for a while.
    #[inline(never)]
    fn bind(&mut self, end: u64) -> Result<(), Away> {
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want {
            groups: Some(self.groups),
            ..Want::all(&pdp::META, LABEL)
        };
        let mut channel = match binder.bind_with::<REQUEST>(&want, Until::At(end)) {
            Ok(channel) => channel,
            Err(NotBound::Call(e)) => {
                self.trouble = Some(e.rpc().and_then(RpcError::name).unwrap_or(""));
                // Whatever it says of a bind, it says nothing of a question.
                return Err(match away(&e).0 {
                    Ended(away @ (Away::Stale(_) | Away::Overloaded(_)), _) => away,
                    _ => Away::Gone,
                });
            }
            Err(NotBound::Short { .. }) => {
                self.trouble = Some("");
                return Err(Away::Gone);
            }
        };
        channel.set_auto_retries(0);
        channel.set_long(self.long.take());
        self.session = Some(Box::new(pdp::Client { channel }));
        self.link += 1;
        Ok(())
    }
}

/// What an error of the runtime's means.
fn away<E>(e: &CallError<'_, E>) -> (Ended, &'static str) {
    let wait = e.raw.as_ref().and_then(|e| e.retry_after);
    let wait = wait.unwrap_or(AGAIN);
    let ended = match e.rpc() {
        Some(RpcError::TreeTooStale(_)) => Ended(Away::Stale(wait), false),
        Some(RpcError::Overloaded(_) | RpcError::ResourceLimit(_)) => {
            Ended(Away::Overloaded(wait), false)
        }
        Some(RpcError::TooLarge(_)) => Ended(Away::Limit, false),
        // It may still be at it, and the next question may be easier.
        Some(RpcError::DeadlinePassed(_) | RpcError::Canceled(_)) => Ended(Away::Gone, false),
        _ => Ended(Away::Gone, true),
    };
    (ended, e.rpc().and_then(RpcError::name).unwrap_or(""))
}

/// The same with the interface's own errors.
fn told(e: &CallError<'_, Error<'_>>) -> (Ended, &'static str) {
    match e.app() {
        Some(Error::BadRequest(bad)) if bad.fault == Fault::LIMIT => {
            (Ended(Away::Limit, false), "bad_request")
        }
        Some(Error::NotPlaced(_)) => (Ended(Away::Refused, false), "not_placed"),
        Some(_) => (Ended(Away::Refused, false), "bad_request"),
        None => away(e),
    }
}

impl<K: Kernel> Pdp for Client<'_, K> {
    fn heard(&self) -> Option<Heard> {
        self.session.as_ref()?;
        let count = self.caller.kernel.count(self.changed?)?;
        Some(Heard {
            link: self.link,
            count,
        })
    }

    fn connect(&mut self) -> Result<(), Away> {
        if self.heard().is_some() {
            return Ok(());
        }
        let kernel = self.caller.kernel.clone();
        let _serving = kernel.serve(None);
        // Without its eventcount a session is worth nothing.
        self.forget();
        // One time for both calls.
        let end = self.after(CONNECT);
        self.bind(end)?;
        let changed = self.call_until(end, |pdp, options, _| {
            let req = wait_points::Request {
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } =
                pdp.wait_points(options, req).map_err(|e| told(&e))?;
            Ok(caps.take(reply.changed))
        });
        self.changed = changed.inspect_err(|_| self.forget())?;
        // It comes without, if no slot was free.
        if self.changed.is_none() {
            self.forget();
            return Err(Away::Gone);
        }
        Ok(())
    }

    fn newest(&mut self) -> Result<Newest, Away> {
        self.call(|pdp, options, _| {
            let req = newest::Request {
                unknown_: unknown(),
            };
            let got = pdp.newest(options, req).map_err(|e| told(&e))?;
            let mut root = [0; 32];
            root.iter_mut()
                .zip(got.root.iter())
                .for_each(|(to, o)| *to = o);
            Ok(Newest {
                epoch: got.epoch,
                root,
                age: got.age,
                staleness: got.staleness,
                moves: got.moves,
            })
        })
    }

    fn realm(&mut self) -> Result<Realm, Away> {
        self.call(|pdp, options, _| {
            let req = realm::Request {
                unknown_: unknown(),
            };
            let got = pdp.realm(options, req).map_err(|e| told(&e))?;
            Ok(Realm {
                epoch: got.epoch,
                domain: String::from(&*got.domain),
                keys: got.keys.iter().map(|k| k.key.to_vec()).collect(),
            })
        })
    }

    fn fates(&mut self, since: u64, paths: &[TreeKey]) -> Result<Fates, Away> {
        self.call(|pdp, options, _| {
            let paths: Vec<_> = (paths.iter().map(|p| Array(Seq::from(&p.0[..])))).collect();
            let req = fates::Request {
                since,
                paths: Seq::from(&paths[..]),
                unknown_: unknown(),
            };
            let got = pdp.fates(options, req).map_err(|e| told(&e))?;
            Ok(Fates {
                epoch: got.epoch,
                rules: got.rules,
                fates: got.fates.iter().collect(),
            })
        })
    }

    fn evaluations(&mut self, request: &str) -> Result<&str, Away> {
        self.answer.clear();
        // With what is around the text.
        if request.len() > BODY - 64 {
            return Err(Away::Limit);
        }
        self.call(|pdp, options, answer| {
            let req = evaluations::Request {
                request: request.into(),
                unknown_: unknown(),
            };
            let got = pdp.evaluations(options, req).map_err(|e| told(&e))?;
            answer.push_str(&got.answer);
            Ok(())
        })?;
        Ok(&self.answer)
    }
}

impl<K: Kernel> Placer for Client<'_, K> {
    fn begin_again(&mut self, within: u64) -> Result<(), Away> {
        self.call_until(self.after(within), |pdp, options, _| {
            let req = begin_again::Request {
                unknown_: unknown(),
            };
            pdp.begin_again(options, req).map_err(|e| told(&e))?;
            Ok(())
        })
    }

    fn place(
        &mut self,
        directory: &ObjectId,
        kind: &str,
        parent: Option<&ObjectId>,
        within: u64,
    ) -> Result<(), Away> {
        self.call_until(self.after(within), |pdp, options, _| {
            let req = place::Request {
                directory: directory.octets(),
                kind: kind.into(),
                parent: parent.map(ObjectId::octets),
                unknown_: unknown(),
            };
            pdp.place(options, req).map_err(|e| told(&e))?;
            Ok(())
        })
    }

    fn remove(&mut self, directory: &ObjectId, within: u64) -> Result<(), Away> {
        self.call_until(self.after(within), |pdp, options, _| {
            let req = remove::Request {
                directory: directory.octets(),
                unknown_: unknown(),
            };
            pdp.remove(options, req).map_err(|e| told(&e))?;
            Ok(())
        })
    }

    fn done(&mut self, within: u64) -> Result<(), Away> {
        self.call_until(self.after(within), |pdp, options, _| {
            let req = done::Request {
                unknown_: unknown(),
            };
            pdp.done(options, req).map_err(|e| told(&e))?;
            Ok(())
        })
    }
}

impl<K: Kernel> Drop for Client<'_, K> {
    fn drop(&mut self) {
        self.forget();
    }
}

/// The node's count, and the date (module docs). `R` draws octets that nobody
/// can guess, as `aspis-random`'s generator does.
#[derive(Debug)]
pub struct Clock<'a, K: Kernel, R> {
    caller: Caller<'a, K>,
    time: Time<'a, K>,
    random: R,
    /// What the time service said last, and at which count.
    last: Option<(u64, Option<Dated>)>,
}

impl<'a, K: Kernel, R: FnMut() -> Option<[u8; 16]>> Clock<'a, K, R> {
    /// Over a bind grant on the time service with the group `read`, which
    /// stays the caller's. Nothing is called yet.
    pub fn new(caller: Caller<'a, K>, grant: CSlot, random: R) -> Self {
        Self {
            time: Time::new(&caller, grant),
            caller,
            random,
            last: None,
        }
    }

    /// Asks for the date anew before it is used again: for a server that has
    /// just set the clock itself, and so needn't be as late as [`DATED`].
    pub fn forget(&mut self) {
        self.last = None;
    }

    fn ask(&mut self) -> Option<Dated> {
        let kernel = self.caller.kernel.clone();
        let _serving = kernel.serve(None);
        let end = self.caller.timing.counts(DATE);
        self.time.now(kernel.now().saturating_add(end)).ok()
    }
}

impl<K: Kernel, R: FnMut() -> Option<[u8; 16]>> Node for Clock<'_, K, R> {
    fn now(&self) -> u64 {
        self.caller.kernel.now()
    }

    fn date(&mut self) -> Option<Now> {
        let timing = self.caller.timing;
        let now = self.caller.kernel.now();
        let known = self.last.filter(|(at, date)| {
            // Without a date it is asked for sooner.
            let good = if date.is_some() { DATED } else { AGAIN };
            now.saturating_sub(*at) < timing.counts(good)
        });
        let date = match known {
            Some((_, date)) => date?,
            None => {
                let date = self.ask();
                self.last = Some((self.caller.kernel.now(), date));
                date?
            }
        };
        let passed = self.caller.kernel.now().saturating_sub(date.at);
        let time = date.time.plus(timing.nanoseconds(passed)).ok()?;
        let seconds = u64::try_from(time.seconds()).ok()?;
        Now::new(seconds, date.uncertainty.div_ceil(SECOND))
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        (self.random)()
    }
}
