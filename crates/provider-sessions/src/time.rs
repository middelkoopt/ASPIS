// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service, as the provider uses it: the date, and what an
//! administrator vouches for.

use aspis_interfaces::aspis::time::control::v1::{self as control, errors::Error, methods};
use aspis_provider::outside::{Clock, Date, NoAnswer, NotConfirmed};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session};
use aspis_time::client::Time as Service;
use aspis_tree_replica::{
    Time,
    source::{self, SECOND},
};
use idl_rt::view::{Str, Unknown};

use crate::link::{Kind, Link, Undone, Why, count, now};

// By how much the count may outrun the date is the clock's to say.
const _: () = assert!(aspis_provider::numbers::DRIFT_PPM == aspis_time::clock::PPM);

/// How long the date may take, in nanoseconds.
const DATE: u64 = SECOND;

/// The date.
#[derive(Debug)]
pub struct Dates<'a, K: Kernel> {
    caller: Caller<'a, K>,
    service: Service<'a, K>,
}

impl<'a, K: Kernel> Dates<'a, K> {
    /// Over a bind grant with the group `read`. Nothing is called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Dates {
            caller: caller.clone(),
            service: Service::new(caller, grant),
        }
    }
}

impl<K: Kernel> source::Clock for Dates<'_, K> {
    fn date(&mut self) -> Option<i64> {
        let _apart = self.caller.kernel.serve(None);
        let by = now(&self.caller).after(DATE);
        let said = self.service.now(count(&self.caller, by)).ok()?;
        Some(said.time.seconds())
    }
}

/// The group that the grant allows. It gives nothing that public time servers,
/// a clock's driver or the realm use.
const GROUPS: &[Str<'static>] = &[Str::Borrowed("confirm")];

type Client<'a, K> = control::Client<Session<'a, K>>;

/// What an administrator is shown, and says.
pub struct Control<'a, K: Kernel>(Link<'a, K, Client<'a, K>>);

impl<K: Kernel> core::fmt::Debug for Control<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Control").finish_non_exhaustive()
    }
}

fn from_wire(date: &control::types::u1::Date) -> Date {
    Date {
        seconds: date.seconds,
        nanos: date.nanos,
    }
}

impl<'a, K: Kernel> Control<'a, K> {
    /// Over a bind grant for `aspis.time.control` with the group `confirm`.
    /// Nothing is called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        let kind = Kind {
            meta: &control::META,
            groups: Some(GROUPS),
            client: |channel| control::Client { channel },
            channel: |client: &mut Client<'a, K>| &mut client.channel,
        };
        Control(Link::new(caller, grant, kind))
    }

    /// What the hardware clock says.
    pub fn clock(&mut self, until: Time) -> Result<Clock, NoAnswer> {
        let said = self.0.ask(until, |client, opts| {
            let unknown_ = Unknown::default();
            let request = methods::clock::Request { unknown_ };
            let reply = client
                .clock(opts, request)
                .map_err(|e| Undone::of(&e, |_| Why::Refused))?;
            Ok(Clock {
                time: reply.time.as_ref().map(from_wire),
                at: reply.at,
            })
        });
        said.map_err(|_| NoAnswer)
    }

    /// Passes on that it was `time` at the count `at`. **It is sent once:** the
    /// answer may be lost, and a second one could be of another moment.
    pub fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<(), NotConfirmed> {
        let said = self.0.change(until, |client, opts| {
            let request = methods::confirm::Request {
                time: control::types::u1::Date {
                    seconds: time.seconds,
                    nanos: time.nanos,
                },
                at,
                go_back,
                unknown_: Unknown::default(),
            };
            let mut why = None;
            let done = client.confirm(opts, request).map(drop).map_err(|e| {
                Undone::of(&e, |own| {
                    why = Some(match own {
                        Error::BeforeBuild(e) => NotConfirmed::BeforeBuild(from_wire(&e.build)),
                        Error::BeforeFloor(e) => NotConfirmed::BeforeFloor(from_wire(&e.floor)),
                        Error::BadMoment(_) | Error::ClockMoved(_) => NotConfirmed::Moved,
                        Error::Loading(_) => NotConfirmed::NotNow,
                        // One that this minor doesn't give.
                        _ => NotConfirmed::Unknown,
                    });
                    Why::Refused
                })
            });
            match (done, why) {
                (Err(_), Some(why)) => Ok(Err(why)),
                (done, _) => done.map(Ok),
            }
        });
        match said {
            Ok(said) => said,
            Err(undone) if undone.why == Why::Unknown => Err(NotConfirmed::Unknown),
            Err(_) => Err(NotConfirmed::NotNow),
        }
    }
}
