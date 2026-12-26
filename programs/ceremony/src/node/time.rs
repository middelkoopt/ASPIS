// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service: `aspis.time` for the date, and `aspis.time.control` for a
//! person's word on the clock.

use aspis_ceremony::world::{
    self, ConfirmError, Network, NoAnswer, NowError, Problem, Shown, Time,
};
use aspis_driver::Process;
use aspis_interfaces::aspis::time::{
    control::v1::{self as control, errors::Error, types::NetworkState},
    v1 as time,
};
use aspis_session::{Rt, Session};
use aspis_time::Date;
use idl_rt::{channel::WithCaps, view::Str};

use super::{Changes, Node, u};
use crate::link::{Kind, Link, Undone};

/// The two grants.
const READ: &str = "time";
const CONFIRM: &str = "clock";

const READS: &[Str<'static>] = &[Str::Borrowed("read")];
const CONFIRMS: &[Str<'static>] = &[Str::Borrowed("confirm")];

type Reads<'p> = time::Client<Session<'p, Rt>>;
type Confirms<'p> = control::Client<Session<'p, Rt>>;

pub struct Clock<'p> {
    read: Link<'p, Reads<'p>>,
    control: Link<'p, Confirms<'p>>,
    changes: Changes,
}

impl<'p> Clock<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let read = Kind {
            meta: &time::META,
            groups: Some(READS),
            client: |channel| time::Client { channel },
            channel: |client: &mut Reads<'p>| &mut client.channel,
        };
        let control = Kind {
            meta: &control::META,
            groups: Some(CONFIRMS),
            client: |channel| control::Client { channel },
            channel: |client: &mut Confirms<'p>| &mut client.channel,
        };
        Clock {
            read: Link::new(p.caller, p.named(READ), read, None),
            control: Link::new(p.caller, p.named(CONFIRM), control, None),
            changes: Changes::default(),
        }
    }

    pub fn changes(&mut self) -> &mut Changes {
        &mut self.changes
    }

    fn watch(&mut self, until: Time) {
        if self.changes.is_there() {
            return;
        }
        let points = self.read.ask(until, |client, opts| {
            let req = time::methods::wait_points::Request { unknown_: u() };
            let WithCaps { reply, mut caps } = client
                .wait_points(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            Ok(caps.take(reply.changed))
        });
        if let Ok(changed) = points {
            self.changes.set(&self.read.caller, changed);
        }
    }
}

/// A date of the service's, which all are its own.
fn date(seconds: i64, nanos: u32) -> Option<Date> {
    Date::new(seconds, nanos).ok()
}

fn problem(number: control::types::Problem) -> Problem {
    use control::types::Problem as P;
    match number {
        P::BEFORE_FLOOR => Problem::BeforeFloor,
        P::FAR_AHEAD => Problem::FarAhead,
        P::JUMPED => Problem::Jumped,
        P::NETWORK_DIFFERS => Problem::NetworkDiffers,
        P(other) => Problem::Other(other),
    }
}

/// What has become of asking public time servers. A state that this version
/// doesn't know, and that of a realm's other nodes, is that nobody has asked.
fn network(state: NetworkState) -> Network {
    match state {
        NetworkState::OFF => Network::Off,
        NetworkState::TRYING => Network::Trying,
        NetworkState::NO_ADDRESS => Network::NoAddress,
        NetworkState::NO_NAME_SERVER => Network::NoNameServer,
        NetworkState::NO_ANSWER => Network::NoAnswer,
        NetworkState::DISAGREE => Network::Disagree,
        NetworkState::AGREED => Network::Agreed,
        NetworkState::REFUSED => Network::Refused,
        _ => Network::Absent,
    }
}

impl world::TimeService for Node<'_> {
    fn date(&mut self, until: Time) -> Result<Date, NowError> {
        let now = self.time.read.ask(until, |client, opts| {
            let now = client
                .now(opts, time::methods::now::Request { unknown_: u() })
                .map_err(|e| {
                    Undone::of(&e, |e| {
                        matches!(e, time::errors::Error::NoTime(_)).then_some(NowError::NoTime)
                    })
                })?;
            date(now.time.seconds, now.time.nanos).ok_or(Undone::UNUSABLE)
        });
        now.map_err(|e| e.said.unwrap_or(NowError::NoAnswer))
    }

    fn clock(&mut self, until: Time) -> Result<Shown, NoAnswer> {
        self.time.watch(until);
        let shown = self.time.control.ask(until, |client, opts| {
            let s = client
                .clock(opts, control::methods::clock::Request { unknown_: u() })
                .map_err(|e| Undone::<()>::lost(&e))?;
            let time = match &s.time {
                Some(t) => Some(date(t.seconds, t.nanos).ok_or(Undone::UNUSABLE)?),
                None => None,
            };
            Ok(Shown {
                time,
                at: s.at,
                trusted: s.trusted,
                problem: s.problem.map(problem),
                confirmed: s.confirmed,
                durable: s.durable,
                trust_stored: s.trust_stored,
                by_person: s.by_person,
                network: network(s.network),
            })
        });
        shown.map_err(|_| NoAnswer)
    }

    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<u64, ConfirmError> {
        let done = self.time.control.call(until, |client, opts| {
            let req = control::methods::confirm::Request {
                time: control::types::u1::Date {
                    seconds: time.seconds(),
                    nanos: time.nanos(),
                },
                at,
                go_back,
                unknown_: u(),
            };
            let done = client.confirm(opts, req);
            done.map(|r| r.number).map_err(|e| {
                Undone::of(&e, |e| match e {
                    Error::BeforeBuild(why) => {
                        date(why.build.seconds, why.build.nanos).map(ConfirmError::BeforeBuild)
                    }
                    Error::BeforeFloor(why) => {
                        date(why.floor.seconds, why.floor.nanos).map(ConfirmError::BeforeFloor)
                    }
                    Error::BadMoment(_) => Some(ConfirmError::BadMoment),
                    Error::Loading(_) => Some(ConfirmError::Loading),
                    Error::ClockMoved(_) => Some(ConfirmError::ClockMoved),
                    _ => None,
                })
            })
        });
        done.map_err(|e| e.said.unwrap_or(ConfirmError::NoAnswer))
    }
}
