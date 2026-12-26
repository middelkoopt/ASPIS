// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node: `date`, `calendar`, `netstat`, `pst`, `logs` and `shut`.

use alloc::string::String;
use core::net::Ipv6Addr;

use aspis_interfaces::aspis::node::v1::{
    Client, META,
    errors::Error,
    methods,
    types::{self, State},
};
use aspis_session::{Kernel, Session};
use aspis_words::{
    check::Value,
    pipe::{Field, Record},
    when::{Moment, When},
};
use idl_rt::{error::ErrorKind, view::Unknown};

use super::terms::{self, ADDRESS_STATE, LEVEL, SERVER_KIND, SERVER_STATE};
use crate::{
    run::{Halt, Run, said, warned},
    sentences::{
        BACK, HOLDOVER, LOST_LINES, MISTAKE, NO_DATE, NO_MOMENT, NO_SENSE, NO_TODAY, OTHER_STATE,
        SHUT, SHUT_AND_START, SYNCHRONIZED, UNSET, UNSURE_DATE, UNSYNCHRONIZED,
    },
    text::text,
    world::World,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn client<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    method: &str,
) -> Result<Client<Session<'a, K>>, Halt> {
    let channel = run.session(&META, None, &[method])?;
    Ok(Client { channel })
}

/// A date as the interface has it, for people. None if it is in no year that a
/// date here can have.
fn moment(date: &types::Date) -> Option<Moment> {
    Moment::from_seconds(date.seconds)
}

fn time(date: Option<&types::Date>) -> Field<'static> {
    date.and_then(moment).map_or(Field::Lacks, Field::Time)
}

/// Shows the date and the time, or that the node has none.
pub fn date<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let mut client = client(run, "time")?;
    let req = methods::time::Request { unknown_: u() };
    let clock = client.time(&run.options(), req);
    let clock = clock.map_err(|e| run.failed(&e))?;
    let now = clock.time.as_ref().and_then(moment);
    if let Some(now) = now {
        let (days, hours) = (run.asked().has("d"), run.asked().has("t"));
        let line = match (days, hours) {
            (true, false) => text(format_args!("{}", now.date))?,
            (false, true) => text(format_args!("{} UTC", now.time))?,
            _ => text(format_args!("{} {} UTC", now.date, now.time))?,
        };
        run.line(&line)?;
    }
    if run.asked().has("a") {
        if let Some(wrong) = clock.uncertainty.filter(|_| now.is_some()) {
            // Rounded up, since less would promise too much.
            let wrong = wrong.div_ceil(1_000_000);
            let (whole, rest) = (wrong / 1_000, wrong % 1_000);
            run.line(&text(format_args!(
                "It may be wrong by {whole}.{rest:03} s."
            ))?)?;
        }
        run.line(match clock.state {
            State::UNSET => UNSET,
            State::SYNCHRONIZED => SYNCHRONIZED,
            State::HOLDOVER => HOLDOVER,
            State::UNSYNCHRONIZED => UNSYNCHRONIZED,
            _ => OTHER_STATE,
        })?;
        if let Some(floor) = moment(&clock.floor) {
            let line = text(format_args!(
                "It isn't before {} {} UTC.",
                floor.date, floor.time
            ))?;
            run.line(&line)?;
        }
    }
    run.flow()?;
    if now.is_none() {
        return Err(warned(NO_DATE));
    }
    if clock.state == State::UNSYNCHRONIZED {
        return Err(warned(UNSURE_DATE));
    }
    Ok(())
}

/// Vouches for a time: the one that was typed, at the moment when the line was
/// entered.
pub fn calendar<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let typed = match run.asked().arguments.first() {
        Some(Value::When(When {
            date: Some(date),
            time: Some(time),
        })) => Moment {
            date: *date,
            time: *time,
        },
        _ => return Err(said(MISTAKE)),
    };
    let at = run.setting().entered.ok_or_else(|| said(NO_MOMENT))?;
    let mut client = client(run, "set_time")?;
    let typed_text = text(format_args!("{typed}"))?;
    let set = |go_back| methods::set_time::Request {
        time: types::Date {
            seconds: typed.seconds(),
            nanos: 0,
        },
        at,
        go_back,
        unknown_: u(),
    };
    let opts = run.sends(&[typed_text.as_bytes()])?;
    let error = match client.set_time(&opts, set(false)) {
        Ok(_) => {
            run.did();
            return Ok(());
        }
        Err(error) => error,
    };
    let floor = match &error.kind {
        ErrorKind::App(Error::BeforeFloor(detail)) => moment(&detail.floor),
        _ => return Err(run.failed(&error)),
    };
    let floor = floor.ok_or_else(|| said(NO_SENSE))?;
    run.refused();
    let [before, after] = BACK;
    run.ask(&text(format_args!(
        "{before}{} {}{after}",
        floor.date, floor.time
    ))?)?;
    let opts = run.sends(&[typed_text.as_bytes()])?;
    let set = client.set_time(&opts, set(true));
    set.map_err(|e| run.failed(&e))?;
    run.did();
    Ok(())
}

/// Shows the link, the addresses and the name servers.
pub fn netstat<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let mut client = client(run, "network")?;
    let req = methods::network::Request { unknown_: u() };
    let net = client.network(&run.options(), req);
    let net = net.map_err(|e| run.failed(&e))?;
    let link = if net.link_up { "up" } else { "down" };
    row(run, "link", Field::Word(link), Field::Lacks)?;
    for own in net.addresses.iter() {
        let ip = address(&own.address)?;
        let state = terms::field(ADDRESS_STATE, own.state.0);
        row(run, "address", Field::Octets(ip.as_bytes()), state)?;
    }
    for server in net.dns.iter() {
        let ip = address(&server)?;
        let value = Field::Octets(ip.as_bytes());
        row(run, "name server", value, Field::Lacks)?;
    }
    run.flow()
}

fn row<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    what: &'static str,
    value: Field<'_>,
    state: Field<'_>,
) -> Result<(), Halt> {
    let record = Record::row(&run.asked().columns, |column| match column.name {
        "what" => Field::Word(what),
        "value" => value,
        "state" => state,
        _ => Field::Lacks,
    });
    run.row(record)
}

/// An address as people write it. One of the older kind is written as such.
fn address(ip: &types::Ip<'_>) -> Result<String, Halt> {
    let mut octets = [0; 16];
    let mut from = ip.iter();
    for octet in &mut octets {
        *octet = from.next().ok_or_else(|| said(NO_SENSE))?;
    }
    Ok(text(format_args!(
        "{}",
        Ipv6Addr::from(octets).to_canonical()
    ))?)
}

/// Shows what runs.
pub fn pst<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let mut client = client(run, "servers")?;
    run.rounds(|run| {
        let mut from = 0;
        // Each page begins behind the one before.
        loop {
            run.step()?;
            let req = methods::servers::Request {
                from,
                unknown_: u(),
            };
            let page = client.servers(&run.options(), req);
            let page = page.map_err(|e| run.failed(&e))?;
            for server in page.servers.iter() {
                if run.asked().has("s") && server.kind != types::ServerKind::SERVER {
                    continue;
                }
                let record = Record::row(&run.asked().columns, |column| match column.name {
                    "name" => Field::Octets(server.name.as_bytes()),
                    "state" => terms::field(SERVER_STATE, server.state.0),
                    "since" => time(server.since.as_ref()),
                    "note" => words(server.note.as_deref()),
                    "kind" => terms::field(SERVER_KIND, server.kind.0),
                    "run" => Field::Number(server.run.into()),
                    "restarts" => Field::Number(server.restarts.into()),
                    "ended" => words(server.ended.as_deref()),
                    _ => Field::Lacks,
                });
                run.row(record)?;
            }
            let next = page.next;
            run.flow()?;
            match next {
                None => return Ok(()),
                Some(next) if next > from => from = next,
                Some(_) => return Err(said(NO_SENSE)),
            }
        }
    })
}

fn words(words: Option<&str>) -> Field<'_> {
    words.map_or(Field::Lacks, |words| Field::Octets(words.as_bytes()))
}

/// Shows the newest lines of the log.
pub fn logs<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let last = run.asked().number("last");
    let last = last.and_then(|last| u16::try_from(last).ok());
    let last = last.ok_or_else(|| said(MISTAKE))?;
    let writer = match run.argument(0) {
        None => None,
        // Whoever has a name here has one that is text.
        Some(writer) => Some(str::from_utf8(writer).map_err(|_| said(MISTAKE))?),
    };
    let level = match run.asked().value("level") {
        Some(Value::OneOf(word)) => {
            let level = terms::value(LEVEL, word).ok_or_else(|| said(MISTAKE))?;
            Some(types::Level(level))
        }
        _ => None,
    };
    let since = match run.asked().value("since") {
        Some(Value::When(when)) => Some(types::Date {
            seconds: since(run, when)?.seconds(),
            nanos: 0,
        }),
        _ => None,
    };
    let mut client = client(run, "logs")?;
    run.rounds(|run| {
        let mut from: Option<types::Place> = None;
        let mut lost = 0u64;
        // Each page begins behind the one before.
        loop {
            run.step()?;
            let req = methods::logs::Request {
                last,
                writer: writer.map(Into::into),
                level,
                since: since.clone(),
                from: from.clone(),
                unknown_: u(),
            };
            let page = client.logs(&run.options(), req);
            let page = page.map_err(|e| run.failed(&e))?;
            lost = lost.saturating_add(page.lost);
            for line in page.lines.iter() {
                let record = Record::row(&run.asked().columns, |column| match column.name {
                    "time" => time(line.time.as_ref()),
                    "level" => terms::field(LEVEL, line.level.0),
                    "writer" => Field::Octets(line.writer.as_bytes()),
                    "text" => Field::Octets(line.text.as_bytes()),
                    _ => Field::Lacks,
                });
                run.row(record)?;
            }
            let next = page.next.clone();
            run.flow()?;
            let before = from.as_ref().map(|place| place.after);
            match next {
                None if lost > 0 => return Err(warned(LOST_LINES)),
                None => return Ok(()),
                Some(next) if before.is_none_or(|before| next.after > before) => {
                    from = Some(next);
                }
                Some(_) => return Err(said(NO_SENSE)),
            }
        }
    })
}

/// The moment that somebody means. A date alone begins at midnight, and a time
/// alone is one of today.
fn since<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    when: &When,
) -> Result<Moment, Halt> {
    let date = match when.date {
        Some(date) => date,
        None => {
            run.step()?;
            run.date().ok_or_else(|| said(NO_TODAY))?.date
        }
    };
    let time = when.time.unwrap_or(aspis_words::when::Time {
        hour: 0,
        minute: 0,
        second: 0,
    });
    Ok(Moment { date, time })
}

/// Shuts the node down, or starts it again. Who asks may do it, or hears it
/// before the question.
pub fn shut<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let again = run.asked().has("r");
    let mut client = client(run, "shutdown")?;
    if !run.asked().has("nq") {
        run.ask(if again { SHUT_AND_START } else { SHUT })?;
    }
    let opts = run.sends(if again { &[b"-r"] } else { &[] })?;
    let kind = if again {
        types::Kind::Reset
    } else {
        types::Kind::Off
    };
    let req = methods::shutdown::Request {
        kind,
        unknown_: u(),
    };
    let sent = client.shutdown(&opts, req);
    sent.map_err(|e| run.failed(&e))?;
    run.did();
    Ok(())
}
