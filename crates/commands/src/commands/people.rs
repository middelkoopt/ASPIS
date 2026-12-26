// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's people: `lusr`.

use alloc::string::String;

use aspis_interfaces::aspis::people::v1::{Client, META, methods};
use aspis_object_id::ObjectId;
use aspis_session::{Kernel, Session};
use aspis_words::{
    NoMemory,
    pipe::{Field, Record},
    when::Moment,
};
use idl_rt::{view::Unknown, wire::Id};

use super::terms::{self, ACCOUNT_STATE};
use crate::{
    run::{Halt, Run, said},
    sentences::NO_SENSE,
    text::{add, text},
    world::World,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Shows who is logged in, or who has an account.
pub fn lusr<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let method = if run.asked().has("me") {
        "me"
    } else if run.asked().has("all") {
        "accounts"
    } else {
        "logins"
    };
    let channel = run.session(&META, None, &[method])?;
    let client = Client { channel };
    match method {
        "me" => me(run, client),
        "accounts" => accounts(run, client),
        _ => logins(run, client),
    }
}

/// The caller's own logins, of which there are at most as many as fit an
/// answer.
fn me<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    mut client: Client<Session<'a, K>>,
) -> Result<(), Halt> {
    let req = methods::me::Request {
        after: None,
        unknown_: u(),
    };
    let me = client.me(&run.options(), req);
    let me = me.map_err(|e| run.failed(&e))?;
    for login in me.logins.iter() {
        row(
            run,
            me.person,
            me.name.as_deref(),
            &login.node,
            login.since.as_ref().map(|since| since.seconds),
        )?;
    }
    run.flow()
}

fn logins<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    mut client: Client<Session<'a, K>>,
) -> Result<(), Halt> {
    let mut after = 0;
    // Each page begins behind the one before.
    loop {
        run.step()?;
        let req = methods::logins::Request {
            after,
            unknown_: u(),
        };
        let page = client.logins(&run.options(), req);
        let page = page.map_err(|e| run.failed(&e))?;
        for login in page.logins.iter() {
            let name = login.name.as_deref();
            row(
                run,
                login.person,
                name,
                &login.node,
                login.since.as_ref().map(|since| since.seconds),
            )?;
        }
        let more = page.more;
        run.flow()?;
        match more {
            None => return Ok(()),
            Some(more) if more > after => after = more,
            Some(_) => return Err(said(NO_SENSE)),
        }
    }
}

fn accounts<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    mut client: Client<Session<'a, K>>,
) -> Result<(), Halt> {
    let mut after: Option<Id> = None;
    // Each page begins behind the one before.
    loop {
        run.step()?;
        let req = methods::accounts::Request {
            after,
            unknown_: u(),
        };
        let page = client.accounts(&run.options(), req);
        let page = page.map_err(|e| run.failed(&e))?;
        let mut last = after;
        for account in page.accounts.iter() {
            if last.is_some_and(|last| account.person <= last) {
                return Err(said(NO_SENSE));
            }
            last = Some(account.person);
            let id = person(account.person)?;
            let name = account.name.as_deref().unwrap_or(&id);
            let record = Record::row(&run.asked().columns, |column| match column.name {
                "name" => Field::Octets(name.as_bytes()),
                "state" => terms::field(ACCOUNT_STATE, account.state.0),
                _ => Field::Lacks,
            });
            run.row(record)?;
        }
        let more = page.more;
        run.flow()?;
        if !more {
            return Ok(());
        }
        if last == after {
            return Err(said(NO_SENSE));
        }
        after = last;
    }
}

/// One without a name is shown by the ID. That is said to be a person's too.
fn person(id: Id) -> Result<String, NoMemory> {
    text(format_args!("{}", ObjectId::from_octets(id)))
}

fn row<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    who: Id,
    name: Option<&str>,
    node: &[u8; 16],
    since: Option<i64>,
) -> Result<(), Halt> {
    let id = person(who)?;
    let name = name.unwrap_or(&id);
    let node = uuid(node)?;
    let since = since.and_then(Moment::from_seconds);
    let record = Record::row(&run.asked().columns, |column| match column.name {
        "name" => Field::Octets(name.as_bytes()),
        "node" => Field::Octets(node.as_bytes()),
        "since" => since.map_or(Field::Lacks, Field::Time),
        _ => Field::Lacks,
    });
    run.row(record)
}

/// A node's authority. No name of a node leads to it yet, so it is shown as it
/// is.
fn uuid(octets: &[u8; 16]) -> Result<String, NoMemory> {
    let mut to = String::new();
    for (n, octet) in octets.iter().enumerate() {
        if matches!(n, 4 | 6 | 8 | 10) {
            add(&mut to, format_args!("-"))?;
        }
        add(&mut to, format_args!("{octet:02x}"))?;
    }
    Ok(to)
}
