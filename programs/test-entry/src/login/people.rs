// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person gets at `aspis.people/1`, the provider's other interface,
//! with the tokens of their login: which logins they have, and an
//! administrator the realm's accounts.

use aspis_interfaces::aspis::people::v1::{self as people, methods as m, types::AccountState};
use aspis_object_id::{ObjectId, well_known};
use aspis_session::{Rt, Session, TokenBinder, Want, shown::NotShown};
use idl_rt::view::{Str, Unknown};

use super::tokens::Tokens;
use crate::{
    Process,
    authz::papers::need,
    pdp::{
        By,
        p_buys::options,
        shows::{Dated as _, binder},
    },
    sleep_ms, until_ms,
};

/// How long the provider may take to give a session: it asks the decision
/// point.
const BIND_MS: u64 = 100_000;

/// Binds the realm's people.
pub struct People<'p>(TokenBinder<'p, Rt>);

/// What a person is told about themself.
pub struct Me {
    pub person: ObjectId,
    pub logins: usize,
}

type Client<'p> = people::Client<Session<'p, Rt>>;

impl<'p> People<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        Self(binder(p, "people"))
    }

    /// A session with this group at the date `now`.
    fn with(&mut self, group: &'static str, by: &mut Tokens<'_>, now: u64) -> Client<'p> {
        let groups = [Str::Borrowed(group)];
        let want = Want {
            object: Some(well_known::people_type().octets()),
            groups: Some(&groups),
            ..Want::all(&people::META, "user")
        };
        let end = By::ms(BIND_MS);
        loop {
            by.at(now);
            let retry = match self.0.bind(&want, by, until_ms(BIND_MS)) {
                Ok(bound) => {
                    let mut channel = bound.session;
                    channel.set_auto_retries(0);
                    return people::Client { channel };
                }
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) if !end.is_over() => ns / 1_000_000,
                Err(e) => panic!("no session with the realm's people for {group}: {e:?}"),
            };
            sleep_ms(retry.clamp(10, 1_000));
        }
    }

    pub fn me(&mut self, by: &mut Tokens<'_>, now: u64) -> Me {
        let mut client = self.with("me", by, now);
        let req = m::me::Request {
            after: None,
            unknown_: Unknown::default(),
        };
        let me = need("who one is", client.me(&options(), req));
        Me {
            person: ObjectId::from_octets(me.person),
            logins: me.logins.iter().count(),
        }
    }

    /// How many accounts the realm has, and how many of them are active.
    pub fn accounts(&mut self, by: &mut Tokens<'_>, now: u64) -> (usize, usize) {
        let mut client = self.with("see", by, now);
        let req = m::accounts::Request {
            after: None,
            unknown_: Unknown::default(),
        };
        let page = need("the realm's accounts", client.accounts(&options(), req));
        assert!(!page.more, "a page is enough");
        let active = page.accounts.iter();
        let active = active.filter(|a| a.state == AccountState::ACTIVE).count();
        (page.accounts.iter().count(), active)
    }
}
