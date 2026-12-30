// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's client (C30a; ADR 0016). It is everybody whom
//! that service knows, by one grant for each: the realm ceremony, three
//! writers, a replica and a network server. It verifies all signatures itself,
//! so it is in the program only with the feature `authz`.
//!
//! - [`realm`] is the behavior: what happens, in its order.
//! - [`again`]: a disk that boots a second time, or in another machine.
//! - [`founder`]: whoever founds a realm for others, and changes it for them,
//!   only with the feature `chain`.
//! - [`asked`]: a node whose realm a person founded.
//! - [`full`]: the largest sets, on a tree near its limit.
//! - [`power`]: many sets, for a loss of power at each write.
//! - [`papers`]: the realm's certificates, by the committed test root.
//! - [`founding`]: the ceremony's part, with the real ceremony's library.
//! - [`sets`]: what the writers send, and how a set is sent.
//! - [`reads`]: the replica, a certificate's status and the audit log.

mod again;
pub mod asked;
#[cfg(feature = "chain")]
pub mod founder;
pub mod founding;
mod full;
pub mod papers;
mod power;
mod reads;
pub mod realm;
pub mod sets;

extern crate alloc;

#[cfg(feature = "login")]
pub use again::hex;
use alloc::vec;

use aspis_interfaces::aspis::authz::v1::{self as authz, methods, types::Phase};
use aspis_rt::window::Copier;
use aspis_session::{Binder, Buffer, Long, Rt, Session, Want};
use idl_rt::{
    channel::CallOptions,
    error::{ErrorKind, RpcError},
    meta::InterfaceMeta,
    view::{Str, Unknown},
};

use crate::{Process, limit, sleep_ms, until_ms};

/// How long a call may take: the service's longest turn, and that of the turn
/// before it (`aspis_authz::limits::LONGEST_TURN_MS`).
const CALL_MS: u64 = 100_000;
/// How often something is looked at, and how often at the most: for 100 s.
const LOOK_MS: u64 = 250;
const LOOKS: u32 = 400;

/// The longest answer: a certificate, or a part of 8,192 octets.
const ANSWER: usize = 12_288;
const PAGE: usize = 4_096;

/// The longest request of a writer.
const SET: usize = 8_192;

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

fn opts() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

/// A session by one of the grants, whose requests may have `BUF` octets. While
/// the service starts again there is none, and this asks until there is.
pub fn bound<'p, const BUF: usize>(
    p: &mut Process<'p, '_>,
    grant: &str,
    interface: &'static InterfaceMeta,
    groups: Option<&[Str<'_>]>,
) -> Session<'p, Rt, BUF> {
    let mut binder = Binder::new(p.caller, p.named(grant));
    let want = Want {
        groups,
        // The service writes the grant's own label into its log, not this.
        ..Want::all(interface, "whoever")
    };
    let mut looks = 0;
    let mut session = loop {
        match binder.bind_with::<BUF>(&want, limit()) {
            Ok(session) => break session,
            Err(e) if looks >= LOOKS => panic!("no session with {grant}: {e:?}"),
            Err(_) => looks += 1,
        }
        sleep_ms(LOOK_MS);
    };
    let pages = BUF.div_ceil(PAGE) as u64;
    let memory = p.memory(pages);
    let window = p.map(memory, pages);
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, memory, window) {
        Ok(buffer) => buffer,
        Err(e) => panic!("no buffer: {e:?}"),
    };
    let long = Long {
        copier: Copier::new(p.addresses((ANSWER / PAGE + 1) as u64)),
        answer: vec![0; ANSWER].leak(),
        out: Some(out),
    };
    assert!(session.set_long(Some(long)).is_none(), "it had one");
    session
}

/// A session of `aspis.authz`.
type Client<'p, const BUF: usize> = authz::Client<Session<'p, Rt, BUF>>;

fn client<'p, const BUF: usize>(p: &mut Process<'p, '_>, grant: &str) -> Client<'p, BUF> {
    let channel = bound(p, grant, &authz::META, None);
    authz::Client { channel }
}

/// What `status` says, as far as this test looks at it.
#[derive(Clone, Copy, Debug)]
struct Status {
    phase: Phase,
    attention: u32,
    realm: Option<[u8; 32]>,
    epoch: u64,
    signed: u64,
    generation: u32,
    crl_number: u64,
}

fn status<const BUF: usize>(client: &mut Client<'_, BUF>) -> Status {
    match still(client) {
        Some(status) => status,
        None => panic!("the service's run has ended"),
    }
}

/// The same, or none if the service's run has ended.
fn still<const BUF: usize>(client: &mut Client<'_, BUF>) -> Option<Status> {
    let mut options = opts();
    loop {
        let req = methods::status::Request { unknown_: u() };
        options = match client.status(&options, req) {
            Ok(s) => {
                return Some(Status {
                    phase: s.phase,
                    attention: s.attention.0,
                    realm: s.realm,
                    epoch: s.epoch,
                    signed: s.signed_epoch,
                    generation: s.generation,
                    crl_number: s.crl_number,
                });
            }
            Err(e) => match (&e.kind, e.sent) {
                (ErrorKind::Rpc(RpcError::Indeterminate(_)), Some(sent)) => {
                    CallOptions::again(sent)
                }
                _ => return None,
            },
        };
    }
}

/// Asks until this holds.
fn until<const BUF: usize>(
    client: &mut Client<'_, BUF>,
    what: &str,
    holds: impl Fn(&Status) -> bool,
) -> Status {
    for _ in 0..LOOKS {
        let status = status(client);
        if holds(&status) {
            return status;
        }
        sleep_ms(LOOK_MS);
    }
    panic!("not {what}: {:?}", status(client));
}
