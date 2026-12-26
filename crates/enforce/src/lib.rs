// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an object's manager does with tokens and permits (ADR 0099; ADR 0072,
//! rules 1, 3 and 4; ADR 0085, rule 8). [`Enforcer`] is an
//! [`Authorizer`](aspis_call::authorize::Authorizer) for a server that asks
//! who its client is: a policy enforcement point.
//!
//! **A bind, in this order:**
//!
//! 1. The grant's bounds. Tokens never widen a grant.
//! 2. Without credentials it is refused, unless the grant's role is on the
//!    server's own list of clients below the bootstrap line.
//! 3. The workload identity token and the access token are checked, or
//!    remembered.
//! 4. The proof is checked, and noted as used **before** anybody else is
//!    asked. So a bind that fails uses it up too.
//! 5. The policy decision point is asked about `discover` and each method of
//!    the groups. The time tells nobody which of them was denied.
//! 6. The session is tagged with everything that the answer rests on.
//!
//! **While a session lives** the manager follows the authorization tree. A
//! session whose path was newly revoked ends at once, but for one case: if all
//! that was revoked is principals that an attribute of the object names, such
//! as its owner, the manager asks again. It asks again too about each session
//! for which something else changed, and when a permit ends by itself. While
//! it asks, the session does nothing. Without an answer it ends
//! ([`limits::ANSWER`]), and so it does with its tokens, and when nobody
//! confirms the tree any more. For how long that may go on, the realm chooses
//! ([`Newest::staleness`]).
//!
//! **Whatever isn't sure means no.** A policy decision point that is away lets
//! nobody new in. An open session for which nothing changed goes on until its
//! own end.
//!
//! **The library has one thread,** its server's, and waits for no more than
//! one call at a time in [`tend`](aspis_call::authorize::Authorizer::tend). It
//! has no clock, draws nothing and knows no kernel: [`Node`], [`Pdp`] and
//! [`Things`] are all it sees. With the feature `client`, [`client`] has the
//! first two for a program on ASPIS.
//!
//! What it doesn't do yet: a bind from another node is refused, and so is a
//! session of an object that has no ID.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ask;
#[cfg(feature = "client")]
pub mod client;
mod enforcer;
pub mod limits;
mod paths;
mod pdp;
mod tokens;

pub use enforcer::{Bearer, Config, Counts, Enforcer};
pub use limits::Bounds;
pub use paths::principal;
pub use pdp::{Away, Fates, Heard, Newest, Node, Pdp, Placer, Realm, Things};
