// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm ceremony (C35): how a node founds a realm (ADR 0029).
//!
//! - [`disk`]: the four areas of the ceremony's own disk, which hold the
//!   answers, the root key's encrypted file, what is handed over to the
//!   person, encrypted too, and the results.
//! - [`hand_over`]: how the recovery key and the first administrator's code
//!   reach that person and nobody else.
//! - [`questions`]: what the ceremony asks for what it has found, and which
//!   answers count.
//! - [`ids`]: the object IDs that a new realm needs.
//! - [`certificates`]: the realm's first certificates and revocation list,
//!   for the key service to sign.
//! - [`code`]: the code that a person starts with, the first administrator
//!   among them.
//! - [`genesis`]: the first change of the authorization tree, with the
//!   realm's public files beside it.
//! - [`run`]: the steps of a run, in order, with every wait and every
//!   failure.
//! - [`world`]: what a run needs from outside, as traits. The ceremony's
//!   program implements them, and its tests model them.
//!
//! Without the feature `run` there are [`disk`], [`hand_over`] and [`code`]
//! alone, for `cargo xtask found`.
//!
//! The records on the disk are `aspis.ceremony.record/1`'s, whose comments
//! give the format (`interfaces/aspis/ceremony/record/v1.idl`).
//!
//! **It holds no private key,** and two secrets: the root's recovery key and
//! the first administrator's code, in buffers that clear themselves and print
//! nothing. But for [`run`], nothing here draws random octets or reads a clock:
//! both are arguments. So is the enterprise number, since ASPIS has none of its
//! own yet (ADR 0083, rule 9).

#![no_std]
// The disk is anybody's to write (ADR 0068, rule 4): nothing here may index
// out of bounds or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

extern crate alloc;

#[cfg(feature = "run")]
pub mod certificates;
pub mod code;
pub mod disk;
#[cfg(feature = "run")]
pub mod genesis;
pub mod hand_over;
#[cfg(feature = "run")]
pub mod ids;
#[cfg(feature = "run")]
pub mod numbers;
#[cfg(feature = "run")]
pub mod questions;
#[cfg(feature = "run")]
pub mod run;
#[cfg(feature = "run")]
pub mod world;

/// The types of the records on the disk.
pub use aspis_interfaces::aspis::ceremony::record::v1::{consts, types};
