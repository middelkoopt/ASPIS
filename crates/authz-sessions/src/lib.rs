// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's sessions (C30a, step 5): what it serves, and
//! what it asks of its servers. It is to [`aspis_authz`] what
//! `aspis-key-sessions` is to the key service's logic. The program joins it
//! with its memory, its log and its loop.
//!
//! **Each call has its own limit,** which the service computes from its turn.
//! It is made apart from the request that the thread serves, so a client's
//! hurry can't leave a change half known.
//!
//! **An answer that got lost is an unknown outcome.** A change is said not to
//! be made only when the storage server says so, or when the kernel says that
//! the server never got the message.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod files;
mod keys;
mod link;
mod maps;
mod outside;
pub mod wire;

pub use files::{Grants, NUMBERS, Stored};
pub use keys::{KeyGrants, Keys, ROOM, ROOM_PAGES};
pub use link::now;
pub use maps::{Mapped, Maps, PAGES, PLACES, SEGMENTS_OPEN};
pub use outside::Outside;
