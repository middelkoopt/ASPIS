// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands of ASPIS's shell that ask a server (C87, step dm 5; ADR 0105,
//! proposed), and what runs a typed line of them.
//!
//! **A command is written as if it were a program of its own,** since it is to
//! become one. It reaches nothing of the shell's, and can't: this crate doesn't
//! depend on any shell.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

extern crate alloc;

pub mod limits;
