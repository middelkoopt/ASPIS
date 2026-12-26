// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm, ASPIS's display manager, decides, without a screen, a kernel or a
//! clock (C46a; ADR 0011).
//!
//! - [`pads`]: the pads, the programs that run in them, and what each may do.
//! - [`typed`]: the keys of a program that takes them itself.
//! - [`errands`]: what dm asks of managers for whoever is logged in, on a
//!   second thread, so that the first never waits.
//! - [`serve`]: `aspis.pad/1`, which programs call.
//! - [`windows`]: where windows are, and which one has the focus.
//! - [`look`]: every color and every size.
//! - [`limits`]: every bound, with its reason.
//!
//! **People type passphrases into the wrong line.** So nothing here logs what
//! somebody typed, no `Debug` shows it, and it is wiped when it ends.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod errands;
pub mod limits;
pub mod look;
pub mod pads;
mod rate;
pub mod serve;
pub mod typed;
pub mod windows;
