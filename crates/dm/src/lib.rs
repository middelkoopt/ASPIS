// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm, ASPIS's display manager, decides, without a screen, a kernel or a
//! clock (C46a; ADR 0011).
//!
//! - [`limits`]: every bound, with its reason.
//!
//! Windows, keys, commands and the picture come in the next step.
//!
//! **People type passphrases into the wrong line.** So nothing here logs what
//! somebody typed, no `Debug` shows it, and it is wiped when it ends.

#![no_std]
#![forbid(unsafe_code)]

pub mod limits;
