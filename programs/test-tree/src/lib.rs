// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A stand-in for the authorization service, for boot tests of the policy
//! decision point (C32). **It is for test images alone, and nothing that it says
//! may be relied on.** The real service is `programs/authz-server`, and the boot
//! test `chain` has it. This one stays for what that can't do: a client says when
//! there is a tree, which one, and how much of it, and it fits on one core beside
//! the decision point (`xtask/src/boot_test.rs` says it of each row).
//!
//! - [`who`] says who and what is in its realm, and what each epoch changes.
//! - [`realm`] makes the records, the trees and the signed roots.
//! - [`checked`] is the realm in which a manager checks tokens (C39a).
//! - [`founded`] is one that the ceremony founds, with what its policies let
//!   people do (C39a).
//! - [`papers`] has the certificates and the revocation list.
//! - [`site`] answers as `aspis.tree/1` does.
//! - [`tokens`] makes the tokens that a provider and a program would (C39a).
//! - [`worlds`] has other realms, which take most of a policy decision point:
//!   with their [`texts`], and with the [`largest`] question.
//!
//! **Its keys protect nothing.** They are the committed ones of
//! `crates/x509/tests/data`, which everybody can read. So the program's file
//! has [`MARKER`], and `cargo xtask check-production` refuses an image that
//! has it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod checked;
pub mod founded;
pub mod largest;
pub mod papers;
pub mod realm;
pub mod site;
pub mod texts;
pub mod tokens;
pub mod who;
pub mod worlds;

/// In every program that can sign with the keys that everybody knows.
pub static MARKER: [u8; 20] = *b"ASPIS-TEST-TREE-KEYS";
