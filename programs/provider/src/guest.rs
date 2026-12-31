// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **A second person in a trial realm,** in a test build alone, and only with the
//! kernel's argument `root.provider.guest=1` (C46a, step L9). A new realm has its
//! first administrator and nobody else, and no command makes a person yet (step
//! L10 of the login's plan brings it, and this module goes then).
//!
//! The account is [`NAME`]'s, who is in no group, so that every right that they
//! have is one that everybody has. It is made as `aspis_provider::manage` makes
//! any: a slot, a record in the realm's tree, and a one-time code. Two things
//! differ, both in [`crate::measure`], and only while the account is made:
//!
//! - **The policy decision point isn't asked.** It would refuse, since no policy
//!   that ships has an action for this. The realm's first administrator counts as
//!   whoever asked.
//! - **The code isn't drawn.** It is [`CODE`], which everybody can read here.
//!
//! A person whose code has ended without use gets it anew, for a trial realm that
//! is kept for longer.

use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use aspis_driver::Process;
use aspis_log::fixed;
use aspis_object_id::ObjectId;
use aspis_provider::{Outside, Provider, manage::NotDone, rows::Rows};

use crate::record::LOG;

/// What `check-production` looks for.
pub const MARKER: &[u8; 21] = b"ASPIS-PROVIDER-GUEST!";
/// Kept in a loaded segment of every program that has this module.
#[used]
static KEPT: [u8; 21] = *MARKER;

/// Who it is. `xtask/src/login_window.rs` has the same, and says it to whoever
/// tries the login.
const NAME: &str = "bob";
/// Their one-time code: 6775-6573-7420-6f66-2061-2074-7269-616c.
pub const CODE: [u8; 16] = *b"guest of a trial";

/// Whether the account is made at this moment.
static MAKES: AtomicBool = AtomicBool::new(false);

pub fn is_made_now() -> bool {
    MAKES.load(Relaxed)
}

/// What is left to do.
pub struct Guest {
    waits: bool,
}

impl Guest {
    pub fn of(p: &Process<'_, '_>) -> Guest {
        Guest {
            waits: p.text("guest") == "1",
        }
    }

    /// Makes the account as soon as it can be made. It is called again and again.
    pub fn turn<O: Outside>(&mut self, provider: &mut Provider<O>) {
        if !self.waits || !provider.serves() {
            return;
        }
        // Without a date no code is made: it has an end.
        let Some(date) = provider.outside_mut().date() else {
            return;
        };
        let Some((first, guest)) = who(provider.rows(), date) else {
            return;
        };
        MAKES.store(true, Relaxed);
        let done = make(provider, &first, guest);
        MAKES.store(false, Relaxed);
        match done {
            Ok(is_new) => {
                self.waits = false;
                let is_new = u64::from(is_new);
                fixed!(
                    LOG,
                    NOTICE,
                    "a test's second person is there, new: {}",
                    is_new
                );
            }
            // The tree isn't there yet, or something doesn't answer.
            Err(_) => {}
        }
    }
}

/// The first administrator, whose code is from nobody, and the guest, if they have
/// an account, with whether their code has ended before they used it.
fn who(rows: &Rows, date: i64) -> Option<(ObjectId, Option<(ObjectId, bool)>)> {
    let mut first = None;
    let mut guest = None;
    for (_, row) in rows.people() {
        let Some(code) = &row.code else {
            continue;
        };
        match code.by {
            None => first = first.or(Some(row.id)),
            Some(_) => {
                let is_over = row.passphrase.is_none() && code.is_over(date);
                guest = guest.or(Some((row.id, is_over)));
            }
        }
    }
    Some((first?, guest))
}

/// Whether anything had to be done.
fn make<O: Outside>(
    provider: &mut Provider<O>,
    first: &ObjectId,
    guest: Option<(ObjectId, bool)>,
) -> Result<bool, NotDone> {
    match guest {
        None => provider.create_person(first, NAME).map(|_| true),
        Some((guest, true)) => provider.make_code(first, &guest).map(|_| true),
        Some((_, false)) => Ok(false),
    }
}
