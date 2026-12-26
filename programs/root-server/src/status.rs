// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.status`: how the entries are doing (C39a). P serves it beside
//! `aspis.root` ([`crate::shutdown`]), and B tells it what the plan has
//! ([`show`]). What an answer says is `aspis_boot::status`'s.
//!
//! **An answer waits for nobody.** P reads the entries' cells, which B writes
//! each time it goes round. So a person who asks often costs P's share alone,
//! 1 ms in each 100, which the power key's call may then have to wait for once.

use aspis_boot::ENTRIES;
use aspis_boot::manifest::consts::MAX_CONDITIONS;
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::Plan;
use aspis_boot::status::{ROOM, page};
use aspis_interfaces::aspis::status::v1::Server;
use aspis_interfaces::aspis::status::v1::{errors::Error, methods::entries};
use aspis_rt::handoff::Handoff;
use aspis_rt::slots::CSlot;
use idl_rt::channel::{Ctx, Fail};
use idl_rt::view::Unknown;

use crate::boot::now;
use crate::cells::TABLE;
use crate::entry::{Names, conditions, names};

/// B, each time it goes round: shows every entry as the plan has it.
pub fn show(plan: &Plan) {
    let now = now();
    for n in 0..ENTRIES {
        if let (Some(row), Some(view)) = (TABLE.row(n), plan.view(n)) {
            row.show(view, now);
        }
    }
}

/// What the manifest says.
struct Known {
    names: Names,
    conditions: [&'static str; MAX_CONDITIONS as usize],
}

static KNOWN: Handoff<Known> = Handoff::new();

/// B: tells P what the manifest says, before the first entry starts.
pub fn know(m: &Manifest<'static>) {
    let known = Known {
        names: names(m),
        conditions: conditions(m),
    };
    if KNOWN.put(known).is_err() {
        panic!("the thread that shows the entries was told the manifest twice");
    }
}

/// P's part that answers.
pub struct Status {
    known: Option<Known>,
    /// Where an answer's entries are written.
    room: [u8; ROOM],
}

impl Status {
    pub const fn new() -> Status {
        Status {
            known: None,
            room: [0; ROOM],
        }
    }
}

impl Server for Status {
    type Cap = CSlot;

    fn entries<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: entries::Request<'a>,
    ) -> Result<entries::Reply<'a>, Fail<'a, Error<'a>>> {
        self.known = self.known.take().or_else(|| KNOWN.take());
        // Whoever asks was started after B told it.
        let (names, conditions) = match &self.known {
            Some(k) => (&k.names[..], &k.conditions[..]),
            None => (&[][..], &[][..]),
        };
        let names = aspis_boot::status::Names {
            entries: names,
            conditions,
        };
        let (entries, next) = page(req.from, names, |n| TABLE.row(n), &mut self.room);
        Ok(entries::Reply {
            entries,
            next,
            unknown_: Unknown::default(),
        })
    }
}
