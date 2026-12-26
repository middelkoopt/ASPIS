// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 9: what the realm's provider starts with, the first administrator and
//! the hash of their code, is stored on the node. **It comes before the realm
//! does.** The other way round, a crash could leave a realm that nobody can
//! ever log in to.
//!
//! What an earlier run stored is replaced. It is of no use without a realm.

use aspis_log::fixed;

use super::{
    cx::Cx,
    end::{Service, Stop},
    keys::secret,
    limits::TRIES,
    look::Looked,
};
use crate::{
    code::Code,
    ids::Ids,
    world::{FirstLogin, Point, StoreError, World},
};

/// **The proof that the first login is stored.** Only [`store`] makes one, and
/// nothing is handed in without one.
pub(super) struct Stored(());

/// Step 9. It takes the code, whose last copy in the open ends here.
pub(super) fn store<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    ids: &Ids,
    code: Code,
) -> Result<Stored, Stop> {
    // The same for every try, so that a late one changes nothing.
    let key = secret(cx)?;
    let first = FirstLogin {
        node: &looked.node,
        administrator: &ids.administrator,
        code: &code,
        made: cx.date()?,
        key: &key,
    };
    let until = cx.until(cx.limits.commit)?;
    for _ in 0..TRIES {
        let done = cx.call_before(Service::Store, until, |w, until| {
            w.first_login(&first, until)
        })?;
        match done {
            Ok(()) => {
                fixed!(
                    cx,
                    INFO,
                    "the first administrator can log in with the code, once there is a realm"
                );
                return Ok(Stored(()));
            }
            // Nobody knows whether it is there, so it is stored again.
            Err(StoreError::Unfinished) => cx.rest(Point::Keys),
            Err(error) => return Err(Stop::Store(error)),
        }
    }
    Err(Stop::Store(StoreError::Unfinished))
}
