// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The manager of [`p_shop`] in a realm of the real authorization service. It
//! has the same one thing in a box, whose ID follows from the realm's.

use super::p_shop::{self, Own};
use crate::{
    Process,
    chain::{Cast, Founder},
};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let realm = Founder::new(p).realm().id;
    let cast = Cast::of(&realm);
    let own = Own {
        thing: cast.thing,
        near: cast.near,
    };
    // It has no identity of its own yet, and any ID of the realm will do.
    p_shop::serve(p, crate::authz::realm::person(&realm, 60), own)
}
