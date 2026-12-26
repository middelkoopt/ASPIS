// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The console's letters in their three sizes, which are in the program
//! (ADR 0034). Both threads have them: the one to draw, and the other to know
//! how large a cell of the console is.

use aspis_svg::Console;
use glyph_atlas::Atlas;

pub type Letters = Console<'static>;

/// `cargo xtask` makes the atlases from the fonts, and says where they are.
macro_rules! atlas {
    ($height:literal) => {
        include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-", $height, ".bin"))
    };
}

static ATLASES: [&[u8]; 3] = [atlas!("16"), atlas!("24"), atlas!("32")];

pub fn letters() -> Letters {
    let atlases = ATLASES.map(|octets| match Atlas::parse(octets) {
        Ok(a) => a,
        Err(e) => panic!("an atlas: {e:?}"),
    });
    match Console::new(atlases) {
        Some(c) => c,
        None => panic!("the console's cells are too large"),
    }
}
