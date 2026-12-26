// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Text that is put together, where a lack of memory is an answer and no end of
//! the program.

use alloc::string::String;
use core::fmt;

use aspis_words::NoMemory;

struct To<'t>(&'t mut String);

impl fmt::Write for To<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.try_reserve(text.len()).map_err(|_| fmt::Error)?;
        self.0.push_str(text);
        Ok(())
    }
}

/// Writes behind what is there: `add(&mut to, format_args!("{x}"))`.
pub fn add(to: &mut String, what: fmt::Arguments<'_>) -> Result<(), NoMemory> {
    fmt::write(&mut To(to), what).map_err(|fmt::Error| NoMemory)
}

/// The same as a text of its own.
pub fn text(what: fmt::Arguments<'_>) -> Result<String, NoMemory> {
    let mut to = String::new();
    add(&mut to, what)?;
    Ok(to)
}
