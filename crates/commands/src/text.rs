// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Text that is put together, where a lack of memory is an answer and no end of
//! the program.

use alloc::string::String;
use core::fmt;

use aspis_words::NoMemory;

/// Takes what `write!` writes, behind the text that is there:
/// `write!(To(&mut text), "{x}")?`.
pub struct To<'t>(pub &'t mut String);

impl To<'_> {
    /// What `write!` calls.
    pub fn write_fmt(&mut self, what: fmt::Arguments<'_>) -> Result<(), NoMemory> {
        struct Room<'t>(&'t mut String);

        impl fmt::Write for Room<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.0.try_reserve(text.len()).map_err(|_| fmt::Error)?;
                self.0.push_str(text);
                Ok(())
            }
        }

        fmt::write(&mut Room(self.0), what).map_err(|fmt::Error| NoMemory)
    }
}

/// The same as a text of its own: `text!("{x}")?`.
macro_rules! text {
    ($($what:tt)*) => {{
        let mut to = alloc::string::String::new();
        write!($crate::text::To(&mut to), $($what)*).map(|()| to)
    }};
}
pub(crate) use text;
