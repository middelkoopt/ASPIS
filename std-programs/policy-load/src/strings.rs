// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The strings of a policy's text, before Cedar gets it.
//!
//! **Cedar 4.16.0 keeps a copy of the whole string for each mistake in it,**
//! and then another. A carriage return that stands for itself in a string is a
//! mistake, and no word: 10,000 octets of them would have taken 200 MB, and the
//! longest text more than 4 GB. So the first mistake ends it here. Nothing is
//! lost, since Cedar refuses a text for one, too.
//!
//! What a string and a mistake are is Cedar's to say. This says the same, and
//! `tests/load.rs` holds it to Cedar.

use crate::{PATTERNS, Refused, start_of};

/// Refuses a text with a mistake in a string.
///
/// `\*` is a mistake or not: it stands for a star in the pattern of a `like`,
/// and for nothing anywhere else, and only Cedar's tree says which it is. So a
/// string that has one may be as long as a pattern may. Then Cedar's copies are
/// few and short, since each `\*` is two signs.
pub(crate) fn check(text: &str) -> Result<(), Refused> {
    let mut rest = text;
    while let Some(at) = rest.find(['"', '/']) {
        if let Some(comment) = rest[at..].strip_prefix("//") {
            let end = comment.find(['\n', '\r']).unwrap_or(comment.len());
            rest = &comment[end..];
        } else if let Some(string) = rest[at..].strip_prefix('"') {
            rest = behind(string)?;
        } else {
            rest = &rest[at + 1..];
        }
    }
    Ok(())
}

/// What comes behind a string, which begins behind its first quotation mark.
fn behind(string: &str) -> Result<&str, Refused> {
    let mut chars = string.chars();
    // Characters that it stands for, and whether a `\*` is one of them.
    let (mut all, mut star) = (0, false);
    loop {
        let from = chars.as_str();
        let c = chars.next();
        let good = match c {
            Some('"') if star && all > PATTERNS => return Err(Refused::LongPatterns(all)),
            Some('"') => return Ok(chars.as_str()),
            Some('\\') if from.starts_with(r"\*") => {
                star = true;
                chars.next().is_some()
            }
            Some('\\') => is_escape(&mut chars),
            Some(c) => c != '\r',
            // It never ends, so it is no string, and there is none behind it.
            None => return Ok(""),
        };
        if !good {
            let end = from.len() - chars.as_str().len();
            let what = from[..end].escape_debug().to_string();
            // Its own backslash as it is written.
            let what = what.replace(r"\\", r"\");
            let why = start_of(format_args!("no string has `{what}` in it"));
            return Err(Refused::Unreadable(why));
        }
        all += 1;
    }
}

/// Whether an escape comes behind a `\`, by the rules of Rust's strings.
fn is_escape(chars: &mut std::str::Chars<'_>) -> bool {
    match chars.next() {
        Some('n' | 'r' | 't' | '0' | '\\' | '\'' | '"') => true,
        // One of ASCII, in two digits.
        Some('x') => {
            let mut digit = || chars.next().and_then(|c| c.to_digit(16));
            digit().is_some_and(|high| high < 8) && digit().is_some()
        }
        Some('u') => is_character(chars),
        // The end of the line too, which no string of Cedar's may have here.
        _ => false,
    }
}

/// Whether `{…}` comes, with the number of a character: up to six digits, and
/// `_` anywhere but in front.
fn is_character(chars: &mut std::str::Chars<'_>) -> bool {
    if chars.next() != Some('{') {
        return false;
    }
    let (mut number, mut digits) = (0, 0);
    loop {
        match chars.next() {
            Some('}') => return digits > 0 && char::from_u32(number).is_some(),
            Some('_') if digits > 0 => {}
            Some(c) => match c.to_digit(16) {
                Some(digit) if digits < 6 => {
                    number = number * 16 + digit;
                    digits += 1;
                }
                _ => return false,
            },
            None => return false,
        }
    }
}
