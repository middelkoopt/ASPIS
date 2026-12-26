// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What Tab does. It asks what `ld` or `pst` would ask, with the rights of the
//! person, changes nothing, and has [`TAB`](crate::limits::TAB) for all. What it
//! has found by then it uses.
//!
//! - One choice, or a part that all have in common, goes into the input line.
//! - Otherwise the choices are written below, as they can be typed.
//!
//! **A name can have any octets,** and what stands in the line then reads back as
//! that name (`aspis_words::complete`).

use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

use aspis_commands::{
    find,
    path::whole,
    world::{Ask, World},
};
use aspis_interfaces::aspis::{directory::v1 as directory, node::v1 as node};
use aspis_session::{Kernel, Until};
use aspis_words::{
    NoMemory,
    complete::{Choice, Put, Under, Wanted, put, under},
    screen::{Kind, Line, Span, width},
    shell::SHELL,
};

use crate::{hands::Hands, limits::FOUND};

/// Between two choices in a row.
const GAP: usize = 3;

/// The names that somebody else has, each with whether it is a directory.
type Found = Vec<(Vec<u8>, bool)>;

/// What a Tab has done, for the tests.
pub struct Input<'i> {
    pub number: u64,
    pub text: &'i str,
    pub cursor: usize,
    pub columns: usize,
    pub until: u64,
}

/// Completes the input line, or shows the choices. Without memory it does
/// nothing, since the person can go on typing.
pub fn complete<K: Kernel>(hands: &mut Hands<'_, K>, input: &Input<'_>, directory: &[u8]) {
    let Ok(Some(put)) = choose(hands, input, directory) else {
        return;
    };
    // If a stop came, it isn't wanted any more. If its time is over, it is.
    if hands.is_stopped_by_person() {
        return;
    }
    if let Some(change) = &put.change {
        hands.complete(input.number, change);
    } else if !put.shown.is_empty()
        && let Ok(lines) = rows(&put, input.columns)
    {
        let _ = hands.write(&lines);
    }
}

fn choose<K: Kernel>(
    hands: &mut Hands<'_, K>,
    input: &Input<'_>,
    directory: &[u8],
) -> Result<Option<Put>, NoMemory> {
    let Some(under) = under(input.text, input.cursor, &SHELL)? else {
        return Ok(None);
    };
    let mut choices = Vec::new();
    let found;
    if let Some(known) = under.known() {
        choices.try_reserve_exact(known.len())?;
        choices.extend(known.iter().map(|name| Choice {
            name: name.as_bytes(),
            is_directory: false,
        }));
    } else {
        found = asks(hands, &under, directory, Until::At(input.until))?;
        choices.try_reserve_exact(found.len() + 1)?;
        choices.extend(found.iter().map(|(name, is_directory)| Choice {
            name,
            is_directory: *is_directory,
        }));
        if under.wanted == Wanted::Server {
            // It has a log and is no server.
            choices.push(Choice {
                name: b"kernel",
                is_directory: false,
            });
        }
    }
    put(input.text, &under, &choices).map(Some)
}

fn asks<K: Kernel>(
    hands: &mut Hands<'_, K>,
    under: &Under,
    directory: &[u8],
    until: Until,
) -> Result<Found, NoMemory> {
    let mut found = Found::new();
    // Without memory it has what it has.
    let mut each = |name: &[u8], is_directory: bool| {
        let mut copy = Vec::new();
        if found.len() >= FOUND
            || found.try_reserve(1).is_err()
            || copy.try_reserve_exact(name.len()).is_err()
        {
            return false;
        }
        copy.extend_from_slice(name);
        found.push((copy, is_directory));
        true
    };
    match under.wanted {
        Wanted::Entry => {
            let path = whole(directory, under.directory())?;
            let ask = Ask {
                object: None,
                interface: &directory::META,
                minimum_minor: 0,
                groups: &["lookup", "list"],
            };
            if let Ok(mut root) = hands.session(&ask, until) {
                root.set_auto_retries(0);
                let (caller, variables) = (hands.caller(), hands.variables());
                find::entries(
                    &caller,
                    root,
                    variables,
                    &path,
                    under.begins(),
                    until,
                    &mut each,
                );
            }
        }
        Wanted::Server => {
            let ask = Ask {
                object: None,
                interface: &node::META,
                minimum_minor: 0,
                groups: &["servers"],
            };
            if let Ok(mut node) = hands.session(&ask, until) {
                node.set_auto_retries(0);
                find::servers(node, until, |name| each(name, false));
            }
        }
        _ => {}
    }
    Ok(found)
}

/// The choices side by side, down and then across, as wide as the pad.
fn rows(put: &Put, columns: usize) -> Result<Vec<Line>, NoMemory> {
    let widest = put.shown.iter().map(|name| width(name)).max().unwrap_or(0);
    let across = ((columns + GAP) / (widest + GAP)).max(1);
    let down = put.shown.len().div_ceil(across);
    let mut lines = Vec::new();
    lines.try_reserve_exact(down + 1)?;
    for row in 0..down {
        let mut line = Vec::new();
        let mut gap = 0;
        for name in put.shown.iter().skip(row).step_by(down) {
            line.try_reserve(2)?;
            if gap > 0 {
                line.push(Span::new(spaces(gap)?, Kind::Plain));
            }
            let mut text = String::new();
            text.try_reserve_exact(name.len())?;
            text.push_str(name);
            line.push(Span::new(text, Kind::Plain));
            gap = widest - width(name) + GAP;
        }
        lines.push(line);
    }
    if put.more > 0 {
        let mut text = String::new();
        text.try_reserve(32)?;
        write!(text, "and {} more", put.more).map_err(|_| NoMemory)?;
        lines.push(alloc::vec![Span::new(text, Kind::Dim)]);
    }
    Ok(lines)
}

fn spaces(count: usize) -> Result<String, NoMemory> {
    let mut text = String::new();
    text.try_reserve_exact(count)?;
    text.extend(core::iter::repeat_n(' ', count));
    Ok(text)
}
