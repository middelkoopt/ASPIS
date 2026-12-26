// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The search for secrets in what a run leaves behind: its log, its end, the
//! ceremony's disk and the node's own. It looks for each half of a secret, as
//! octets, in hexadecimal digits of both cases, and in the written form of a
//! code, `xxxx-xxxx`.

use std::sync::LazyLock;

use super::{Node, Outcome, scheme};

/// What is looked for, by its first octet.
pub struct Needles(Vec<Vec<Vec<u8>>>);

impl Needles {
    pub fn of<'a>(secrets: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut all = Self(vec![Vec::new(); 256]);
        for secret in secrets {
            // Half of one is too much already.
            for half in secret.chunks(secret.len() / 2) {
                let digits: String = half.iter().map(|octet| format!("{octet:02x}")).collect();
                let groups: Vec<_> = digits.as_bytes().chunks(4).collect();
                let written = groups.join(&b'-');
                for form in [
                    half.to_vec(),
                    digits.to_uppercase().into_bytes(),
                    digits.into_bytes(),
                    written.to_ascii_uppercase(),
                    written,
                ] {
                    all.0[usize::from(form[0])].push(form);
                }
            }
        }
        all
    }

    /// Where one of them is.
    pub fn find(&self, octets: &[u8]) -> Option<usize> {
        (0..octets.len()).find(|at| {
            let rest = &octets[*at..];
            let like = &self.0[usize::from(rest[0])];
            like.iter().any(|needle| rest.starts_with(needle))
        })
    }
}

/// The private halves of all test keys, which the node's keys are of.
static KEYS: LazyLock<Needles> = LazyLock::new(|| {
    let keys = (0..scheme::PUBLIC.len()).map(|n| scheme::private(n).octets()[..32].to_vec());
    let keys: Vec<_> = keys.collect();
    Needles::of(keys.iter().map(|key| &key[..]))
});

pub fn are_in_no_line(node: &Node, outcome: &Outcome) {
    let own = Needles::of(node.secrets.iter().map(|secret| &secret[..]));
    let mut lines = node.log.clone();
    lines.push(format!("{outcome:?}"));
    if let Outcome::Over(end) = outcome {
        lines.push(end.to_string());
    }
    for line in &lines {
        for needles in [&*KEYS, &own] {
            assert_eq!(needles.find(line.as_bytes()), None, "a secret in the log");
        }
    }
}

/// The recovery key, the code and the emergency secret are in the open on
/// neither disk.
pub fn are_on_no_disk(node: &Node) {
    let own = Needles::of(node.secrets.iter().map(|secret| &secret[..]));
    let is_not_on = |octets: &[u8], what: &str| {
        assert_eq!(own.find(octets), None, "a secret on {what}");
    };
    for usb in [Some(&node.usb), node.taken_out.as_ref()]
        .into_iter()
        .flatten()
    {
        is_not_on(&usb.durable, "the ceremony's disk");
        if usb.written != usb.durable {
            is_not_on(&usb.written, "the ceremony's disk");
        }
    }
    let sim = node.machine.see();
    sim.disk
        .slot
        .iter()
        .for_each(|slot| is_not_on(slot, "the node's disk"));
    for pages in sim.disk.objects.values() {
        is_not_on(pages.as_flattened(), "the node's disk");
    }
    for object in node.files.look().durable.values() {
        let pages = 0..object.size() as usize / 4_096;
        pages.for_each(|n| is_not_on(object.page(n), "the node's disk"));
    }
    for object in node.logins.values() {
        is_not_on(object, "the node's disk");
    }
}
