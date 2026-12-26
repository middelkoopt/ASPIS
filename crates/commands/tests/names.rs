// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Any name goes out of `ld` and back into every command that takes one,
//! unchanged, on the real name service. A name is any octets but 0 and `/`, and
//! somebody else may have chosen it.

mod common;

use aspis_words::{
    ending::Severity,
    written::{decoded, word},
};
use common::{Rng, runs, town::Town};

/// What makes trouble in a line, in a field or on the screen.
const PARTS: &[&[u8]] = &[
    b" ",
    b"\t",
    b"\n",
    b"\r",
    b"\x1b[2J",
    b"@",
    b"@@",
    b"@:",
    b"@:0a",
    b"@:2f",
    b":",
    b"\"",
    b"'",
    b"|",
    b"$",
    b"$(NODE)",
    b"$(",
    b"^",
    b"-",
    b"-a",
    b"-col",
    b"#",
    b"\\",
    b"?",
    b"*",
    b"~",
    b"..",
    b".",
    b"a",
    b"Z",
    b"0",
    b"\x7f",
    b"\x80",
    b"\xff",
    b"\xc3",
    "\u{e9}".as_bytes(),
    "e\u{301}".as_bytes(),
    "\u{202e}".as_bytes(),
    "\u{200b}".as_bytes(),
    "\u{1f600}".as_bytes(),
    "\u{ad}".as_bytes(),
    "\u{3000}".as_bytes(),
    "\u{2028}".as_bytes(),
    "\u{feff}".as_bytes(),
    "\u{fdd0}".as_bytes(),
    "\u{5d0}".as_bytes(),
];

fn name(rng: &mut Rng) -> Vec<u8> {
    let most = *rng.of(&[1, 2, 6, 20, 255]);
    let len = 1 + rng.below(most);
    let mut name = Vec::new();
    // Each turn adds an octet at least.
    while name.len() < len {
        if rng.below(3) == 0 {
            name.push(match rng.next() as u8 {
                0 | b'/' => b'x',
                octet => octet,
            });
        } else {
            name.extend_from_slice(rng.of(PARTS));
        }
    }
    name.truncate(255);
    if matches!(&name[..], b"." | b"..") {
        name.push(b'.');
        name.push(b'.');
    }
    name
}

/// Runs a line that has to go well, and gives what the pad shows.
fn well(town: &mut Town, line: &str) -> Vec<String> {
    let ended = town.enter(line);
    let said = town.said();
    assert_eq!(ended.whole.severity, Severity::Ok, "{line}: {said:?}");
    said
}

/// The only name in a directory, by its octets.
fn only(town: &mut Town, directory: &[u8]) -> Option<Vec<u8>> {
    let mut all = town.entries(directory);
    assert!(all.len() < 2, "{all:?}");
    all.pop().map(|(name, _)| name)
}

#[test]
fn a_name_goes_round_unchanged() {
    for seed in 0..runs(400) {
        let mut rng = Rng(seed);
        let mut town = Town::new();
        town.maker.make_directory(&"lab").unwrap();
        town.maker.make_directory(&"none").unwrap();
        let (first, other) = (name(&mut rng), name(&mut rng));
        let mut lab = town.maker.open("lab").unwrap();
        lab.make_directory(&first).unwrap();
        drop(lab);
        let what = format!("seed {seed}: {}", first.escape_ascii());

        // Out of a pipe, for a program: a field, which it reads back.
        let said = well(&mut town, "ld -tab -col name lab");
        assert_eq!(said.len(), 1, "{what}");
        assert_eq!(decoded(&said[0]).unwrap(), first, "{what}");
        let path = |name: &[u8]| word(&[b"lab/", name].concat()).unwrap();

        // To another name, and back, as somebody would type it.
        if other != first {
            let line = format!("chn {} {}", path(&first), word(&other).unwrap());
            assert!(well(&mut town, &line).is_empty(), "{what}");
            assert_eq!(only(&mut town, b"/lab"), Some(other.clone()), "{what}");
            let line = format!("chn {} {}", path(&other), word(&first).unwrap());
            well(&mut town, &line);
        }
        assert_eq!(only(&mut town, b"/lab"), Some(first.clone()), "{what}");

        // Off the screen: a path as the table shows it is typed as it is.
        let said = well(&mut town, "ld -nhd -c none lab");
        assert_eq!(said.len(), 2, "{what}: {said:?}");
        let shown = said[0].clone();
        let said = well(&mut town, &format!("dlt -l {shown}"));
        assert_eq!(said, [&shown[..]], "{what}");
        assert_eq!(only(&mut town, b"/lab"), None, "{what}");
        assert!(well(&mut town, &format!("crd {shown}")).is_empty());
        assert_eq!(only(&mut town, b"/lab"), Some(first.clone()), "{what}");
        well(&mut town, &format!("dlt {shown}"));

        // A link of that name, which leads to such a name.
        if other.len() + first.len() < 500 && !other.windows(2).any(|w| w == b"$(") {
            let line = format!("crl {shown} {}", path(&other));
            assert!(well(&mut town, &line).is_empty(), "{what}");
            assert_eq!(only(&mut town, b"/lab"), Some(first.clone()), "{what}");
            let said = well(&mut town, "ld -tab -col name,target lab");
            let (link, target) = said[0].split_once('\t').unwrap();
            assert_eq!(decoded(link).unwrap(), first, "{what}");
            let target = decoded(target).unwrap();
            assert_eq!(target, [b"lab/", &other[..]].concat(), "{what}");
            assert!(well(&mut town, &format!("dll {shown}")).is_empty());
            assert_eq!(only(&mut town, b"/lab"), None, "{what}");
        }
        assert_eq!(town.left(0), Ok(0), "{what}");
    }
}

/// More entries than fit a page come all, once each and in order.
#[test]
fn a_directory_of_many_pages() {
    let mut town = Town::new();
    town.maker.make_directory(&"lab").unwrap();
    let mut lab = town.maker.open("lab").unwrap();
    let names: Vec<String> = (0..200)
        .map(|n| format!("n{n:03}-{}", "x".repeat(n)))
        .collect();
    for name in &names {
        lab.link(name, common::stand_in::person(7)).unwrap();
    }
    drop(lab);
    assert_eq!(well(&mut town, "ld -tab -col name lab"), names);
    assert_eq!(well(&mut town, "ld lab | flen -l"), ["200"]);
    let sorted: Vec<String> = names.iter().rev().cloned().collect();
    assert_eq!(well(&mut town, "ld -c lab | srf -r"), sorted);
}
