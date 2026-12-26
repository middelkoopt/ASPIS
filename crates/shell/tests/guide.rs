// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the guide, `docs/guide/using-aspis.md`, shows of the commands that print
//! no table is what they say, to the letter. The others are held by
//! `crates/words/tests/guide.rs`.

mod common;

use aspis_session::testing::Fault;
use common::desk::Desk;

const GUIDE: &str = include_str!("../../../docs/guide/using-aspis.md");

/// The commands whose lines are held here.
const HELD: [&str; 5] = ["date", "dlt", "shut", "stcode", "wd"];

/// Each line behind a `$ ` in part 3, with what stands below it.
fn shown() -> Vec<(&'static str, Vec<&'static str>)> {
    let (_, part) = GUIDE.split_once("\n## 3. Commands").unwrap();
    let mut all = Vec::new();
    for block in part.split("```").skip(1).step_by(2) {
        let mut is_open = false;
        for line in block.lines().skip(1) {
            if let Some(line) = line.strip_prefix("$ ") {
                all.push((line, Vec::new()));
                is_open = true;
            } else if is_open && let Some((_, below)) = all.last_mut() {
                below.push(line);
            }
        }
    }
    all
}

#[test]
fn what_prints_no_table_says_what_the_guide_shows() {
    let mut held = Vec::new();
    for (line, below) in shown() {
        let name = line.split(' ').next().unwrap();
        // Without a line below there is nothing to compare. A message is held by
        // the other test.
        let says = below.first().is_some_and(|first| !first.starts_with('?'));
        if !HELD.contains(&name) || !says {
            continue;
        }
        let mut desk = Desk::new();
        desk.line("crd /lab /lab/drafts");
        let mut answers: &[&str] = &[];
        match line {
            "wd" => _ = desk.line("wd /lab"),
            "stcode" => _ = desk.line("ld /nowhere"),
            "stcode -u" => {
                desk.at_call(1, |_| Some(Fault::Exit));
                assert!(desk.line("crd /lab/x")[0].starts_with("?? "));
            }
            "shut" => answers = &["y"],
            _ => {}
        }
        assert_eq!(desk.answered(line, answers), below, "{line}");
        held.push(line);
    }
    held.sort_unstable();
    let all = [
        "date",
        "date -a",
        "dlt -l /lab/drafts",
        "shut",
        "stcode",
        "stcode -u",
        "wd",
    ];
    assert_eq!(held, all);
}
