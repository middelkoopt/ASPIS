// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Any lines, with a STOP, a closed pad, another run of the shell or its death at
//! any step, in seeded orders. Whatever is typed, the shell has the sessions
//! that its line's commands name, dm gave each of them, and it has none once the
//! line has ended.

mod common;

use std::{cell::Cell, collections::BTreeSet, rc::Rc};

use aspis_interfaces::aspis::{
    base::v1 as base, directory::v1 as directory, node::v1 as node, people::v1 as people,
};
use aspis_pad::{taste::Action, transcript::Who};
use aspis_shell::watch::End;
use aspis_words::shell::SHELL;
use common::{
    Rng,
    desk::Desk,
    runs,
    script::{Script, Step},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Nothing,
    Stop,
    Close,
    Replaced,
    Dies,
}

const EVENTS: [Event; 5] = [
    Event::Nothing,
    Event::Stop,
    Event::Close,
    Event::Replaced,
    Event::Dies,
];

/// Each line of the list, but `lo`, after which there is no pad.
fn typed() -> Vec<(&'static str, Vec<&'static str>)> {
    let lines = Script::new().filter_map(|step| match step {
        Step::Line(line) if !line.text.starts_with("lo") || line.text.starts_with("logs") => {
            // Nobody would end its rounds.
            (!line.text.contains(" -r ")).then_some((line.text, line.answers))
        }
        _ => None,
    });
    lines.collect()
}

/// One with a few characters more, less or other.
fn garbled(line: &str, rng: &mut Rng) -> String {
    let mut all: Vec<char> = line.chars().filter(|c| !c.is_control()).collect();
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(all.len() + 1);
        match rng.below(3) {
            0 if at < all.len() => _ = all.remove(at),
            1 => all.insert(
                at,
                *rng.of(&['|', '\'', '"', '@', '-', ' ', '/', '$', '\u{e9}']),
            ),
            _ => all.truncate(at.max(1)),
        }
    }
    all.into_iter().collect()
}

/// The groups that the rows of these commands name, for each interface. The
/// shell itself asks for the date, which a table with times is shown by.
fn named(commands: &BTreeSet<&str>) -> BTreeSet<([u8; 32], String)> {
    let mut all = BTreeSet::from([(node::ID, "time".to_owned())]);
    let metas = [&directory::META, &base::META, &node::META, &people::META];
    for command in SHELL.commands.iter().filter(|c| commands.contains(c.name)) {
        for call in command.calls {
            let name = call.interface.split('/').next().unwrap();
            for meta in metas.iter().filter(|m| m.name == name) {
                for method in meta
                    .methods
                    .iter()
                    .filter(|m| call.methods.contains(&m.name))
                {
                    all.extend(method.groups.iter().map(|g| (meta.id, (*g).to_owned())));
                }
            }
        }
    }
    all
}

#[test]
fn whatever_is_typed_and_happens_seeded() {
    let lines = typed();
    assert!(lines.len() > 100, "{}", lines.len());
    let mut reached = [0u64; EVENTS.len()];
    for seed in 0..runs(600) {
        let mut rng = Rng(seed);
        let mut desk = Desk::new();
        let event = *rng.of(&EVENTS);
        let happened = Rc::new(Cell::new(false));
        let (step, is_seen) = (rng.below(60), happened.clone());
        desk.at_step(step, move |of| {
            is_seen.set(true);
            let pad = of.pads.borrow().pads.iter().last().unwrap().number();
            match event {
                Event::Nothing => {}
                Event::Stop => of.acts(pad, Action::Stop),
                Event::Close => _ = of.dm(|p| p.pads.close(pad)),
                Event::Replaced => of.is_replaced(),
                Event::Dies => of.kill(),
            }
        });
        let mut commands: BTreeSet<&str> = BTreeSet::new();
        for _ in 0..1 + rng.below(4) {
            let (own, answers) = rng.of(&lines);
            let line = match rng.below(4) {
                // Half of `logs` is `lo`, which would end the login.
                0 => Some(garbled(own, &mut rng)).filter(|l| l.trim() != "lo"),
                _ => None,
            };
            let line = line.unwrap_or_else(|| (*own).to_owned());
            let words = line.split(|c: char| !c.is_ascii_alphanumeric());
            let words: Vec<_> = words.collect();
            let all = SHELL.commands.iter().map(|c| c.name);
            commands.extend(all.filter(|name| words.contains(name)));
            for answer in answers {
                desk.shared.answers(desk.pad, answer);
            }
            // `shut -nq` can become `shut`, which waits as long as nobody answers.
            if answers.is_empty() && line != *own {
                desk.shared.answers(desk.pad, "n");
            }
            desk.enter(&line);
            desk.run();
            let case = format!("seed {seed}, {event:?} at {step}: {line}");
            if !desk.is_running() {
                assert!(happened.get(), "{case}");
                break;
            }
            assert_eq!(desk.holds(), 0, "{case}");
        }
        let case = format!("seed {seed}, {event:?} at {step}: {commands:?}");
        let may = named(&commands);
        for (interface, groups) in desk.shared.given.borrow().iter() {
            // One without groups would have all that the person may do.
            assert!(!groups.is_empty(), "{case}");
            for group in groups {
                assert!(
                    may.contains(&(*interface, group.clone())),
                    "{case}: {group}"
                );
            }
        }
        let all = desk.transcript();
        let is_open = |desk: &Desk| {
            let pads = desk.shared.pads.borrow();
            pads.pads.get(desk.pad).is_some_and(|pad| pad.is_changing())
        };
        assert!(!is_open(&desk), "{case}");
        if !happened.get() {
            continue;
        }
        reached[EVENTS.iter().position(|e| *e == event).unwrap()] += 1;
        match event {
            Event::Nothing | Event::Stop => assert!(desk.is_running(), "{case}"),
            Event::Close => assert_eq!(desk.ends[0].0, End::Closed, "{case}"),
            Event::Replaced | Event::Dies => {
                assert_eq!(desk.ends[0].0, End::Closed, "{case}");
                // What was open is dm's to say, and just once.
                let its = all.iter().filter(|(who, text)| {
                    *who == Who::Dm && text.starts_with("It may or may not have happened.")
                });
                assert!(its.count() <= 1, "{case}: {all:?}");
                desk.start();
                desk.run();
                assert_eq!(desk.line("wd"), ["/"], "{case}");
                assert_eq!(desk.holds(), 0, "{case}");
            }
        }
    }
    println!("{reached:?}");
    assert!(reached.iter().all(|n| *n > 20), "{reached:?}");
}
