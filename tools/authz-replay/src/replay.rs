// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A loss of power at every write of a run (the crate's documentation).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use aspis_power_loss::{Fate, Log, lose};

use crate::look::{Stage, Volume, look};

/// What the client was told, from what the run showed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// The hash of each epoch's body.
    pub bodies: BTreeMap<u64, [u8; 32]>,
    /// How long the log's file was, at the most, when the answer about an epoch
    /// was there: everything in it from there on came after the answer.
    pub answered: Vec<(u64, u64)>,
}

/// What comes before an epoch's number, and what before its body's hash, in the
/// client's lines (`programs/test-entry/src/authz/power.rs`).
const EPOCH: &str = "realm: epoch ";
const BODY: &str = " has the body ";

impl Told {
    /// Reads the client's lines. Each has the length of the log's file before
    /// it, as xtask wrote it down when it saw the line.
    pub fn read(text: &str) -> Result<Told, String> {
        let mut told = Told::default();
        for line in text.lines() {
            let Some((octets, rest)) = line.split_once(EPOCH) else {
                continue;
            };
            let Some((epoch, body)) = rest.split_once(BODY) else {
                continue;
            };
            let bad = || format!("not a line of the client's: {line}");
            let octets = octets.split_whitespace().next().ok_or_else(bad)?;
            let octets = octets.parse().map_err(|_| bad())?;
            let epoch: u64 = epoch.parse().map_err(|_| bad())?;
            let (pairs, rest) = body.trim_end().as_bytes().as_chunks::<2>();
            let hex = |o: u8| char::from(o).to_digit(16).ok_or_else(bad);
            let mut hash = Vec::new();
            for [a, b] in pairs {
                hash.push((hex(*a)? << 4 | hex(*b)?) as u8);
            }
            let hash = hash.try_into().ok().filter(|_| rest.is_empty());
            if told.bodies.insert(epoch, hash.ok_or_else(bad)?).is_some() {
                return Err(format!("epoch {epoch} was told twice"));
            }
            told.answered.push((epoch, octets));
        }
        let all = 1..=told.bodies.len() as u64;
        if told.bodies.is_empty() || !told.bodies.keys().copied().eq(all) {
            return Err("the client told of no epoch, or not of each".into());
        }
        Ok(told)
    }

    /// The newest epoch whose answer was there before the entry `at`.
    fn before(&self, log: &Log, at: usize) -> u64 {
        let there = |(_, octets): &&(u64, u64)| log.within(*octets) <= at;
        let there = self.answered.iter().filter(there);
        there.map(|(epoch, _)| *epoch).max().unwrap_or(0)
    }
}

/// What the replay found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The writes that were cut at, and the disks that were looked at.
    pub writes: usize,
    /// See `writes`.
    pub disks: usize,
    /// How many writes were torn.
    pub torn: usize,
    /// How often the epoch under way was there already.
    pub newer: usize,
    /// The epoch at the end.
    pub last: u64,
}

/// What becomes of the writes after the last flush, at each cut among them.
/// **Every one of them absent** is the disk at that flush, and is looked at
/// once. **The last one absent** is the cut before it with all of them whole.
const FATES: [Fate; 3] = [Fate::Whole, Fate::OneTorn, Fate::Thirds];

/// The entries from one flush to the next: those of the first, which ends with
/// a flush, are on the disk for good before the first cut.
struct Segment {
    /// The first entry after the flush.
    from: usize,
    /// The next flush, or the log's end.
    to: usize,
}

fn segments(log: &Log) -> Vec<Segment> {
    let flushes = (0..log.len()).filter(|n| log.is_flush(*n));
    let mut from = 0;
    let mut all = Vec::new();
    for to in flushes.chain([log.len()]) {
        all.push(Segment { from, to });
        from = to + 1;
    }
    // After a flush that ends the log there is nothing to cut.
    all.retain(|s| s.from <= s.to);
    all
}

/// What else is judged of a disk, whose stage is known by then.
pub type Also<'a> = &'a (dyn Fn(Vec<u8>, &Stage) -> Result<(), String> + Sync);

/// Cuts the power at every write of `log`, whose disk had `before` in the
/// store's partition, and judges what is left each time, on so many threads.
/// `also` gets each disk that has a realm.
pub fn replay(
    log: &Log,
    before: &[u8],
    of: &Volume,
    told: &Told,
    seed: u64,
    threads: usize,
    also: Option<Also<'_>>,
) -> Result<Found, String> {
    let segments = segments(log);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    type Segments = Vec<Option<Result<(Stage, Found), String>>>;
    let done: Mutex<Segments> = Mutex::new(segments.iter().map(|_| None).collect());
    thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| {
                let (mut disk, mut played) = (before.to_vec(), 0);
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(segment) = segments.get(n) else {
                        break;
                    };
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    (played..segment.from).for_each(|n| _ = log.play(&mut disk, n, || true));
                    played = segment.from;
                    let is = one(log, &disk, segment, of, told, seed, also);
                    failed.fetch_or(is.is_err(), Ordering::Relaxed);
                    if let Some(place) = done.lock().unwrap_or_else(|e| e.into_inner()).get_mut(n) {
                        *place = Some(is);
                    }
                }
            });
        }
    });
    let done = done.into_inner().unwrap_or_else(|e| e.into_inner());
    // The first that is wrong, if any is: whoever stopped early left a gap.
    let (mut all, mut last) = (Found::default(), Stage::NOTHING);
    for is in done.into_iter().flatten() {
        let (stage, found) = is?;
        goes(last, stage).map_err(|e| format!("from one flush to the next: {e}"))?;
        last = stage;
        all.writes += found.writes;
        all.disks += found.disks;
        all.torn += found.torn;
        all.newer += found.newer;
    }
    all.last = last.epoch;
    let most = told.bodies.keys().max().copied().unwrap_or(0);
    if last.epoch != most {
        return Err(format!(
            "at the last flush the disk has epoch {}, and the client was told of {most}",
            last.epoch
        ));
    }
    Ok(all)
}

/// The epoch stays, or goes up by one.
fn goes(from: Stage, to: Stage) -> Result<(), String> {
    match to == from || to.epoch == from.epoch + 1 {
        true => Ok(()),
        false => Err(format!("epoch {} came after {}", to.epoch, from.epoch)),
    }
}

/// Looks at the disk at the flush before a segment, and cuts at each of its
/// writes.
fn one(
    log: &Log,
    disk: &[u8],
    of_entries: &Segment,
    of: &Volume,
    told: &Told,
    seed: u64,
    also: Option<Also<'_>>,
) -> Result<(Stage, Found), String> {
    let mut found = Found::default();
    let mut judge = |left: Vec<u8>, at: usize, goes_on: bool| {
        found.disks += 1;
        let kept = also.map(|also| (also, left.clone()));
        let is = look(left, of, goes_on)?;
        if let Some((also, left)) = kept.filter(|_| is.epoch > 0) {
            also(left, &is)?;
        }
        if is.epoch > 0 && told.bodies.get(&is.epoch) != Some(&is.body) {
            return Err(format!("epoch {} has a body of no answer", is.epoch));
        }
        let least = told.before(log, at);
        match is.epoch >= least {
            true => Ok(is),
            false => Err(format!(
                "the disk has epoch {}, and the client had the answer about {least}",
                is.epoch
            )),
        }
    };
    let Segment { from, to } = *of_entries;
    let flushed = judge(disk.to_vec(), from, true)
        .map_err(|e| format!("after a loss of power at entry {from}, right after a flush: {e}"))?;
    let (mut torn, mut newer) = (0, 0);
    for at in from + 1..=to {
        for fate in FATES {
            // One write alone can't be in thirds.
            if fate == Fate::Thirds && at == from + 1 {
                continue;
            }
            let mut left = disk.to_vec();
            torn += lose(log, &mut left, from..at, fate, seed ^ (at as u64) << 8);
            let of = |e| format!("after a loss of power at entry {at}, {fate:?}: {e}");
            let is = judge(left, at, false).map_err(of)?;
            goes(flushed, is).map_err(of)?;
            newer += usize::from(is.epoch > flushed.epoch);
        }
    }
    (found.writes, found.torn, found.newer) = (to - from, torn, newer);
    Ok((flushed, found))
}
