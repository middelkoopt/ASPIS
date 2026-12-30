// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a loss of power leaves of a volume (C22; ADR 0077, rule 3), for the
//! boot test's run `store-power`, and for `names-power` (C23b).
//!
//! **Ending QEMU isn't a loss of power.** What the guest wrote is in the
//! host's cache then, and stays there. A test that did only that would pass
//! with a disk driver that never flushes. So QEMU logs every write and every
//! flush of the boot disk (`qemu::Options::write_log`), and this module makes
//! from that log what a disk could have after a loss of power at a [`Cut`]:
//! every write before the last flush, and of each later one all of it, some of
//! its sectors, or nothing.
//!
//! **What is judged.** `programs/test-entry/src/stored/power.rs` commits a set
//! of objects again and again, and the number of the commit is in every page
//! ([`Set`]). Each disk that a cut leaves is mounted with the store's own
//! code.
//!
//! - Every object shows one and the same number, or none is there yet.
//! - From one flush to the next, what the disk shows ([`Stage`]) stays or goes
//!   up by one. It never goes down.
//! - Between two flushes it is what the first left, or one more.
//! - At the last flush it is no less than what the client was told.
//!
//! **It isn't the same as pulling a plug.** What a real disk does with writes
//! that no flush covered is modeled here, by sectors. A disk that lies about
//! its flushes isn't.
//!
//! The log, the disk and what becomes of a write are `aspis-power-loss`'s, which
//! `tools/authz-replay` uses too.

use std::ops::Range;

use aspis_kfuzz::rng::Rng;
use aspis_object_id::{Class, ObjectId, Random, Uuid};
pub use aspis_power_loss::Log;
use aspis_power_loss::{Disk, Fate, OnePrefix, Room, lose};
use aspis_store::mount::{Probe, format, mount, probe};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, KEY_LEN, LOCK_LEN, Numbers, Source, Store};

/// What the client commits: two small objects and an attribute each time, and
/// for some commits a large object too, all in one set
/// (`programs/test-entry/src/stored/power.rs`).
#[derive(Clone, Copy, Debug)]
pub struct Set {
    pub pages: u64,
    pub large_pages: u64,
    /// The commits after which the large object is there. The one after them
    /// deletes it.
    pub large: (u32, u32),
}

/// That of `store-power`.
pub const SET: Set = Set {
    pages: 4,
    large_pages: 256,
    large: (41, 44),
};

/// The numbers of the three objects, the client's role, and the attribute.
const SMALL: [u32; 2] = [10, 11];
const LARGE: u32 = 12;
const ROLE: u32 = 1;
const ROUND: u32 = 0x100;
/// The authority of a test build's objects (`aspis_storage::test_start`).
const AUTHORITY: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");

fn id(n: u32) -> ObjectId {
    let sequence = ObjectId::FIRST_MINTED + (u64::from(ROLE) << 32) + u64::from(n);
    let of = ObjectId::VERSION_1;
    ObjectId::from_parts(AUTHORITY, sequence, of, Class::GENERAL, Random::ZERO)
}

/// What the client writes at `at` in a page
/// (`programs/test-entry/src/stored/mod.rs`, `word`). Between the two places
/// the page is zeros.
fn word(id: ObjectId, page: u64, round: u32, at: usize) -> u64 {
    let of = id.sequence().rotate_left(40) ^ page.rotate_left(20) ^ u64::from(round);
    (of | 1 << 63) ^ at as u64
}

const ENDS: [usize; 2] = [0, BLOCK_SIZE - 8];

/// How far a disk has come: nothing on it yet, a volume without the client's
/// objects, or the commit `n` (from 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stage(u32);

impl Stage {
    const NOTHING: Stage = Stage(0);
    const VOLUME: Stage = Stage(1);

    pub const fn commit(n: u32) -> Stage {
        Stage(n + 1)
    }

    /// The number of its commit, or 0.
    pub const fn number(self) -> u32 {
        self.0.saturating_sub(1)
    }

    const fn next(self) -> Stage {
        Stage(self.0 + 1)
    }
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => f.write_str("nothing"),
            1 => f.write_str("a volume and no commit"),
            n => write!(f, "commit {}", n - 1),
        }
    }
}

/// What the volume in these octets shows of `set`, or what is wrong with it.
/// An empty disk is right, if it can be formatted and mounted as the storage
/// server does.
pub fn look(partition: Vec<u8>, key: &[u8; KEY_LEN], set: &Set) -> Result<Stage, String> {
    let mut disk = Disk(partition);
    let mut room = Room::new(disk.blocks());
    let found = probe(&mut disk, &mut room.work).map_err(|e| format!("probe: {e}"))?;
    let mut numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    match found {
        Probe::Empty => {
            let (work, lock) = (&mut room.work, [1; LOCK_LEN]);
            format(&mut disk, work, AUTHORITY, key, &lock, &mut numbers)
                .map_err(|e| format!("the start can't format it: {e}"))?;
        }
        Probe::Foreign => return Err("the start would refuse it as something else".into()),
        Probe::Formatted => {}
    }
    let (mut store, report) =
        mount(disk, room.memory(), key, numbers).map_err(|e| format!("it doesn't mount: {e}"))?;
    // A root record is only written once its tree is there.
    if let Some(why) = report.fell_back.or(report.passed_over) {
        return Err(format!("the newer root record is of no use: {why}"));
    }
    match (found, shown(&mut store, set)?) {
        (Probe::Empty, Stage::VOLUME) => Ok(Stage::NOTHING),
        (Probe::Empty, is) => Err(format!("a new volume has {is}")),
        (_, is) => Ok(is),
    }
}

/// The same partition with another genesis slot, in both root records. The
/// store writes them as it always does, so their tags are right, and nothing
/// says that it wasn't the storage server.
pub fn with_genesis(
    partition: Vec<u8>,
    key: &[u8; KEY_LEN],
    slot: &[u8],
) -> Result<Vec<u8>, String> {
    let mut disk = Disk(partition);
    let mut room = Room::new(disk.blocks());
    let numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    let (mut store, _) = mount(&mut disk, room.memory(), key, numbers)
        .map_err(|e| format!("the volume doesn't mount: {e}"))?;
    let set = store.set_genesis(slot, None);
    set.map_err(|e| format!("the slot can't be written: {e}"))?;
    Ok(disk.0)
}

/// The octets of an object in this partition, or none if it isn't there.
pub fn object(
    partition: Vec<u8>,
    key: &[u8; KEY_LEN],
    id: ObjectId,
) -> Result<Option<Vec<u8>>, String> {
    let of = |e: aspis_store::Error| format!("the object {id}: {e}");
    let mut disk = Disk(partition);
    let mut room = Room::new(disk.blocks());
    let numbers = Numbers::new(OnePrefix).map_err(|e| e.to_string())?;
    let (mut store, _) = mount(&mut disk, room.memory(), key, numbers)
        .map_err(|e| format!("the volume doesn't mount: {e}"))?;
    let Some(owner) = store.owner(id).map_err(of)? else {
        return Ok(None);
    };
    let size = store.stat(id, owner).map_err(of)?.size;
    let (mut octets, mut page) = (Vec::new(), Block::ZERO);
    for n in 0..size.div_ceil(BLOCK_SIZE as u64) {
        store.read_page(id, n, &mut page).map_err(of)?;
        octets.extend(page.0);
    }
    octets.truncate(size as usize);
    Ok(Some(octets))
}

fn shown<S: Source>(store: &mut Store<'_, Disk, S>, set: &Set) -> Result<Stage, String> {
    let [first, second] = SMALL;
    let mut value = [0; 512];
    let of = store.attribute(id(first), ROUND, &mut value);
    let round = match of {
        Ok(Some(octets)) => {
            let octets = <[u8; 4]>::try_from(octets).map_err(|_| "the attribute has no number")?;
            u32::from_be_bytes(octets)
        }
        Ok(None) => return Err("an object without its attribute".into()),
        Err(aspis_store::Error::NoSuchObject) => 0,
        Err(e) => return Err(format!("the attribute: {e}")),
    };
    let has_large = (set.large.0..=set.large.1).contains(&round);
    let objects = [
        (first, round > 0, set.pages),
        (second, round > 0, set.pages),
        (LARGE, has_large, set.large_pages),
    ];
    let mut page = Block::ZERO;
    for (n, there, pages) in objects {
        let of = |e: aspis_store::Error| format!("object {n} at commit {round}: {e}");
        let owner = store.owner(id(n)).map_err(of)?;
        let Some(owner) = owner else {
            if there {
                return Err(format!("object {n} isn't there at commit {round}"));
            }
            continue;
        };
        if !there {
            return Err(format!("object {n} is there at commit {round}"));
        }
        let stat = store.stat(id(n), owner).map_err(of)?;
        if stat.size != pages * BLOCK_SIZE as u64 || stat.changed {
            return Err(format!("object {n} at commit {round}: {stat:?}"));
        }
        for p in 0..pages {
            store
                .read_page(id(n), p, &mut page)
                .map_err(|e| format!("page {p} of object {n} at commit {round}: {e}"))?;
            let mut want = [0; BLOCK_SIZE];
            for at in ENDS {
                want[at..at + 8].copy_from_slice(&word(id(n), p, round, at).to_le_bytes());
            }
            if page.0 != want {
                return Err(format!("page {p} of object {n} isn't of commit {round}"));
            }
        }
    }
    Ok(match round {
        0 => Stage::VOLUME,
        n => Stage::commit(n),
    })
}

/// A loss of power: only what comes before entry `at` ever came to the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    at: usize,
    fate: Fate,
    seed: u64,
    /// Whether the disk that it leaves shall boot.
    boots: bool,
}

/// The flushes of a log, and what the disk shows at each.
type Flushes = Vec<(usize, Stage)>;

/// How many cuts there are, and how many at least within the large commits.
const CUTS: usize = 200;
const INSIDE: usize = 120;
/// About half of all cuts are before a flush, by so many entries at most.
const NEAR: u64 = 12;

/// The entries of the large commits: from the first after the commit before
/// them, to the last one's flush.
fn inside(flushes: &Flushes, set: &Set) -> Result<Range<usize>, String> {
    let first = |n: u32| {
        let of = flushes.iter().find(|(_, stage)| *stage >= Stage::commit(n));
        of.map(|(at, _)| *at)
            .ok_or(format!("no flush of the log shows commit {n}"))
    };
    Ok(first(set.large.0 - 1)? + 1..first(set.large.1)? + 1)
}

/// The places to cut, in the order of the log. Three are right before each
/// flush of the large commits and one right after it. One is in the middle of
/// the pages of the second large commit, and its disk boots.
fn cuts(entries: usize, flushes: &Flushes, set: &Set, seed: u64) -> Result<Vec<Cut>, String> {
    let inside = inside(flushes, set)?;
    let of = |n: u32| {
        let at = flushes.iter().position(|(_, s)| *s >= Stage::commit(n));
        at.ok_or(format!("no flush of the log shows commit {n}"))
    };
    let mut rng = Rng::new(seed);
    let mut all = Vec::new();
    let mut cut = |at, fate, rng: &mut Rng, boots| {
        let seed = rng.word();
        all.push(Cut {
            at,
            fate,
            seed,
            boots,
        });
        all.len()
    };
    // Its pages are the most writes between two flushes.
    let second = &flushes[of(set.large.0)?..=of(set.large.0 + 1)?];
    let pages = second.windows(2).map(|w| (w[0].0, w[1].0));
    let (from, to) = pages
        .max_by_key(|(from, to)| to - from)
        .ok_or("the second large commit has no flush")?;
    cut(from + (to - from) / 2, Fate::Thirds, &mut rng, true);
    let every: Vec<usize> = flushes.iter().map(|(at, _)| *at).collect();
    let near = every.iter().copied().filter(|at| inside.contains(at));
    let near: Vec<usize> = near.collect();
    let mut n = 1;
    for &at in &near {
        for fate in [Fate::Whole, Fate::OneTorn, Fate::Thirds] {
            cut(at, fate, &mut rng, false);
        }
        n = cut(at + 1, Fate::Whole, &mut rng, false);
    }
    while n < CUTS {
        let (from, to, flushes) = match n < INSIDE {
            true => (inside.start, inside.end, &near),
            false => (0, entries, &every),
        };
        let at = match rng.pick(flushes) {
            Some(flush) if rng.chance(1, 2) => {
                flush.saturating_sub(rng.below(NEAR) as usize).max(from)
            }
            _ => rng.range(from as u64, to as u64) as usize,
        };
        let fate = *rng.pick(&Fate::ALL).unwrap_or(&Fate::Thirds);
        n = cut(at, fate, &mut rng, false);
    }
    all.sort_by_key(|c| c.at);
    Ok(all)
}

/// What the replay found.
#[derive(Debug)]
pub struct Found {
    /// Disks that shall boot again: what each is, its partition, and the
    /// commit that the storage server must find on it.
    pub images: Vec<(&'static str, Vec<u8>, u32)>,
    /// One line about all of it.
    pub said: String,
}

/// Cuts the power at many places of `log`, whose disk had `before` in the
/// store's partition, and judges each (module docs). The client was told that
/// commit `told` is done.
pub fn replay(
    log: &Log,
    before: Vec<u8>,
    key: &[u8; KEY_LEN],
    set: &Set,
    told: u32,
    seed: u64,
) -> Result<Found, String> {
    let flushes = at_each_flush(log, before.clone(), key, set)?;
    let last = flushes.last().map_or((0, Stage::NOTHING), |f| *f);
    let shape = format!(
        "{} writes and {} flushes",
        log.len() - flushes.len(),
        flushes.len()
    );
    if last.1 < Stage::commit(told) {
        return Err(format!(
            "after a loss of power the disk shows {}, and the client was told that commit {told} \
             is done ({shape})",
            last.1
        ));
    }
    let cuts = cuts(log.len(), &flushes, set, seed)?;
    let inside = inside(&flushes, set)?;
    let mut disk = before;
    let mut images = Vec::new();
    let (mut flushed, mut stage, mut played) = (0, Stage::NOTHING, 0);
    let (mut torn, mut newer) = (0, 0);
    for c in &cuts {
        // The disk is at the last flush before the cut.
        while let Some((at, then)) = flushes.get(flushed).filter(|(at, _)| *at < c.at) {
            (played..=*at).for_each(|n| _ = log.play(&mut disk, n, || true));
            (flushed, stage, played) = (flushed + 1, *then, at + 1);
        }
        let mut left = disk.clone();
        torn += lose(log, &mut left, played..c.at, c.fate, c.seed);
        let is = look(left.clone(), key, set)
            .map_err(|e| format!("after a loss of power before entry {}, {c:?}: {e}", c.at))?;
        if is != stage && is != stage.next() {
            return Err(format!(
                "after a loss of power before entry {}, {c:?}, the disk shows {is}, and at the \
                 last flush it showed {stage}",
                c.at
            ));
        }
        newer += usize::from(is > stage);
        if c.boots {
            images.push(("a commit torn in the middle", left, is.number()));
        }
    }
    (played..=last.0).for_each(|n| _ = log.play(&mut disk, n, || true));
    images.push(("the last flush", disk, last.1.number()));
    let within = cuts.iter().filter(|c| inside.contains(&c.at)).count();
    let said = format!(
        "{} losses of power in {shape}, {within} of them in commits {} to {}: {torn} writes torn, \
         {newer} times the commit under way was there, and {} at the last flush, seed {seed}",
        cuts.len(),
        set.large.0,
        set.large.1,
        last.1
    );
    Ok(Found { images, said })
}

/// The disks that a loss of power at the end of a run leaves, for a row that
/// boots them and doesn't judge here what is on them.
#[derive(Debug)]
pub struct Lost {
    /// Every write up to the last flush, and nothing after it.
    pub flushed: Vec<u8>,
    /// Of the writes after a flush some are there, some are torn and some are
    /// gone. All before it are there.
    pub torn: Vec<u8>,
    /// That flush is the one before the last, since nothing came after the last
    /// one. So `torn` is a disk from before the end of the run.
    pub is_earlier: bool,
    /// One line about both.
    pub said: String,
}

/// What is left of a disk that had `before` in the store's partition, if the
/// power goes at the end of `log`.
pub fn at_the_end(mut log: Log, before: Vec<u8>, seed: u64) -> Result<Lost, String> {
    log.take_later();
    let (log, all) = (&log, log.len());
    let flush_in = |of: Range<usize>| of.into_iter().rfind(|n| log.is_flush(*n));
    let last = flush_in(0..all).ok_or("the write log has no flush")?;
    // The last write, and the flush before it.
    let write = (0..all).rfind(|n| !log.is_flush(*n));
    let write = write.ok_or("the write log has no write")?;
    let from = flush_in(0..write).map_or(0, |n| n + 1);

    let play = |disk: &mut Vec<u8>, mut of: Range<usize>| {
        let bad = of.find(|n| !log.play(disk, *n, || true));
        bad.map_or(Ok(()), |n| {
            Err(format!("entry {n} doesn't fit on the disk"))
        })
    };
    let mut flushed = before;
    play(&mut flushed, 0..from)?;
    let mut torn = flushed.clone();
    let count = lose(log, &mut torn, from..write + 1, Fate::Thirds, seed);
    let is_earlier = write < last;
    if is_earlier {
        play(&mut flushed, from..write + 1)?;
    }
    let when = if is_earlier { "before" } else { "after" };
    let said = format!(
        "{all} entries, the last flush is {last}, and {} writes {when} it, {count} of them torn, \
         seed {seed}",
        write + 1 - from
    );
    Ok(Lost {
        flushed,
        torn,
        is_earlier,
        said,
    })
}

/// Replays all of the log, and looks at the disk at each flush. What it shows
/// stays or goes up by one from each to the next.
fn at_each_flush(
    log: &Log,
    mut disk: Vec<u8>,
    key: &[u8; KEY_LEN],
    set: &Set,
) -> Result<Flushes, String> {
    let mut flushes = Flushes::new();
    let mut stage = look(disk.clone(), key, set)?;
    if stage != Stage::NOTHING {
        return Err(format!("the disk showed {stage} before the run"));
    }
    for n in 0..log.len() {
        if !log.play(&mut disk, n, || true) {
            return Err(format!("entry {n} doesn't fit on the disk"));
        }
        if !log.is_flush(n) {
            continue;
        }
        let is = look(disk.clone(), key, set).map_err(|e| format!("at the flush {n}: {e}"))?;
        if is != stage && is != stage.next() {
            return Err(format!(
                "the disk shows {is} at the flush {n}, after {stage}"
            ));
        }
        stage = is;
        flushes.push((n, is));
    }
    Ok(flushes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_gpt::SECTOR_SIZE;
    use aspis_power_loss::recorder::{self, Recorder, flush, log, write};

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];

    const BLOCKS: u64 = 2048;
    /// A run that takes a moment.
    const SHORT: Set = Set {
        pages: 2,
        large_pages: 20,
        large: (4, 5),
    };

    /// What `power` does, over the store itself: so many commits of
    /// [`SHORT`].
    fn run(commits: u32, flushes: bool) -> Vec<Vec<u8>> {
        let mut disk = Recorder::new(BLOCKS);
        disk.flushes = flushes;
        let mut room = Room::new(BLOCKS);
        let mut numbers = Numbers::new(OnePrefix).unwrap();
        let lock = [1; LOCK_LEN];
        let uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-vol");
        format(
            &mut &mut disk,
            &mut room.work,
            uuid,
            &KEY,
            &lock,
            &mut numbers,
        )
        .unwrap();
        let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
        let mut page = Block::ZERO;
        for n in 1..=commits {
            let has_large = (SHORT.large.0..=SHORT.large.1).contains(&n);
            let mut set = SMALL.map(id).to_vec();
            if n == 1 {
                for id in &set {
                    store
                        .create(*id, 3, SHORT.pages * BLOCK_SIZE as u64)
                        .unwrap();
                }
            }
            if n == SHORT.large.0 {
                let size = SHORT.large_pages * BLOCK_SIZE as u64;
                store.create(id(LARGE), 3, size).unwrap();
            }
            if n == SHORT.large.1 + 1 {
                store.delete(id(LARGE)).unwrap();
            }
            if (SHORT.large.0..=SHORT.large.1 + 1).contains(&n) {
                set.push(id(LARGE));
            }
            for of in &set {
                let pages = match *of == id(LARGE) {
                    true if !has_large => 0,
                    true => SHORT.large_pages,
                    false => SHORT.pages,
                };
                for p in 0..pages {
                    for at in ENDS {
                        let word = word(*of, p, n, at).to_le_bytes();
                        page.0[at..at + 8].copy_from_slice(&word);
                    }
                    store.write_page(*of, p, &page).unwrap();
                }
            }
            store
                .set_attribute(set[0], ROUND, &n.to_be_bytes())
                .unwrap();
            store.commit(&set).unwrap();
            while store.work(16).unwrap() {}
            if n % 3 == 0 {
                store.checkpoint().unwrap();
            }
        }
        disk.entries
    }

    fn judged(entries: &[Vec<u8>], told: u32) -> Result<Found, String> {
        let read = log(entries.len() as u64, entries, BLOCKS).unwrap();
        let before = vec![0; BLOCKS as usize * BLOCK_SIZE];
        replay(&read, before, &KEY, &SHORT, told, 1)
    }

    /// The store keeps its promises over a disk that flushes, wherever the
    /// power goes, and both disks that boot are as they should be.
    #[test]
    fn a_run_that_flushes_passes() {
        let entries = run(7, true);
        let found = judged(&entries, 7).unwrap();
        let [(_, torn, second), (_, last, all)] = &found.images[..] else {
            panic!("two images");
        };
        assert_eq!((*second, *all), (4, 7));
        for (image, n) in [(torn, 4), (last, 7)] {
            assert_eq!(look(image.clone(), &KEY, &SHORT), Ok(Stage::commit(n)));
        }
        assert!(
            found.said.starts_with("200 losses of power in "),
            "{}",
            found.said
        );
        // It was told more than there is.
        let e = judged(&entries, 8).unwrap_err();
        assert!(
            e.contains("shows commit 7, and the client was told that commit 8"),
            "{e}"
        );
        // The run ended before the large commits did.
        let short = judged(&run(4, true), 4).unwrap_err();
        assert!(
            short.contains("no flush of the log shows commit 5"),
            "{short}"
        );
    }

    /// A driver that doesn't flush, and says that it did.
    #[test]
    fn a_run_without_flushes_fails() {
        let entries = run(7, false);
        let e = judged(&entries, 7).unwrap_err();
        assert!(
            e.contains("shows nothing, and the client was told that commit 7"),
            "{e}"
        );
    }

    /// QEMU writes the start of its log with the first flush.
    #[test]
    fn a_log_without_a_flush_has_nothing_that_counts() {
        let file = [vec![0; SECTOR_SIZE], write(0, &[1; SECTOR_SIZE])].concat();
        let read = Log::parse(file, &recorder::partition(BLOCKS)).unwrap();
        assert!(read.is_empty());
        let before = vec![0; BLOCKS as usize * BLOCK_SIZE];
        let e = replay(&read, before, &KEY, &SHORT, 7, 1).unwrap_err();
        assert!(
            e.contains("shows nothing, and the client was told that commit 7"),
            "{e}"
        );
    }

    /// A commit whose flush never came is found, if no other flush comes
    /// before the next commit's. So is an octet that isn't what was written.
    #[test]
    fn what_is_wrong_in_the_middle_is_found() {
        let entries = run(7, true);
        let count = entries.len() as u64;
        let read = log(count, &entries, BLOCKS).unwrap();
        let before = vec![0; BLOCKS as usize * BLOCK_SIZE];
        let mut flushes = at_each_flush(&read, before, &KEY, &SHORT).unwrap();
        flushes.push((entries.len(), Stage::commit(8)));
        let mut alone = 0;
        for w in flushes.windows(3) {
            if w[0].1 < w[1].1 && w[1].1 < w[2].1 && w[1].1 > Stage::VOLUME {
                let mut without = entries.clone();
                without.remove(w[1].0);
                assert!(judged(&without, 7).is_err(), "without the flush {}", w[1].0);
                alone += 1;
            }
        }
        assert!(alone >= 4, "{alone}");
        let mut changed = entries;
        changed[flushes[flushes.len() / 2].0 - 1][SECTOR_SIZE + 9] ^= 1;
        assert!(judged(&changed, 7).is_err());
    }

    /// Block `n` of the partition, each of whose octets is `n` + 1.
    fn block(n: u8) -> Vec<u8> {
        write(n.into(), &[n + 1; BLOCK_SIZE])
    }

    /// What a loss of power at the end of this log leaves of an empty disk of
    /// 16 blocks.
    fn end(count: u64, entries: &[Vec<u8>], seed: u64) -> Result<Lost, String> {
        let read = log(count, entries, 16).unwrap();
        at_the_end(read, vec![0; 16 * BLOCK_SIZE], seed)
    }

    /// Whether all of block `n` is there, some of it (None), or nothing.
    fn there(disk: &[u8], n: u8) -> Option<bool> {
        let at = usize::from(n) * BLOCK_SIZE;
        let sectors = disk[at..at + BLOCK_SIZE].chunks(SECTOR_SIZE);
        let mut whole = sectors.map(|s| {
            assert!(s.iter().all(|o| *o == s[0]) && (s[0] == 0 || s[0] == n + 1));
            s[0] != 0
        });
        let first = whole.next();
        whole.all(|w| Some(w) == first).then_some(first?)
    }

    /// All that came before the last flush is there, and of what came after it
    /// nothing, or by the seed some. QEMU doesn't count that, and its last write
    /// may be cut.
    #[test]
    fn the_end_of_a_log_keeps_what_was_flushed() {
        let mut entries = vec![block(0), flush(), block(1), block(2), flush()];
        entries.extend((3..9).map(block));
        let mut cut = block(9);
        cut.truncate(cut.len() - 1);
        entries.push(cut);
        let mut seen = [0; 3];
        for seed in 0..50 {
            let lost = end(5, &entries, seed).unwrap();
            assert!(!lost.is_earlier, "{}", lost.said);
            for n in 0..16 {
                assert_eq!(there(&lost.flushed, n), Some(n < 3), "block {n}");
                match (n, there(&lost.torn, n)) {
                    (0..3, is) => assert_eq!(is, Some(true), "block {n}"),
                    (3..9, is) => seen[is.map_or(1, |w| usize::from(w) * 2)] += 1,
                    (_, is) => assert_eq!(is, Some(false), "block {n}"),
                }
            }
        }
        // Each is a third of 300.
        assert!(seen.iter().all(|n| *n > 50), "{seen:?}");
    }

    /// Nothing came after the last flush. Then the writes before it are the ones
    /// that were on their way, and none that an earlier one covers.
    #[test]
    fn a_log_that_ends_with_a_flush_loses_what_came_before_it() {
        let entries = [block(0), flush(), block(1), block(2), flush(), flush()];
        let mut torn = 0;
        for seed in 0..50 {
            let lost = end(6, &entries, seed).unwrap();
            assert!(lost.is_earlier, "{}", lost.said);
            for n in 0..16 {
                assert_eq!(there(&lost.flushed, n), Some(n < 3), "block {n}");
            }
            assert_eq!(there(&lost.torn, 0), Some(true));
            torn += u32::from(lost.torn != lost.flushed);
        }
        assert!(torn > 30, "{torn}");
        for (entries, why) in [
            (&[block(0)][..], "no flush"),
            (&[flush(), flush()][..], "no write"),
        ] {
            let e = end(entries.len() as u64, entries, 1).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        let read = log(6, &entries, 16).unwrap();
        let e = at_the_end(read, vec![0; BLOCK_SIZE], 1).unwrap_err();
        assert!(e.contains("entry 2 doesn't fit"), "{e}");
    }

    /// The same over the store: wherever the log ends, both disks mount, and
    /// show what the last flush left, or one commit more on the one with torn
    /// writes.
    #[test]
    fn the_store_comes_back_from_the_end_of_any_log() {
        let entries = run(4, true);
        let read = |to: usize| {
            let of = &entries[..to];
            let flushes = of.iter().rposition(|e| *e == flush()).map_or(0, |n| n + 1);
            log(flushes as u64, of, BLOCKS).unwrap()
        };
        let before = vec![0; BLOCKS as usize * BLOCK_SIZE];
        let all = read(entries.len());
        let flushes = at_each_flush(&all, before.clone(), &KEY, &SHORT).unwrap();
        // The first covers the format's.
        let first = flushes[0].0 + 2;
        for to in (first..=entries.len()).step_by(7) {
            let mut stages = flushes.iter().filter(|f| f.0 < to).map(|f| f.1);
            let is = stages.next_back().unwrap();
            let lost = at_the_end(read(to), before.clone(), to as u64).unwrap();
            assert_eq!(look(lost.flushed, &KEY, &SHORT), Ok(is), "{to}");
            let torn = look(lost.torn, &KEY, &SHORT).unwrap();
            let least = match lost.is_earlier {
                true => stages.next_back().unwrap_or(Stage::NOTHING),
                false => is,
            };
            assert!(torn == least || torn == least.next(), "{to}: {torn}");
        }
    }

    /// Half of the places at least are in the large commits, and each flush
    /// there has one right before it and one right after.
    #[test]
    fn the_places_are_where_they_should_be() {
        // Two flushes for a commit of 20 entries, and one for the volume.
        let mut flushes = vec![(3, Stage::VOLUME)];
        for n in 1..=8 {
            let at = n as usize * 20;
            flushes.push((at + 10, Stage::commit(n - 1)));
            flushes.push((at + 19, Stage::commit(n)));
        }
        let within = inside(&flushes, &SHORT).unwrap();
        assert_eq!(within, 80..120);
        let all = cuts(200, &flushes, &SHORT, 5).unwrap();
        assert_eq!(all, cuts(200, &flushes, &SHORT, 5).unwrap());
        assert_ne!(all, cuts(200, &flushes, &SHORT, 6).unwrap());
        assert_eq!(all.len(), CUTS);
        assert!(all.is_sorted_by_key(|c| c.at) && all.iter().all(|c| c.at <= 200));
        let inside = all.iter().filter(|c| within.contains(&c.at)).count();
        assert!(inside >= 100, "{inside}");
        for at in [90, 99, 110, 119] {
            assert!(
                all.iter().filter(|c| c.at == at).count() >= 3,
                "before {at}"
            );
            assert!(all.iter().any(|c| c.at == at + 1), "after {at}");
        }
        let boots: Vec<&Cut> = all.iter().filter(|c| c.boots).collect();
        // 99 to 110 is the longest way between two of its flushes.
        assert_eq!((boots.len(), boots[0].at), (1, 104));
    }
}
