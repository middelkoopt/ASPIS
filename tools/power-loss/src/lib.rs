// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a loss of power leaves of a volume, as far as every replay of one
//! needs it: the log of a disk's writes, and what the disk has of it after a
//! cut (C22; ADR 0077, rule 3).
//!
//! **Ending QEMU isn't a loss of power.** What the guest wrote is in the
//! host's cache then, and stays there. So QEMU logs every write and every
//! flush of the boot disk, and [`Log`] makes from that what a disk could have:
//! every write before the last flush, and of each later one all of it, some of
//! its sectors, or nothing ([`Fate`]).
//!
//! The log is QEMU's, in the format of Linux's `dm-log-writes`. It is read as
//! anything else is that this program didn't write: each length is checked,
//! and each loop ends.
//!
//! What is judged of such a disk is its reader's: `xtask/src/power.rs` for the
//! boot test's run `store-power`, and `tools/authz-replay` for `authz-power`.
//! That one is a program of its own, so that xtask doesn't build what makes
//! composite signatures (ADR 0069, rule 2).

use std::fs;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use aspis_gpt::{Partition, SECTOR_SIZE};
use aspis_kfuzz::rng::Rng;
use aspis_store::cache::Tag;
use aspis_store::numbers::{Answer, PREFIX_LEN};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, IoError, Memory, Source, WITNESS_LEN, Work};

pub mod recorder;

/// The most entries and octets of a log. A run of `store-power` has a tenth
/// of either.
const MOST_ENTRIES: u64 = 20_000;
const MOST_OCTETS: u64 = 64 << 20;

/// The log's first sector: this number, the version, the count of entries and
/// the size of a sector, all little-endian.
const MAGIC: u64 = 0x006a_7366_7773_6872;
const VERSION: u64 = 1;
/// The flag of an entry that is a flush. A write has none, and nothing else
/// that has one comes from the storage server's driver.
const FLUSH: u64 = 1;

/// One request of the guest, in the order in which they came to the disk. The
/// driver sends one after the other has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    /// Octets from `data` in the log go to `at` in the partition.
    Write {
        at: usize,
        data: Range<usize>,
    },
    Flush,
}

/// An entry, and where it ends in the log's file.
#[derive(Clone, Debug)]
struct Placed {
    entry: Entry,
    end: usize,
}

/// Why there is no entry at a place.
enum Bad {
    NotWhole,
    Other(String),
}

impl Entry {
    /// The entry at `at` in a log, and where it ends.
    fn read(file: &[u8], at: usize, partition: &Partition) -> Result<(Entry, usize), Bad> {
        let field = |i: usize| {
            let octets = file.get(at + 8 * i..).and_then(|f| f.first_chunk());
            octets.map(|o| u64::from_le_bytes(*o)).ok_or(Bad::NotWhole)
        };
        let (sector, sectors, flags, octets) = (field(0)?, field(1)?, field(2)?, field(3)?);
        // The rest of its sector is there too.
        let data = at + SECTOR_SIZE;
        if data > file.len() {
            return Err(Bad::NotWhole);
        }
        // QEMU leaves the last field at 0, with data or without.
        if octets != 0 || (flags == FLUSH) != (sectors == 0) || flags > FLUSH {
            return Err(Bad::Other(format!(
                "is neither a write nor a flush: {sectors} sectors, flags {flags:#x}, {octets} \
                 octets"
            )));
        }
        if flags == FLUSH {
            return Ok((Entry::Flush, data));
        }
        let octets = sectors.checked_mul(SECTOR_SIZE as u64);
        let octets = octets.and_then(|o| usize::try_from(o).ok());
        let end = octets.and_then(|o| data.checked_add(o));
        let end = end.filter(|end| *end <= file.len()).ok_or(Bad::NotWhole)?;
        let last = sector.checked_add(sectors - 1);
        if sector < partition.first || last.is_none_or(|last| last > partition.last) {
            return Err(Bad::Other(format!(
                "writes {sectors} sectors at {sector}, which the store's partition ({} to {}) \
                 doesn't have",
                partition.first, partition.last
            )));
        }
        let at = (sector - partition.first) as usize * SECTOR_SIZE;
        Ok((
            Entry::Write {
                at,
                data: data..end,
            },
            end,
        ))
    }
}

/// The writes to the store's partition, and the flushes.
#[derive(Debug, Default)]
pub struct Log {
    file: Vec<u8>,
    entries: Vec<Placed>,
    /// What came after the last flush: QEMU has logged it too, and hasn't
    /// counted it.
    later: Vec<Placed>,
}

impl Log {
    /// Reads the log of a disk whose store partition is `partition`.
    pub fn read(file: &Path, partition: &Partition) -> Result<Log, String> {
        let of = |e: std::io::Error| format!("{}: {e}", file.display());
        let octets = fs::metadata(file).map_err(of)?.len();
        if octets > MOST_OCTETS {
            return Err(format!("the write log has {octets} octets"));
        }
        Self::parse(fs::read(file).map_err(of)?, partition)
    }

    /// Everything of the log up to the count of its entries, which QEMU
    /// brings up to date with each flush. So a log whose start is still zeros
    /// is one with no flush, and nothing of it counts. What comes after those
    /// is kept apart, for [`Self::take_later`]. **Nothing but the
    /// store's partition may be written to.**
    pub fn parse(file: Vec<u8>, partition: &Partition) -> Result<Log, String> {
        if file
            .get(..SECTOR_SIZE)
            .is_some_and(|s| s.iter().all(|o| *o == 0))
        {
            let (entries, later) = (Vec::new(), Vec::new());
            return Ok(Log {
                file,
                entries,
                later,
            });
        }
        let word = |at: usize| {
            let octets = file.get(at..)?.first_chunk()?;
            Some(u64::from_le_bytes(*octets))
        };
        let head = [word(0), word(8), word(16)].map(|w| w.ok_or("the write log has no start"));
        let [magic, version, count] = head;
        let (magic, version, count) = (magic?, version?, count?);
        let size = file.get(24..28).and_then(|o| o.first_chunk());
        let size = u32::from_le_bytes(*size.ok_or("the write log has no start")?);
        if (magic, version, size as usize) != (MAGIC, VERSION, SECTOR_SIZE) {
            return Err(format!(
                "no write log: {magic:#x}, version {version}, sectors of {size} octets"
            ));
        }
        if count > MOST_ENTRIES {
            return Err(format!("the write log says that it has {count} entries"));
        }
        let mut entries = Vec::new();
        let mut at = SECTOR_SIZE;
        for n in 0..count {
            let (entry, end) = Entry::read(&file, at, partition).map_err(|e| match e {
                Bad::NotWhole => format!("entry {n} of {count} isn't whole"),
                Bad::Other(why) => format!("entry {n} {why}"),
            })?;
            entries.push(Placed { entry, end });
            at = end;
        }
        // The last of these may be cut anywhere, with QEMU.
        let mut later = Vec::new();
        while let Ok((entry, end)) = Entry::read(&file, at, partition) {
            later.push(Placed { entry, end });
            at = end;
        }
        Ok(Log {
            file,
            entries,
            later,
        })
    }

    /// Does the entry `n` to `disk`, but for the sectors that `lands` says no
    /// to. False if there is no room for it.
    pub fn play(&self, disk: &mut [u8], n: usize, mut lands: impl FnMut() -> bool) -> bool {
        let Some(Entry::Write { at, data }) = self.entries.get(n).map(|p| &p.entry) else {
            return true;
        };
        let from = self.file.get(data.clone());
        let to = disk.get_mut(*at..*at + data.len());
        let (Some(from), Some(to)) = (from, to) else {
            return false;
        };
        for (to, from) in to.chunks_mut(SECTOR_SIZE).zip(from.chunks(SECTOR_SIZE)) {
            if lands() {
                to.copy_from_slice(from);
            }
        }
        true
    }

    /// Whether the entry `n` is a flush.
    pub fn is_flush(&self, n: usize) -> bool {
        self.entries.get(n).is_some_and(|p| p.entry == Entry::Flush)
    }

    /// How many entries it has, those after the last flush not counted.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Counts what came after the last flush too.
    pub fn take_later(&mut self) {
        self.entries.append(&mut self.later);
    }

    /// How many of its entries were there while its file had so many octets.
    pub fn within(&self, octets: u64) -> usize {
        self.entries
            .partition_point(|p| u64::try_from(p.end).is_ok_and(|end| end <= octets))
    }
}

/// The partition, which only the replay writes to.
#[derive(Clone, Debug)]
pub struct Disk(pub Vec<u8>);

impl Disk {
    fn block(&mut self, block: u64) -> Result<&mut [u8], IoError> {
        let at = usize::try_from(block)
            .ok()
            .and_then(|b| b.checked_mul(BLOCK_SIZE));
        let range = at.and_then(|at| Some(at..at.checked_add(BLOCK_SIZE)?));
        range
            .and_then(|r| self.0.get_mut(r))
            .ok_or(IoError::OutOfRange)
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        into.0.copy_from_slice(self.block(block)?);
        Ok(())
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        self.block(block)?.copy_from_slice(&from.0);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// The numbers that one mount here seals with, under a prefix that no other
/// has, neither one here nor one of a node, whose own are drawn at random or
/// come from a hash. What a mount writes mostly goes nowhere, since a disk that
/// boots again is the one from before it. Two users write to a disk that boots
/// again: `with_genesis` in `xtask/src/power.rs`, for the boot test's slots that
/// don't open, and the `fill` of `tools/authz-replay`, for its row `authz-full`.
///
/// No number may be given twice under one volume's key, and in a test build the
/// store watches for that. **The count of the mounts begins anew in each
/// process.** So of all processes only one may leave on a disk what it wrote to
/// a volume with this. The two users never have the same volume.
#[derive(Clone, Copy, Debug)]
pub struct OnePrefix;

impl Source for OnePrefix {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        static MOUNTS: AtomicU64 = AtomicU64::new(0);
        if sealed.is_some() {
            return Answer::Keep;
        }
        let mut prefix = [0xa5; PREFIX_LEN];
        let mount = MOUNTS.fetch_add(1, Ordering::Relaxed);
        prefix[PREFIX_LEN - 8..].copy_from_slice(&mount.to_be_bytes());
        Answer::New(prefix)
    }
}

/// Everything that a mount takes.
pub struct Room {
    frames: Vec<Block>,
    tags: Vec<Tag>,
    bitmaps: Vec<u64>,
    /// What a look at the disk before the mount works in.
    pub work: Box<Work>,
    witness: [u8; WITNESS_LEN],
}

impl std::fmt::Debug for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("what a mount takes")
    }
}

impl Room {
    /// For a volume of so many blocks.
    pub fn new(blocks: u64) -> Room {
        const FRAMES: usize = 192;
        Room {
            frames: (0..FRAMES).map(|_| Block::ZERO).collect(),
            tags: vec![Tag::FREE; FRAMES],
            bitmaps: vec![0; Memory::bitmap_words(blocks)],
            work: Box::new(Work::NEW),
            witness: [0; WITNESS_LEN],
        }
    }

    /// It, as a mount takes it.
    pub fn memory(&mut self) -> Memory<'_> {
        Memory {
            frames: &mut self.frames,
            tags: &mut self.tags,
            bitmaps: &mut self.bitmaps,
            work: &mut self.work,
            witness: &mut self.witness,
        }
    }
}

/// What becomes of the writes that no flush covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// All of them are there.
    Whole,
    /// All but one, of which some sectors are there.
    OneTorn,
    /// All but one, of which nothing is there.
    OneGone,
    /// A third of them is whole, a third torn and a third gone.
    Thirds,
    /// None is there.
    Gone,
}

impl Fate {
    /// Every one.
    pub const ALL: [Fate; 5] = [
        Fate::Whole,
        Fate::OneTorn,
        Fate::OneGone,
        Fate::Thirds,
        Fate::Gone,
    ];
}

/// Does to `disk` what a cut leaves of the entries `of`, none of which a flush
/// covered. Returns how many are torn.
pub fn lose(log: &Log, disk: &mut [u8], of: Range<usize>, fate: Fate, seed: u64) -> usize {
    let mut rng = Rng::new(seed);
    let the_one = of.start as u64 + rng.below(of.len() as u64);
    let mut torn = 0;
    for n in of {
        let is_it = n as u64 == the_one;
        // 0: whole, 1: torn, 2: gone.
        let how = match fate {
            Fate::Whole => 0,
            Fate::OneTorn if is_it => 1,
            Fate::OneGone if is_it => 2,
            Fate::OneTorn | Fate::OneGone => 0,
            Fate::Thirds => rng.below(3),
            Fate::Gone => 2,
        };
        match how {
            0 => _ = log.play(disk, n, || true),
            1 => {
                torn += 1;
                // The first sectors, or any. One is there at least, and of
                // the eight of a block one isn't.
                let some = rng.range(1, 254);
                let first = rng.range(1, 7);
                let in_order = rng.chance(1, 2);
                let mut sector = 0;
                log.play(disk, n, || {
                    let lands = match in_order {
                        true => sector < first,
                        false => some >> (sector % 8) & 1 == 1,
                    };
                    sector += 1;
                    lands
                });
            }
            _ => {}
        }
    }
    torn
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_gpt::Guid;

    fn partition(first: u64, sectors: u64) -> Partition {
        Partition {
            unique: Guid::new(1),
            first,
            last: first + sectors - 1,
            attributes: 0,
        }
    }

    /// The first sector of a log, or of an entry: these numbers, and zeros.
    fn sector(words: &[u64]) -> Vec<u8> {
        let mut s: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        s.resize(SECTOR_SIZE, 0);
        s
    }

    /// A log that says it has `count` entries.
    fn log(count: u64, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut file = sector(&[MAGIC, VERSION, count, SECTOR_SIZE as u64]);
        entries.iter().for_each(|e| file.extend(e));
        file
    }

    fn write(at: u64, octets: &[u8]) -> Vec<u8> {
        let sectors = (octets.len() / SECTOR_SIZE) as u64;
        let mut e = sector(&[at, sectors, 0, 0]);
        e.extend(octets);
        e
    }

    fn flush() -> Vec<u8> {
        sector(&[0, 0, FLUSH, 0])
    }

    #[test]
    fn a_log_is_read() {
        let part = partition(100, 32);
        let two: Vec<u8> = [[1; SECTOR_SIZE], [2; SECTOR_SIZE]].concat();
        let file = log(2, &[write(130, &two), flush(), flush()]);
        let read = Log::parse(file, &part).unwrap();
        // The third came after the count.
        assert_eq!(read.len(), 2);
        assert!(!read.is_flush(0) && read.is_flush(1) && !read.is_flush(2));
        let mut disk = vec![0; 32 * SECTOR_SIZE];
        let mut first = true;
        assert!(read.play(&mut disk, 0, || std::mem::take(&mut first)));
        assert!(
            disk[30 * SECTOR_SIZE..31 * SECTOR_SIZE]
                .iter()
                .all(|o| *o == 1)
        );
        assert!(disk[31 * SECTOR_SIZE..].iter().all(|o| *o == 0));
        assert!(read.play(&mut disk, 0, || true) && read.play(&mut disk, 1, || true));
        assert_eq!(disk[30 * SECTOR_SIZE..], two);
        // A disk that is too small takes nothing.
        assert!(!read.play(&mut disk[SECTOR_SIZE..], 0, || true));
        // Its head, the write with its two sectors, and the two flushes.
        let mut read = read;
        read.take_later();
        let within = [1, 3, 4, 5, 6, 9].map(|n| read.within(n * SECTOR_SIZE as u64));
        assert_eq!(within, [0, 0, 1, 2, 3, 3]);
    }

    /// Whatever is wrong with a log is said, and nothing of it is used.
    #[test]
    fn a_log_that_is_wrong_is_refused() {
        let part = partition(100, 32);
        let one = [1; SECTOR_SIZE];
        let whole = log(2, &[flush(), write(100, &one)]);
        assert!(Log::parse(whole.clone(), &part).is_ok());
        let cases = [
            (Vec::new(), "has no start"),
            (whole[..27].to_vec(), "has no start"),
            (vec![1; SECTOR_SIZE], "no write log"),
            // Its last octet, all of its data, and half of its head are gone.
            (
                whole[..whole.len() - 1].to_vec(),
                "entry 1 of 2 isn't whole",
            ),
            (
                whole[..3 * SECTOR_SIZE].to_vec(),
                "entry 1 of 2 isn't whole",
            ),
            (
                whole[..2 * SECTOR_SIZE + 16].to_vec(),
                "entry 1 of 2 isn't whole",
            ),
            (
                log(3, &[flush(), write(100, &one)]),
                "entry 2 of 3 isn't whole",
            ),
            (
                log(MOST_ENTRIES + 1, &[flush()]),
                "says that it has 20001 entries",
            ),
            (log(u64::MAX, &[flush()]), "entries"),
            (log(1, &[write(99, &one)]), "doesn't have"),
            (log(1, &[write(132, &one)]), "doesn't have"),
            (log(1, &[write(131, &[1; 2 * SECTOR_SIZE])]), "doesn't have"),
            (
                log(1, &[write(u64::MAX, &[1; 2 * SECTOR_SIZE])]),
                "doesn't have",
            ),
            // More data than the file has, and than an address has.
            (log(1, &[sector(&[100, 1 << 40, 0, 0])]), "isn't whole"),
            (log(1, &[sector(&[100, 1 << 55, 0, 0])]), "isn't whole"),
            (log(1, &[sector(&[100, u64::MAX, 0, 0])]), "isn't whole"),
            (
                log(1, &[sector(&[100, (1 << 55) - 1, 0, 0])]),
                "isn't whole",
            ),
            // A length that QEMU doesn't write, and a write of nothing.
            (
                log(1, &[sector(&[100, 1, 0, 512]), one.to_vec()]),
                "is neither",
            ),
            (log(1, &[sector(&[100, 0, 0, 0])]), "is neither"),
            // A flush with data, a write that is durable at once, and a discard.
            (
                log(1, &[sector(&[100, 1, FLUSH, 0]), one.to_vec()]),
                "is neither",
            ),
            (
                log(1, &[sector(&[100, 1, 2, 0]), one.to_vec()]),
                "is neither",
            ),
            (log(1, &[sector(&[100, 1, 4, 0])]), "is neither"),
        ];
        for (n, (file, why)) in cases.into_iter().enumerate() {
            let e = Log::parse(file, &part).unwrap_err();
            assert!(e.contains(why), "case {n}: {e}");
        }
    }
}
