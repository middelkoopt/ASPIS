// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A disk that logs its writes and its flushes as QEMU does, for the tests of
//! what is judged of such a log. They need no QEMU.

use aspis_gpt::{Guid, Partition, SECTOR_SIZE};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, IoError};

use crate::{Disk, FLUSH, Log, MAGIC, VERSION};

/// The first sector of the partition that the disk is.
const FIRST: u64 = 100;

/// A sector that begins with these numbers.
fn sector(words: &[u64]) -> Vec<u8> {
    let mut s: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    s.resize(SECTOR_SIZE, 0);
    s
}

/// The entry of a write of so many octets, whole sectors, to a block on.
pub fn write(block: u64, octets: &[u8]) -> Vec<u8> {
    let at = FIRST + block * (BLOCK_SIZE / SECTOR_SIZE) as u64;
    let mut entry = sector(&[at, (octets.len() / SECTOR_SIZE) as u64, 0, 0]);
    entry.extend(octets);
    entry
}

/// The entry of a flush.
pub fn flush() -> Vec<u8> {
    sector(&[0, 0, FLUSH, 0])
}

/// The partition that a disk of so many blocks is.
pub fn partition(blocks: u64) -> Partition {
    Partition {
        unique: Guid::new(1),
        first: FIRST,
        last: FIRST + blocks * (BLOCK_SIZE / SECTOR_SIZE) as u64 - 1,
        attributes: 0,
    }
}

/// Reads the log that has these entries, of a disk of so many blocks. Its head
/// says that there are `count`.
pub fn log(count: u64, entries: &[Vec<u8>], blocks: u64) -> Result<Log, String> {
    let mut file = sector(&[MAGIC, VERSION, count, SECTOR_SIZE as u64]);
    entries.iter().for_each(|e| file.extend(e));
    Log::parse(file, &partition(blocks))
}

/// Such a disk.
#[derive(Clone, Debug)]
pub struct Recorder {
    /// What is on it.
    pub disk: Disk,
    /// The log's entries.
    pub entries: Vec<Vec<u8>>,
    /// Whether a flush is one. It says that it is anyway.
    pub flushes: bool,
}

impl Recorder {
    /// An empty disk of so many blocks.
    pub fn new(blocks: u64) -> Self {
        Self {
            disk: Disk(vec![0; blocks as usize * BLOCK_SIZE]),
            entries: Vec::new(),
            flushes: true,
        }
    }

    /// How long the log's file is by now.
    pub fn octets(&self) -> u64 {
        let entries: usize = self.entries.iter().map(Vec::len).sum();
        (SECTOR_SIZE + entries) as u64
    }

    /// Its log.
    pub fn log(&self) -> Result<Log, String> {
        log(self.entries.len() as u64, &self.entries, self.disk.blocks())
    }
}

impl BlockDevice for &mut Recorder {
    fn blocks(&self) -> u64 {
        self.disk.blocks()
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        self.disk.read(block, into)
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        self.entries.push(write(block, &from.0));
        self.disk.write(block, from)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        if self.flushes {
            self.entries.push(flush());
        }
        Ok(())
    }
}
