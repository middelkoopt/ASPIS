// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second disk of a founding, as this computer reads and writes it. Its
//! areas are `aspis_ceremony::disk`'s.
//!
//! **The node reads the answers while they are written.** So the header goes
//! first, as zeros, and comes last, and each part is on the disk before the
//! next: what the node finds in between is no answer.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aspis_ceremony::disk::{self, Area, Body, Disk, DiskError, SECTOR};
use aspis_object_id::ObjectId;

/// How large the disk is. The areas end after 384 KiB.
const SIZE: u64 = 1 << 20;

/// A file with a disk in it.
pub struct Second {
    path: PathBuf,
    sectors: Sectors,
}

struct Sectors(File);

impl Disk for Sectors {
    type Error = io::Error;

    fn read(&mut self, first: u32, to: &mut [u8]) -> io::Result<()> {
        self.0.read_exact_at(to, u64::from(first) * SECTOR as u64)
    }

    fn write(&mut self, first: u32, from: &[u8]) -> io::Result<()> {
        self.0
            .write_all_at(from, u64::from(first) * SECTOR as u64)?;
        self.0.sync_data()
    }
}

/// What the results say of the realm.
pub struct Results {
    pub realm: ObjectId,
    pub node: ObjectId,
    pub domain: String,
}

impl Second {
    /// Makes a new one, for its owner alone.
    pub fn create(path: &Path) -> Result<Self, String> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(0o600);
        Self::with(path, &options, |file| file.set_len(SIZE))
    }

    /// Opens one that is there.
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::with(path, OpenOptions::new().read(true).write(true), |_| Ok(()))
    }

    fn with(
        path: &Path,
        options: &OpenOptions,
        then: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Self, String> {
        let file = options.open(path).and_then(|f| then(&f).map(|()| f));
        let file = file.map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self {
            path: path.into(),
            sectors: Sectors(file),
        })
    }

    fn of(&self, what: &str, e: &DiskError<io::Error>) -> String {
        let disk = self.path.display();
        match e {
            DiskError::Disk(e) => format!("The {what} on {disk}: {e}"),
            e => format!("The {what} on {disk} isn't whole ({e:?})."),
        }
    }

    /// Writes the answers.
    pub fn answer(&mut self, answers: &Body) -> Result<(), String> {
        let written = self.sectors.write(Area::Answers.first(), &[0; SECTOR]);
        let written = written
            .map_err(DiskError::Disk)
            .and_then(|()| disk::write(&mut self.sectors, Area::Answers, answers));
        written.map_err(|e| self.of("answers", &e))
    }

    fn body(&mut self, area: Area, what: &str) -> Result<Body, String> {
        match disk::read(&mut self.sectors, area) {
            Ok(Some(body)) => Ok(body),
            Ok(None) => Err(format!("{} has no {what}.", self.path.display())),
            Err(e) => Err(self.of(what, &e)),
        }
    }

    /// The answers that are there.
    pub fn answers(&mut self) -> Result<Body, String> {
        self.body(Area::Answers, "answers")
    }

    /// What the node says that it made.
    pub fn results(&mut self) -> Result<Results, String> {
        let body = self.body(Area::Results, "results")?;
        // The reader has checked that it is their record.
        let results = body.as_results().ok_or("the results aren't a record")?;
        Ok(Results {
            realm: ObjectId::from_octets(results.realm),
            node: ObjectId::from_octets(results.node),
            domain: results.domain.to_string(),
        })
    }

    /// The root key's file, encrypted.
    pub fn root_file(&mut self) -> Result<Vec<u8>, String> {
        let body = self.body(Area::RootFile, "file of the root key")?;
        Ok(body.octets().to_vec())
    }

    /// What the node hands over, encrypted.
    pub fn hand_over(&mut self) -> Result<Vec<u8>, String> {
        let body = self.body(Area::HandOver, "record that hands over the secrets")?;
        Ok(body.octets().to_vec())
    }

    /// Clears what was handed over, and looks.
    pub fn forget_hand_over(&mut self) -> Result<(), String> {
        let area = Area::HandOver;
        let zeros = vec![0; area.sectors() as usize * SECTOR];
        let cleared = self.sectors.write(area.first(), &zeros);
        cleared.map_err(|e| self.of("record that hands over the secrets", &DiskError::Disk(e)))?;
        match disk::digest(&mut self.sectors, area) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(format!(
                "What was handed over is still on {}.",
                self.path.display()
            )),
            Err(e) => Err(self.of("record that hands over the secrets", &e)),
        }
    }
}
