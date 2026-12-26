// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 7: the root key is saved, and with it what opens its file and the
//! first administrator's code, encrypted to the person's key. Both are read
//! back and compared, the file is opened with the recovery key that is still
//! in memory, and the root key is erased. **All of it comes before the realm
//! exists.** A crash after the commit could otherwise leave a realm whose root
//! key nobody can open.
//!
//! **The recovery key never leaves this step.** It comes from the key service
//! into memory that clears itself, and goes into the hand-over and back to
//! the key service.
//!
//! **The areas are written only where question 7 was asked about.** An hour
//! may have passed since, and another disk may be there now, with the only
//! root key of another realm. So the run looks before each of its two writes
//! ([`Held`]).

use alloc::{vec, vec::Vec};

use aspis_crypto::{Zeroizing, hash::sha3_256};
use aspis_log::fixed;

use super::{
    cx::Cx,
    end::{Awaited, Saved, Service, Stop},
    keys::{Made, secret},
    limits::TRIES,
    look::Looked,
};
use crate::{
    code::Code,
    disk::{Area, Body, Disk, DiskError, SECTOR},
    hand_over::{self, About, KeyName, RecoveryKey, XWingPublicKey},
    world::{EmergencyDigest, PIECE, Point, RootError, World},
};

/// **The proof that the root key's file and the hand-over were read back from
/// the disk, that the file opens with the recovery key that was handed over,
/// and that the key service has erased the root key.** Only [`save`] makes
/// one, and nothing is handed in without one.
///
/// The key service has kept the emergency public key of that root key, for as
/// long as it runs. Its secret half was checked with the root key.
pub(super) struct Erased {
    emergency: EmergencyDigest,
    /// What the disk must hold when the realm is handed in.
    held: Held,
}

impl Erased {
    /// Which emergency key the file that was saved can open copies for.
    pub fn emergency(&self) -> &EmergencyDigest {
        &self.emergency
    }

    /// Whether both areas are still on the disk as they were read back. **Not
    /// for the first `found` without it:** a realm whose hand-over is gone by
    /// then has a root key that nobody can open.
    pub fn is_there<W: World>(&mut self, cx: &mut Cx<'_, W>) -> Result<(), Stop> {
        for _ in 0..TRIES {
            if self.held.is_same(cx)? {
                return Ok(());
            }
            // A disk that failed once may answer again.
            let _ = cx.open_again()?;
        }
        Err(Stop::Silent(Service::Disk))
    }
}

/// Step 7. If the disk doesn't give both back, they are made and written
/// anew, 3 times in all. `code` and the recovery key are encrypted to `to`.
pub(super) fn save<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    made: &Made,
    to: &XWingPublicKey,
    code: &Code,
) -> Result<Erased, Stop> {
    let mut held = Held::new(looked);
    for _ in 0..TRIES {
        let Some((length, recovery)) = keep(cx, &mut held, made, to, code)? else {
            fixed!(
                cx,
                WARNING,
                "the disk didn't give back the root key's file and the hand-over, which are written anew"
            );
            continue;
        };
        let checked = root(cx, |w, until| w.check(length, &recovery, until))?;
        drop(recovery);
        match checked {
            Ok(()) => {}
            Err(RootError::BadFile | RootError::OutOfOrder { .. }) => continue,
            Err(error) => return Err(Stop::Root(error)),
        }
        root(cx, |w, until| w.end(until))?.map_err(Stop::Root)?;
        fixed!(
            cx,
            NOTICE,
            "the root key is saved, was read back, and is erased from memory"
        );
        // Whoever asked the person compares it with the key that they made.
        let name = KeyName::of(to);
        cx.log(format_args!(
            "the recovery key and the first administrator's code are encrypted to the key {name}"
        ));
        return Ok(Erased {
            emergency: made.emergency,
            held,
        });
    }
    Err(Stop::NotKept)
}

/// A call about the root key, which is made again while the key service says
/// "not now".
pub(super) fn root<W: World, T>(
    cx: &mut Cx<'_, W>,
    mut call: impl FnMut(&mut W, crate::world::Time) -> Result<T, RootError>,
) -> Result<Result<T, RootError>, Stop> {
    let until = cx.until(cx.limits.call)?;
    let done = cx.wait(Point::Keys, until, |cx| {
        let done = cx.call_before(Service::Keys, until, &mut call)?;
        match done {
            Err(RootError::NotNow(_)) => Ok(None),
            done => Ok(Some(done)),
        }
    })?;
    done.ok_or(Stop::Late(Awaited::Change))
}

/// Encrypts the key, writes the file and the hand-over, opens the disk again,
/// compares what comes back, and stages the file in the key service. It gives
/// the file's length and the recovery key from memory, or None if the disk
/// failed or gave back something else.
fn keep<W: World>(
    cx: &mut Cx<'_, W>,
    held: &mut Held,
    made: &Made,
    to: &XWingPublicKey,
    code: &Code,
) -> Result<Option<(u16, RecoveryKey)>, Stop> {
    root(cx, |w, until| w.seal(until))?.map_err(Stop::Root)?;
    let file = root(cx, |w, until| w.sealed(until))?.map_err(Stop::Root)?;
    let recovery = root(cx, |w, until| w.recovery(until))?.map_err(Stop::Root)?;
    let about = About {
        realm: &made.ids.realm,
        node: &made.ids.node,
        file: &file,
    };
    let sealed = hand_over::seal(to, &about, &recovery, code, &*secret(cx)?);
    let sealed = sealed.ok_or(Stop::HandOver)?;
    let file = Body::of_file(&file);
    // The hand-over goes last, and only where the whole file is. So no disk
    // but the one that is read back has both.
    let is_written = cx.open_again()?.is_ok()
        && held.write(cx, Area::RootFile, &file)?
        && held.write(cx, Area::HandOver, &sealed)?
        && cx.flush()?.is_ok()
        && cx.open_again()?.is_ok();
    if !is_written {
        return Ok(None);
    }
    let mut read = |area, written: &Body| {
        let read = cx.read(area)?.ok().flatten();
        Ok::<_, Stop>(read.filter(|read| read.octets() == written.octets()))
    };
    let (Some(file), Some(_)) = (read(Area::RootFile, &file)?, read(Area::HandOver, &sealed)?)
    else {
        return Ok(None);
    };
    // The key service gets what came from the disk.
    let length = stage(cx, &file)?.ok();
    Ok(length.map(|length| (length, recovery)))
}

/// The two areas that this step writes, in the disk's order.
const AREAS: [Area; 2] = [Area::RootFile, Area::HandOver];

// They follow each other, so a sector's place in `Held::sectors` is its
// distance from the first.
const _: () = {
    let file = Area::RootFile;
    assert!(file.first() + file.sectors() == Area::HandOver.first());
};

/// **What the disk must still hold in the two areas:** first what question 7
/// showed, and then what this run has written. A disk that holds anything
/// else is another one, or one that loses what it is given. Nothing is
/// written to it.
struct Held {
    /// The digests that question 7 showed, each None for zeros.
    shown: [Option<[u8; 32]>; 2],
    /// The hashes that each sector of the two areas may have. Empty before
    /// the first look. A sector has more than one if nobody knows whether a
    /// write of it was done.
    sectors: Vec<Vec<[u8; 32]>>,
}

impl Held {
    fn new(looked: &Looked) -> Self {
        Self {
            shown: [looked.root_file, looked.hand_over],
            sectors: Vec::new(),
        }
    }

    /// Writes one of the areas, if it is still the same disk. False if the
    /// disk failed.
    fn write<W: World>(
        &mut self,
        cx: &mut Cx<'_, W>,
        area: Area,
        body: &Body,
    ) -> Result<bool, Stop> {
        if !self.is_same(cx)? {
            return Ok(false);
        }
        let mut noted = Noted {
            disk: cx.drive()?,
            held: self,
        };
        Ok(crate::disk::write(&mut noted, area, body).is_ok())
    }

    /// False if the disk doesn't answer. If it is another one, the run stops.
    fn is_same<W: World>(&mut self, cx: &mut Cx<'_, W>) -> Result<bool, Stop> {
        let is_first = self.sectors.is_empty();
        let mut there = Vec::new();
        for (area, shown) in AREAS.into_iter().zip(self.shown) {
            let mut octets = Zeroizing::new(vec![0; area.sectors() as usize * SECTOR]);
            if cx.drive()?.read(area.first(), &mut octets).is_err() {
                return Ok(false);
            }
            // As `disk::digest` gives it.
            let is_zero = octets.iter().all(|octet| *octet == 0);
            let digest = (!is_zero).then(|| sha3_256(&octets));
            if is_first && digest != shown {
                return Err(Stop::OtherDisk);
            }
            there.extend(octets.chunks(SECTOR).map(sha3_256));
        }
        if is_first {
            self.sectors = there.into_iter().map(|hash| vec![hash]).collect();
            return Ok(true);
        }
        let mut both = self.sectors.iter().zip(&there);
        if both.all(|(may, hash)| may.contains(hash)) {
            return Ok(true);
        }
        fixed!(
            cx,
            WARNING,
            "the root key that this run may have left on a disk belongs to no realm"
        );
        Err(Stop::OtherDisk)
    }

    /// Notes what was written from sector `first` on, or what may have been.
    fn note(&mut self, first: u32, from: &[u8], is_done: bool) {
        // Nothing before the first of the two areas is written here.
        let at = first.saturating_sub(Area::RootFile.first()) as usize;
        for (may, sector) in self.sectors.iter_mut().skip(at).zip(from.chunks(SECTOR)) {
            if is_done {
                may.clear();
            }
            may.push(sha3_256(sector));
        }
    }
}

/// The disk, with a note of each write.
struct Noted<'a, D> {
    disk: D,
    held: &'a mut Held,
}

impl<D: Disk> Disk for Noted<'_, D> {
    type Error = D::Error;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), D::Error> {
        self.disk.read(first, to)
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), D::Error> {
        let done = self.disk.write(first, from);
        self.held.note(first, from, done.is_ok());
        done
    }
}

/// Reads the saved file, and stages it in the key service. The inner error
/// says why the disk doesn't give it.
pub(super) fn staged<W: World>(cx: &mut Cx<'_, W>) -> Result<Result<u16, Stop>, Stop> {
    match cx.read(Area::RootFile)? {
        Ok(Some(file)) => stage(cx, &file),
        Ok(None) => Ok(Err(Stop::NotSaved(Saved::Missing))),
        Err(DiskError::Disk(_)) => Ok(Err(Stop::Silent(Service::Disk))),
        Err(_) => Ok(Err(Stop::NotSaved(Saved::Damaged))),
    }
}

/// Stages a file, piece by piece, and gives its length.
fn stage<W: World>(cx: &mut Cx<'_, W>, file: &Body) -> Result<Result<u16, Stop>, Stop> {
    // The area has 4,096 octets.
    let Ok(length) = u16::try_from(file.octets().len()) else {
        return Ok(Err(Stop::NotSaved(Saved::Damaged)));
    };
    let offsets = (0..length).step_by(PIECE);
    for (offset, piece) in offsets.zip(file.octets().chunks(PIECE)) {
        let filled = root(cx, |w, until| w.fill(offset, piece, until))?;
        match filled {
            Ok(()) => {}
            // It is longer than any root key's file.
            Err(RootError::OutOfOrder { .. }) => return Ok(Err(Stop::NotSaved(Saved::Damaged))),
            Err(error) => return Err(Stop::Root(error)),
        }
    }
    Ok(Ok(length))
}
