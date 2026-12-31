// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What xtask has done to the disk of a node after a founding has ended (the
//! library's documentation):
//!
//! - `take` has the provider take the code, and writes its object back.
//! - `taken` finds that the code was used, on a disk after `take`.
//! - `replay` cuts the power at every write of the founding
//!   ([`authz_replay::replay`]). Each time there is no realm, or a whole one,
//!   which takes the code.
//!
//! The volume's key and the code are lines of standard input, and are on no
//! command line.

use std::collections::BTreeSet;
use std::error::Error;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime};
use std::{env, fs, io, thread};

use aspis_crypto::hash::Sha3_256;
use aspis_gpt::{Guid, Partition, SECTOR_SIZE};
use aspis_object_id::Uuid;
use aspis_power_loss::Log;
use authz_replay::look::{Stage, Volume, look};
use authz_replay::replay::{Told, replay};
use first_login::{Login, Person, read, write};

const USAGE: &str = "first-login take|taken|replay --image FILE --first SECTOR --last SECTOR \
                     --node UUID --name NAME < KEY AND CODE; and for replay --log FILE --after \
                     OCTETS --seed N";

/// How much later `taken` looks than `take`, in seconds. In `take` the provider
/// lives through several minutes, with no time for whoever runs it. A date before
/// its last login would be one that went back, and then it wants another key for
/// its tokens.
const LATER: i64 = 3_600;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("first-login: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let does = args.next().ok_or(USAGE)?;
    let mut value = |name: &str| match (args.next(), args.next()) {
        (Some(is), Some(value)) if is == name => Ok(value),
        _ => Err(USAGE),
    };
    let image = PathBuf::from(value("--image")?);
    let place = Partition {
        unique: Guid::new(1),
        first: value("--first")?.parse()?,
        last: value("--last")?.parse()?,
        attributes: 0,
    };
    let node = Uuid::from_octets(octets(&value("--node")?)?);
    let name = value("--name")?;
    let (mut key, mut code) = (String::new(), String::new());
    io::stdin().read_line(&mut key)?;
    io::stdin().read_line(&mut code)?;
    let volume = Volume {
        key: octets(key.trim())?,
        node,
    };
    let who = Person {
        name,
        code: code.trim().into(),
    };
    let date = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let date = i64::try_from(date.as_secs())?;

    let sectors = place.last.checked_sub(place.first).ok_or("no partition")? + 1;
    let mut was = vec![0; usize::try_from(sectors)? * SECTOR_SIZE];
    let mut image = fs::File::options()
        .read(true)
        .write(does == "take")
        .open(image)?;
    let start = SeekFrom::Start(place.first * SECTOR_SIZE as u64);
    image.seek(start)?;
    image.read_exact(&mut was)?;
    match &*does {
        "take" => {
            whole(&was, &volume)?;
            let object = read(was.clone(), &volume)?.takes(&who, date)?;
            image.seek(start)?;
            image.write_all(&write(was, &volume, &object)?)?;
            println!("first-login: the realm is whole, and the code was good, once");
        }
        "taken" => {
            whole(&was, &volume)?;
            read(was, &volume)?.has_taken(&who, date + LATER)?;
            println!("first-login: the code was used, and the passphrase is good");
        }
        "replay" => {
            let log = Log::read(&PathBuf::from(value("--log")?), &place)?;
            let after: u64 = value("--after")?.parse()?;
            let seed: u64 = value("--seed")?.parse()?;
            cut(&log, &was, &volume, &who, date, after, seed)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// The realm that is there has its first epoch, and all of it is as it must be.
fn whole(partition: &[u8], volume: &Volume) -> Result<Stage, String> {
    let stage = look(partition.to_vec(), volume, true)?;
    match stage.epoch {
        1 => Ok(stage),
        0 => Err("there is no realm".into()),
        more => Err(format!("the realm is at epoch {more}")),
    }
}

/// Cuts the power at every write of the founding. The node said that the realm
/// exists when the log of writes had `after` octets, and it stays from then on.
fn cut(
    log: &Log,
    was: &[u8],
    volume: &Volume,
    who: &Person,
    date: i64,
    after: u64,
    seed: u64,
) -> Result<(), String> {
    let mut last = was.to_vec();
    (0..log.len()).for_each(|n| _ = log.play(&mut last, n, || true));
    let founded = whole(&last, volume)?;
    let told = Told {
        bodies: [(1, founded.body)].into(),
        answered: vec![(1, after)],
    };
    // A passphrase costs what it does everywhere, so each state is tried once.
    let tried = Mutex::new(BTreeSet::new());
    let login = |left: Vec<u8>, stage: &Stage| {
        if stage.epoch == 0 {
            return Ok(());
        }
        let login = read(left, volume)?;
        if !tried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(hash(&login))
        {
            return Ok(());
        }
        login.takes(who, date).map(drop)
    };
    // The machine has other work too.
    let threads = thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
    let began = Instant::now();
    let found = replay(log, was, volume, &told, seed, threads, Some(&login))?;
    let tried = tried.into_inner().unwrap_or_else(PoisonError::into_inner);
    if tried.is_empty() || found.disks == 0 {
        return Err("nothing was tried".into());
    }
    println!(
        "first-login: all is right: {} losses of power at {} writes, {} writes torn; {} times the \
         realm was there before the node said so; the code is good in each of the {} states of \
         a realm; seed {seed}, judged in {:.1} s by {threads} threads",
        found.disks,
        found.writes,
        found.torn,
        found.newer,
        tried.len(),
        began.elapsed().as_secs_f32(),
    );
    Ok(())
}

fn hash(login: &Login) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(&login.object);
    for (path, record) in &login.tree {
        hash.update(&path.octets());
        hash.update(record);
    }
    hash.finalize()
}

/// So many octets, as hexadecimal digits: a key, or a node's UUID.
fn octets<const N: usize>(hex: &str) -> Result<[u8; N], &'static str> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    let digit = |o: u8| char::from(o).to_digit(16);
    let of = |[a, b]: &[u8; 2]| Some((digit(*a)? << 4 | digit(*b)?) as u8);
    let octets: Option<Vec<u8>> = pairs.iter().map(of).collect();
    octets
        .filter(|_| rest.is_empty())
        .and_then(|k| k.try_into().ok())
        .ok_or("the key or the node isn't so many hexadecimal digits")
}
