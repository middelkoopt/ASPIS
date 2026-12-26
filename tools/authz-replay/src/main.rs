// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What xtask has done to the disk of a boot, which has ended:
//!
//! - `replay` cuts the power at every write of the run `authz-power`
//!   ([`authz_replay::replay`]).
//! - `fill` fills the realm's tree between the boots of `authz-full`
//!   ([`authz_replay::fill`]).
//!
//! The volume's key is a line of standard input, and is on no command line.

use std::error::Error;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use std::{env, io, thread};

use aspis_gpt::{Guid, Partition, SECTOR_SIZE};
use aspis_object_id::ObjectId;
use aspis_power_loss::Log;
use authz_replay::fill::fill;
use authz_replay::look::Volume;
use authz_replay::replay::{Told, replay};

const USAGE: &str = "authz-replay fill|replay --image FILE --first SECTOR --last SECTOR \
                     --node ID < KEY; and for replay --log FILE --told FILE --seed N";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("authz-replay: {e}");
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
    let node: ObjectId = ObjectId::from_octets(octets(&value("--node")?)?);
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let volume = Volume {
        key: octets(line.trim())?,
        node: node.authority(),
    };

    let sectors = place.last.checked_sub(place.first).ok_or("no partition")? + 1;
    let mut was = vec![0; usize::try_from(sectors)? * SECTOR_SIZE];
    let mut image = fs::File::options()
        .read(true)
        .write(does == "fill")
        .open(image)?;
    let start = SeekFrom::Start(place.first * SECTOR_SIZE as u64);
    image.seek(start)?;
    image.read_exact(&mut was)?;
    if does == "fill" {
        let filled = fill(&mut was, &volume)?;
        image.seek(start)?;
        image.write_all(&was)?;
        println!(
            "authz-replay: the tree has {} nodes, with {} policies, at epoch {}",
            filled.nodes, filled.policies, filled.epoch
        );
        return Ok(());
    }
    if does != "replay" {
        return Err(USAGE.into());
    }
    let log = Log::read(&PathBuf::from(value("--log")?), &place)?;
    let told = Told::read(&fs::read_to_string(value("--told")?)?)?;
    let seed: u64 = value("--seed")?.parse()?;
    // The machine has other work too.
    let threads = thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
    let began = Instant::now();
    let found = replay(&log, &was, &volume, &told, seed, threads, None)?;
    println!(
        "authz-replay: all is right: {} losses of power at {} writes, {} writes torn, {} times \
         the epoch under way was there, epoch {} at the last flush, seed {seed}, judged in {:.1} s \
         by {threads} threads",
        found.disks,
        found.writes,
        found.torn,
        found.newer,
        found.last,
        began.elapsed().as_secs_f32(),
    );
    Ok(())
}

/// 32 octets, as hexadecimal digits: a key, or an object's ID.
fn octets(hex: &str) -> Result<[u8; 32], &'static str> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    let digit = |o: u8| char::from(o).to_digit(16);
    let of = |[a, b]: &[u8; 2]| Some((digit(*a)? << 4 | digit(*b)?) as u8);
    let octets: Option<Vec<u8>> = pairs.iter().map(of).collect();
    octets
        .filter(|_| rest.is_empty())
        .and_then(|k| k.try_into().ok())
        .ok_or("the key or the ID isn't 64 hexadecimal digits")
}
