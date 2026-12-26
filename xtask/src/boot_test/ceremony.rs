// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rows in which a person founds a realm (C36; ADR 0029). The person is a
//! scripted one ([`Scripted`]), and all else is what `cargo xtask found` does
//! (`found`): the same questions, disks and images, and the same boot. **Only
//! the keys are a test's,** which everybody has: a real search takes minutes.

use std::path::Path;
use std::time::Duration;

use aspis_ceremony::code::Code;
use aspis_ceremony::hand_over::RecoveryKey;

use super::*;
use crate::found::scripted::Scripted;
use crate::found::{self, Founded, InQemu, Names, person};

/// What the person answers.
const DOMAIN: &str = "realm.example";
const ADMINISTRATOR: &str = "alice";
/// The node's disk.
const DISK: &str = "realm.img";

/// A realm from a person's answers, and the first start after it (C36).
///
/// 1. The founding itself, as a person has it.
/// 2. The everyday image, without the ceremony, with a client that says what is
///    there: the same realm and node, the live keys, the first signed root, and
///    the object that the provider starts with. It ends by an orderly shutdown.
///
/// Then neither secret may be in any file of the run or in any line.
pub(super) const CEREMONY_FOUND: Run = Run {
    name: "ceremony-found",
    images: Images::FoundedAsked,
    args: "root.keys.test-key=0",
    limit_s: LONG,
    store: Some(Store::Founds(&FOUNDED_ASKED)),
    ..EMPTY
};
const FOUNDED_ASKED: Run = Run {
    name: "ceremony-found",
    images: Images::FoundedAsked,
    // The founding has the first nine.
    args: "root.keys.test-key=9",
    types: LATER_START,
    require: &[
        "asked: its root is signed at epoch 1",
        "asked: its live keys are for the purposes [",
        "shutdown: authz: finished, after ",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    reject: SICK,
    script: &[(AS_FOUNDED, "poweroff")],
    script_step: LONG,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};
const AS_FOUNDED: &str = "asked: the realm is as it was founded";
/// What no boot with these servers may show.
const SICK: &[&str] = &[
    " panicked: ",
    "started authz run 2",
    "started keys run 2",
    "storage: the volume has stopped",
    "it didn't answer in time",
    "authz: what is stored isn't what it must be",
    "authz: the tree is damaged",
    "authz: nobody knows whether a commit was stored",
];
const ASKED_REALM: &str = "asked: the realm's ID is ";
const ASKED_NODE: &str = "asked: this is the node ";

/// A founding that is done.
struct Done {
    founded: Founded,
    names: Names,
    /// The two secrets, as the person saw them.
    secrets: [String; 2],
}

/// Founds a realm in the run's directory, as a person would.
fn by_a_person(r: &Run) -> Result<Done, String> {
    let dir = out().join(format!("run-{}", r.name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let names = Names::of(&dir.join(DISK))?;
    let mut person = Scripted::new(DOMAIN, ADMINISTRATOR, FIXED, names.disk.clone());
    let mut machines = InQemu {
        founding: made(Images::Founding),
        everyday: made(Images::Founded),
        work: format!("boot-test/run-{}", r.name),
        args: format!("{} {}", found::ARGS, r.args),
        smp: r.smp,
        config: r.config.into(),
    };
    let most = Duration::from_secs(limit(r, env::var_os("CI").is_some()));
    let founded = found::found(&names, &mut person, &mut machines, most)?;
    eprintln!(
        "xtask: the node took {:.1} s to found a realm",
        founded.took.as_secs_f32()
    );
    for line in founded.log.lines().filter(|l| l.contains("measured: ")) {
        eprintln!("xtask: {line}");
    }
    if !person.is_done() {
        return Err("the secrets were left on the screen".into());
    }
    let secrets = person.secrets.map(|s| s.map(|s| s.to_string()));
    let secrets = secrets.ok_or("nobody saw the secrets")?;
    healthy(&founded.log)?;
    if let Some(line) = phrase::shown(&founded.log, &phrase::phrases(FIXED)) {
        return Err(format!(
            "line {line} of the founding's log has a passphrase"
        ));
    }
    Ok(Done {
        founded,
        names,
        secrets,
    })
}

/// Whether nothing went wrong beside the founding.
fn healthy(seen: &str) -> Result<(), String> {
    let bad = NEVER.iter().chain(SICK).find(|t| seen.contains(**t));
    bad.map_or(Ok(()), |t| Err(format!("the founding's log has \"{t}\"")))
}

/// [`Store::Founds`].
pub(super) fn founds(r: &Run, next: &Run) -> Result<String, String> {
    let done = by_a_person(r)?;
    let dir = out().join(format!("run-{}", r.name));
    let disk = Disk {
        run: r,
        image: done.names.disk.clone(),
        dir: dir.clone(),
    };
    let first = disk.look(1, &done.founded.log)?;
    let next = disk.on(next);
    boots(&disk, next.images)?;
    let seen = disk.boot(&next, 2)?;
    let second = disk.look(2, &seen)?;
    store_disk::went_on(&first.volume, &second.volume)?;
    is_the_same(&done.founded, &seen)?;
    nowhere(&done.secrets, &dir, &[&done.founded.log, &seen])?;
    Ok(seen)
}

/// Has the disk boot other images from now on.
fn boots(disk: &Disk<'_>, images: Images) -> Result<(), String> {
    let esp = disk.dir.join("esp.img");
    let images = made(images);
    image::replace_esp(&disk.image, &esp, &images, &esp::Boot::default())
}

/// Whether the client of a later boot found the realm that was founded.
fn is_the_same(founded: &Founded, seen: &str) -> Result<(), String> {
    let hex = |id: &[u8]| id.iter().map(|o| format!("{o:02x}")).collect::<String>();
    for (before, want) in [
        (ASKED_REALM, hex(&founded.realm.octets())),
        (ASKED_NODE, hex(&founded.node.authority().octets())),
    ] {
        if words_after(seen, before)[..] != [&want[..]] {
            return Err(format!("no \"{before}{want}\""));
        }
    }
    match seen.contains(&format!("of the realm {DOMAIN}")) {
        true => Ok(()),
        false => Err("the realm has another name".into()),
    }
}

/// Looks for both secrets in every file of the run and in what the boots
/// showed: as octets, as digits in either case, and as they were shown.
fn nowhere(secrets: &[String; 2], dir: &Path, logs: &[&str]) -> Result<(), String> {
    let [recovery, code] = secrets;
    let wanted = wanted(recovery, code)?;
    let of = |e: std::io::Error| format!("{}: {e}", dir.display());
    for file in fs::read_dir(dir).map_err(of)? {
        let file = file.map_err(of)?.path();
        if !file.is_file() {
            continue;
        }
        let found = fs::File::open(&file).and_then(|f| wanted.find(f));
        if let Some((what, at)) = found.map_err(of)?.first() {
            return Err(format!("{} has {what}, at {at:#x}", file.display()));
        }
    }
    for log in logs {
        let found = wanted.find(log.as_bytes()).map_err(of)?;
        if let Some((what, at)) = found.first() {
            return Err(format!("a log has {what}, at {at:#x}"));
        }
    }
    Ok(())
}

/// Both secrets in every form that they could have.
fn wanted(recovery: &str, code: &str) -> Result<Secrets, String> {
    let digits = recovery.replace(' ', "");
    let octets: Option<Vec<u8>> = (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok())
        .collect();
    let octets: Option<[u8; 32]> = octets.and_then(|o| o.try_into().ok());
    let octets = octets.ok_or("what was shown is no recovery key")?;
    // As the person's program reads them, so that this looks for the right
    // thing.
    let key = RecoveryKey::copied(&octets).ok_or("the recovery key is zeros")?;
    if *person::recovery_text(&key) != recovery {
        return Err("the recovery key was shown in another form".into());
    }
    let read = Code::read(code.as_bytes()).ok_or("what was shown is no code")?;
    let mut all = Secrets::new();
    all.octets(RECOVERY, &octets);
    all.whole(CODE, read.octets().to_vec());
    let plain = [
        (RECOVERY_TEXT, recovery.to_string()),
        (RECOVERY_TEXT, digits),
        (CODE_TEXT, code.to_string()),
        (CODE_TEXT, code.replace('-', "")),
    ];
    for (what, text) in plain {
        // A half is enough.
        for text in [text.to_uppercase(), text] {
            all.octets(what, text.as_bytes());
        }
    }
    Ok(all)
}

const RECOVERY: &str = "the recovery key";
const RECOVERY_TEXT: &str = "the recovery key's digits";
const CODE: &str = "the first administrator's code";
const CODE_TEXT: &str = "the digits of the first administrator's code";

#[cfg(test)]
mod tests {
    use super::*;

    /// The search finds each secret in each form, wherever it is, and nothing
    /// where there is none.
    #[test]
    fn the_search_finds_what_is_planted() {
        let octets: [u8; 32] = std::array::from_fn(|i| (i * 5 + 0x31) as u8);
        let code = Code::copied(&std::array::from_fn(|i| (i * 9 + 0x42) as u8)).unwrap();
        let recovery = person::recovery_text(&RecoveryKey::copied(&octets).unwrap());
        let secrets = [recovery.to_string(), code.text().as_str().to_string()];
        let dir = std::env::temp_dir().join(format!("aspis-nowhere-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("realm.img");
        let blank = vec![0xa5; 9_000];
        fs::write(&file, &blank).unwrap();
        assert_eq!(nowhere(&secrets, &dir, &["a log"]), Ok(()));

        let digits = secrets[0].replace(' ', "");
        for planted in [
            octets.to_vec(),
            octets[16..].to_vec(),
            digits.clone().into_bytes(),
            digits.to_uppercase().into_bytes(),
            secrets[0].clone().into_bytes(),
            code.octets().to_vec(),
            secrets[1].clone().into_bytes(),
            secrets[1].to_uppercase().into_bytes(),
            secrets[1].replace('-', "").into_bytes(),
        ] {
            for at in [0, 4_090, blank.len()] {
                let there = [&blank[..at], &planted, &blank[at..]].concat();
                fs::write(&file, there).unwrap();
                assert!(nowhere(&secrets, &dir, &[]).is_err(), "{planted:x?}");
            }
            fs::write(&file, &blank).unwrap();
            if let Ok(line) = String::from_utf8(planted) {
                let log = format!("[ 1.0] founding: {line}\n");
                assert!(nowhere(&secrets, &dir, &[&log]).is_err());
            }
        }
        fs::remove_dir_all(&dir).unwrap();
        assert!(wanted("no key", &secrets[1]).is_err());
        assert!(wanted(&secrets[0], "no code").is_err());
    }

    #[test]
    fn a_founding_that_wasnt_well() {
        assert_eq!(healthy("founding: ceremony: step 1"), Ok(()));
        for line in [
            "keys panicked: a test",
            "started authz run 2",
            "can't keep ",
        ] {
            assert!(healthy(line).is_err(), "{line}");
        }
    }
}
