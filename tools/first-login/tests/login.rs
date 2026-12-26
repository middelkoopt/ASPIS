// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tool on what a founding stores, made here: the boot test has the real
//! one. A tool that is content with anything would show nothing, so some of
//! it is wrong here, and each must be found.

use aspis_ceremony::code::Code;
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_power_loss::{Disk, OnePrefix, Room};
use aspis_provider::rows::{MANAGER, OBJECT, first_contents};
use aspis_store::mount::{format, mount};
use aspis_store::{BLOCK_SIZE, Block, KEY_LEN, LOCK_LEN, Numbers};
use authz_replay::look::Volume;
use first_login::{Login, Person, read, write};
use world::{NOW, World, ada, administrators, first_code, person_record};

#[path = "../../../crates/provider/tests/world/outside.rs"]
mod world;

/// A realm of the provider's tests, whose first administrator is Ada.
fn login() -> Login {
    let world = World::new(1);
    let records = world.flat.records.iter();
    Login {
        tree: records.map(|(p, r)| (*p, r.clone())).collect(),
        object: world.store.clone(),
    }
}

fn who(code: &Code) -> Person {
    Person {
        name: "ada".into(),
        code: code.text().as_str().into(),
    }
}

#[test]
fn the_code_is_good_once() {
    let first = login();
    let ada = who(&first_code());
    assert!(first.has_taken(&ada, NOW).is_err(), "nobody has used it");
    let object = first.takes(&ada, NOW).unwrap();
    assert_ne!(object, first.object);
    let later = Login { object, ..first };
    assert_eq!(later.has_taken(&ada, NOW), Ok(()));
    assert!(later.takes(&ada, NOW).is_err(), "a second time");
}

#[test]
fn what_isnt_right_is_found() {
    let first = login();
    let right = who(&first_code());
    let other = who(&Code::copied(&[0xc1; 16]).unwrap());
    assert!(first.takes(&other, NOW).is_err(), "another code");
    let nobody = Person {
        name: "nobody".into(),
        ..who(&first_code())
    };
    assert!(first.takes(&nobody, NOW).is_err(), "another name");

    let empty = Login {
        object: vec![0; OBJECT],
        ..first.clone()
    };
    assert!(empty.takes(&right, NOW).is_err(), "no row");
    let nothing = Login {
        tree: Vec::new(),
        ..first.clone()
    };
    assert!(nothing.takes(&right, NOW).is_err(), "no tree");

    // Ada is in no group, so she is no administrator.
    let mut alone = first;
    let record = person_record(
        ada(),
        Some("ada"),
        aspis_tree::record::PrincipalKind::PERSON,
        &[],
    );
    alone.tree.retain(|(path, _)| *path != record.0);
    alone.tree.push(record);
    assert_ne!(administrators(), ada());
    assert!(alone.takes(&right, NOW).is_err(), "no administrator");
}

/// The object goes onto a volume and comes back, and a volume without a realm
/// has no login.
#[test]
fn the_object_on_a_volume() {
    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    let node = Uuid::v8_from_hash(&[1; 16]);
    let id: ObjectId = well_known::provider_state(node).unwrap();
    let mut disk = Disk(vec![0; 2_048 * BLOCK_SIZE]);
    let mut room = Room::new(2_048);
    let mut numbers = Numbers::new(OnePrefix).unwrap();
    format(
        &mut disk,
        &mut room.work,
        Uuid::v8_from_hash(&[9; 16]),
        &KEY,
        &[1; LOCK_LEN],
        &mut numbers,
    )
    .unwrap();
    let first = first_contents(&ada(), &first_code(), None, &[7; 32]).unwrap();
    {
        let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
        store.add_authority(&node).unwrap();
        store.create(id, MANAGER, OBJECT as u64).unwrap();
        store.write_page(id, 0, &Block::ZERO).unwrap();
        store.commit(&[id]).unwrap();
    }
    let volume = Volume { key: KEY, node };
    let octets = write(disk.0, &volume, &first).unwrap();
    let mut disk = Disk(octets.clone());
    let mut room = Room::new(2_048);
    let numbers = Numbers::new(OnePrefix).unwrap();
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    let mut page = Block::ZERO;
    for (n, part) in (0..).zip(first.chunks(BLOCK_SIZE)) {
        store.read_page(id, n, &mut page).unwrap();
        assert_eq!(page.0[..part.len()], *part, "page {n}");
    }
    assert_eq!(read(octets, &volume), Err("there is no realm".into()));
}
