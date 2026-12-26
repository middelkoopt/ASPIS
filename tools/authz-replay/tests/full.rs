// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A tree that was filled ([`authz_replay::fill`]), and the largest sets that
//! the service takes on it. The boot test's run `authz-full` sends the same.

use aspis_authz::limits::{NODES, SET_PAGES};
use aspis_authz::service::Phase;
use aspis_authz::world::SECOND;
use aspis_authz::{Authz, Composite, SetError};
use aspis_object_id::Uuid;
use aspis_power_loss::{Disk, OnePrefix, Room};
use aspis_store::mount::{format, mount};
use aspis_store::{BLOCK_SIZE, KEY_LEN, LOCK_LEN, Numbers};
use aspis_tree::Path;
use aspis_x509::EnterpriseNumber;
use authz_replay::fill::{WEEKS, certificate, fill};
use authz_replay::look::{Volume, look, start};
use authz_replay::world::{KEYS, Node};

mod common;
use common::papers;
use common::records::{ALL, Ask, Asks, genesis, issuer, policy, policy_path};

const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
/// 64 MiB, as the boot test's disks have.
const BLOCKS: u64 = 16_384;

#[test]
fn the_largest_sets_on_a_filled_tree() {
    let of = Volume {
        key: KEY,
        node: Uuid::v8_from_hash(&[1; 16]),
    };
    let mut disk = Disk(vec![0; BLOCKS as usize * BLOCK_SIZE]);
    let mut room = Room::new(BLOCKS);
    let mut numbers = Numbers::new(OnePrefix).unwrap();
    let (work, lock) = (&mut room.work, [1; LOCK_LEN]);
    format(&mut disk, work, of.node, &KEY, &lock, &mut numbers).unwrap();
    let (mut store, _) = mount(disk, room.memory(), &KEY, numbers).unwrap();
    store.add_authority(&of.node).unwrap();
    let mut world = Node::new(store, of.node);
    world.key = Some(&KEYS[papers::TREE]);
    world.date = Some(papers::MADE);
    let mut service: Authz<_, Composite> = Authz::new(world, Some(EnterpriseNumber::example()));
    assert_eq!(start(&mut service), Ok(Phase::NoRealm));
    assert_eq!(genesis().found(&mut service), Ok(1));
    let store = &mut service.world().store;
    store.checkpoint().unwrap();
    let mut disk = std::mem::take(&mut store.device().0);
    drop(service);

    let filled = fill(&mut disk, &of).unwrap();
    println!("{filled:?}");
    assert!((29_900..=30_000).contains(&filled.nodes));
    assert!(filled.nodes < NODES);
    let is = look(disk.clone(), &of, true).unwrap();
    assert_eq!(is.epoch, filled.epoch);

    let mut room = Room::new(BLOCKS);
    let numbers = Numbers::new(OnePrefix).unwrap();
    let (store, _) = mount(Disk(disk), room.memory(), &KEY, numbers).unwrap();
    let mut world = Node::new(store, of.node);
    world.key = Some(&KEYS[papers::TREE]);
    let mut service: Authz<_, Composite> = Authz::new(world, None);
    assert_eq!(start(&mut service), Ok(Phase::Serving));
    // 64 records of 2 KB, all over the tree.
    let set = Asks::new((0..64).map(|n| {
        let name = format!("long-{n}");
        Ask::put(policy_path(&name), policy(&name, 2_000), None)
    }));
    assert!(set.submit(&mut service, &ALL).is_ok());
    println!("64 records of 2 KB: {} pages", service.world().dirty);
    // Certificates that each lie beneath 30 branches.
    let mut most = 0;
    for many in (1..=WEEKS).rev() {
        service.world().now += 3_600 * SECOND;
        let gone = Asks::new((0..many).map(|week| {
            let (path, record): (Path, _) = certificate(&issuer(1), week, 0).unwrap();
            Ask::delete(path, &record)
        }));
        match gone.submit(&mut service, &ALL) {
            Ok(_) => {
                most = service.world().dirty;
                println!("{many} deep deletions: {most} pages");
                break;
            }
            Err(SetError::NoSpace | SetError::Spread) => {}
            Err(e) => panic!("{many}: {e:?}"),
        }
    }
    assert!(most > 200 && most <= SET_PAGES as usize, "{most}");
}
