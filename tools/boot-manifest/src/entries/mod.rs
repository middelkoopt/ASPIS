// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The production manifest's entries, in start order. Each file belongs
//! to the chunk that builds its servers, so two chunks don't edit one
//! table.

pub mod bootfb;
pub mod devices;
pub mod entropy;
pub mod keys;
pub mod memory;
pub mod names;
pub mod net;
pub mod pdp;
pub mod storage;
pub mod time;

use aspis_boot::check::Flavor;

use crate::table::Entry;

/// Every entry of a production image, in M3's order (ADR 0073, rule 3), then
/// the clock, and then what needs a network.
pub fn production() -> Vec<Entry> {
    production_on(devices::VIRTIO_BLK, Vec::new())
}

/// The same for a Raspberry Pi 4, whose disk is its SD card.
///
/// **It is for the time being.** Every node of a release is to start the same
/// image (ADR 0037, rule 6), so production's table has to serve this board too.
/// But an entry names the one driver whose disk it uses, and the storage server
/// can't yet have the disk of whichever driver the machine has.
///
/// A test build's has the console on the USB-C port too.
pub fn raspberry_pi_4(flavor: Flavor) -> Vec<Entry> {
    // As the boot disk's, it is critical: the storage server is.
    let mut drivers = vec![devices::emmc2().critical()];
    if matches!(flavor, Flavor::Test) {
        drivers.push(devices::usb_console());
    }
    production_on(aspis_devices::entries::EMMC2, drivers)
}

fn production_on(disk: &str, drivers: Vec<Entry>) -> Vec<Entry> {
    [
        entropy::entries(),
        memory::entries(),
        devices::watched(),
        entropy::sources(),
        vec![entropy::rng200()],
        drivers,
        bootfb::entries(),
        storage::entries(disk),
        keys::entries(),
        names::entries(),
        time::entries(),
        net::entries(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
