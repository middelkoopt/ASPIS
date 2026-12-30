// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `gpu` (C48): the driver of a virtio GPU, as its own
//! row has it, what it needs, and one client, `programs/test-display`. The runs
//! that boot it are in `xtask/src/boot_test.rs`, and each says with
//! `root.gpu.does=` what the client does.
//!
//! The driver of the firmware's framebuffer is there too. The run on a machine
//! without a GPU draws on that one.

use aspis_interfaces::aspis::display::v1 as api;

use crate::entries::devices::{device_manager, pcie};
use crate::entries::virtio_gpu::{DISPLAY, VIRTIO_GPU, virtio_gpu};
use crate::entries::{bootfb, bootfb::BOOTFB, bootfb::bootfb_with};
use crate::table::{Entry, Thread, allows};
use crate::test_display::{PROGRAM, QUICK, sees};

/// The client, whose behavior has the same name.
const CLIENT: &str = "gpu";

/// The client, which does `draw` unless a run says otherwise. It has 30% of
/// core 2 for its main thread and 10% for its second one
/// (`programs/test-display/src/gpu_revoke.rs`), and memory for two buffers of
/// 1024x768 and one of the largest mode that it sets. One core hasn't room for it
/// beside two display drivers.
pub fn client() -> Vec<(&'static str, Entry)> {
    let all = || vec![allows(api::ID, api::META.major, None)];
    let e = Entry::server(CLIENT, PROGRAM)
        .fewest_cores(4)
        .thread(Thread::on(2).budget_us(3_000, 10_000))
        .share(2, 4_000, 10_000)
        .grant("display", VIRTIO_GPU, DISPLAY, None, all())
        // A second grant of everything.
        .grant("rival", VIRTIO_GPU, DISPLAY, None, all())
        .grant("screen", BOOTFB, bootfb::DISPLAY, None, all())
        .route("log", crate::table::Resource::LogWrite)
        .ready_within_ms(60_000)
        .env("BEHAVIOR", CLIENT)
        .env("does", "draw");
    vec![(CLIENT, sees(e).pages(3_000, 3_400))]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let clients = client().into_iter().map(|(_, e)| e);
    [
        bootfb_with(QUICK),
        device_manager(),
        pcie(),
        // It says what it copies, for the runs that hold the device's trace
        // against that.
        virtio_gpu().env("says-frames", "yes"),
    ]
    .into_iter()
    .chain(clients)
    .collect()
}
