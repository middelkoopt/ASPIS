// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `virtio-gpu-answers` target: its entry, limits and seeds are
//! `fuzz_gate::VIRTIO_GPU_ANSWERS`.

#![no_main]

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded =
    fuzz_alloc::Bounded::mib(fuzz_gate::VIRTIO_GPU_ANSWERS.malloc_limit_mb);

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_gate::virtio_gpu_target::virtio_gpu_answers(data));
