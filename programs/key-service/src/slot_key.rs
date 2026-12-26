// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key that the genesis slot is sealed under, from the page that the boot
//! stub filled (ADR 0086, rule 6; ADR 0097, rule 6; `aspis_seal::slot`).
//!
//! **The page is mapped for one read,** to read only, and S does that before it
//! asks anybody for anything. The key's one copy is in S's heap from then on,
//! until the service forgets the slot.
//!
//! **Without a page that has a present key** the service still starts, so that
//! its clients hear why there is no key to sign with: it reads no slot, writes
//! none, and makes no identity. The root server says when it gave no page.
//!
//! A next key, for a change of the passphrase, isn't used: nothing makes one
//! yet.

use aspis_driver::Process;
use aspis_keys::SealingKey;
use aspis_log::fixed;
use aspis_rt::kernel::Memory;
use aspis_rt::window::Shared;
use aspis_seal::slot::{PAGE_LEN, SlotPage};
use idl_rt::kernel::Slot;

use crate::record::LOG;

/// The key in the page, if this run got one that has it. Then the page isn't
/// mapped any more.
///
/// The octets of the page are in this function's frame, so it has one of its
/// own, and the caller clears the stack afterwards.
#[inline(never)]
pub fn take(p: &mut Process<'_, '_>) -> Option<SealingKey> {
    let page = Memory::from(Slot(p.start.cap("slot_key")?));
    let mut octets = [0; PAGE_LEN];
    let window = match Shared::map_in(p.addresses(1), page, 0) {
        Ok(window) => window,
        Err((_, e)) => panic!("can't map the page with the slot's key: {e:?}"),
    };
    let was_read = window.read(0, &mut octets);
    if let Err(e) = window.unmap() {
        panic!("the page with the slot's key stays mapped: {e:?}");
    }
    let page = SlotPage::read(&octets).ok().filter(|_| was_read);
    let key = page.and_then(|page| page.present);
    if key.is_none() {
        fixed!(LOG, ERROR, "the page for the identity's key has none");
    }
    key.map(SealingKey::of)
}
