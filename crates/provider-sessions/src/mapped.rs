// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A page of the provider's object, as a process has it mapped. It is that of
//! `aspis-key-sessions`, for another object.

use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Access, Area, Paged};
use idl_rt::kernel::Slot;

use crate::stored::{PAGE, Page};

/// An area of one page. The object is mapped only while a page is copied.
#[derive(Debug)]
pub struct Mapped {
    /// None once an unmap has failed: what is there may still be mapped.
    area: Option<Area>,
}

impl Mapped {
    /// `area` is one page that nothing else uses.
    pub fn new(area: Area) -> Mapped {
        Mapped { area: Some(area) }
    }

    fn with(
        &mut self,
        object: CSlot,
        page: u64,
        fetch: u64,
        access: Access,
        copy: impl FnOnce(&Paged) -> bool,
    ) -> bool {
        let Some(area) = self.area.take() else {
            return false;
        };
        let memory = Memory::from(Slot(object.address));
        match Paged::map_in(area, memory, page, access, fetch) {
            Ok(window) => {
                let copied = copy(&window);
                self.area = window.unmap().ok();
                copied
            }
            Err((area, _)) => {
                self.area = Some(area);
                false
            }
        }
    }
}

impl Page for Mapped {
    fn load(&mut self, object: CSlot, page: u64, fetch: u64, to: &mut [u8; PAGE]) -> bool {
        self.with(object, page, fetch, Access::Read, |w| w.read_page(0, to))
    }

    fn save(&mut self, object: CSlot, page: u64, fetch: u64, from: &[u8; PAGE]) -> bool {
        self.with(object, page, fetch, Access::ReadWrite, |w| w.write(0, from))
    }
}
