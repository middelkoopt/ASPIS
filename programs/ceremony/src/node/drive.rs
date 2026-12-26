// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ceremony's own disk: whole sectors, through the buffer that its driver
//! lends. **The driver sees all that goes through here,** so nothing does but
//! what everybody may read, and what is encrypted.
//!
//! The disk's serial number is the one that the boot manifest gives the
//! program. Nothing is written to any other disk.

use aspis_ceremony::{
    disk::SECTOR,
    world::{self, DriveError, Time},
};
use aspis_driver::Process;
use aspis_interfaces::aspis::block::v1::{self as block, methods};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Area, Rw},
};
use aspis_session::{Rt, Session};
use idl_rt::{channel::WithCaps, kernel::Slot};

use super::{Node, PAGE, u};
use crate::link::{Kind, Link, Undone};

/// The grant, and the variable with the disk's serial number.
const BLOCK: &str = "block";
const SERIAL: &str = "DISK_SERIAL";

/// The most of the driver's buffer that is used: 16 KiB, as much as the
/// library reads and writes at once. The driver may lend less.
const PAGES: u64 = 4;

type Client<'p> = block::Client<Session<'p, Rt>>;

pub struct Drive<'p> {
    link: Link<'p, Client<'p>>,
    serial: &'static str,
    /// Where a buffer is mapped, while none is.
    area: Option<Area>,
    /// What the session has open.
    open: Option<Open>,
}

struct Open {
    memory: CSlot,
    window: Rw,
    /// The most sectors that one request may be for, here and by the driver.
    most: usize,
}

impl<'p> Drive<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let kind = Kind {
            meta: &block::META,
            groups: None,
            client: |channel| block::Client { channel },
            channel: |client: &mut Client<'p>| &mut client.channel,
        };
        Drive {
            link: Link::new(p.caller, p.named(BLOCK), kind, None),
            serial: p.text(SERIAL),
            area: Some(p.addresses(PAGES)),
            open: None,
        }
    }

    /// Lets go of the buffer and the session.
    fn close(&mut self) {
        if let Some(open) = self.open.take() {
            self.area = open.window.unmap().ok();
            let caller = &self.link.caller;
            caller.space.discard(&caller.kernel, open.memory);
        }
        self.link.forget();
    }

    /// The buffer, of a session that is there now. A driver that started again
    /// has another one.
    fn opened(&mut self, until: Time) -> Result<&Open, DriveError> {
        if self.open.is_some() && !self.link.is_bound() {
            self.close();
        }
        if self.open.is_none() {
            self.open = Some(self.open_it(until)?);
        }
        self.open.as_ref().ok_or(DriveError)
    }

    fn open_it(&mut self, until: Time) -> Result<Open, DriveError> {
        let serial = self.serial.as_bytes();
        let about = self.link.call(until, |client, opts| {
            let req = methods::serial::Request { unknown_: u() };
            let its = client
                .serial(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            // Without a number to compare with, no disk is the right one.
            if serial.is_empty() || its.serial.as_deref() != Some(serial) {
                return Err(Undone::UNUSABLE);
            }
            let info = client.info(opts, methods::info::Request { unknown_: u() });
            let max_sectors = info.map_err(|e| Undone::lost(&e))?.max_sectors;
            let open = client
                .open(opts, methods::open::Request { unknown_: u() })
                .map_err(|e| Undone::lost(&e))?;
            let WithCaps { reply, mut caps } = open;
            let memory = caps.take(reply.buffer).ok_or(Undone::UNUSABLE)?;
            Ok((memory, reply.size, max_sectors))
        });
        let (memory, size, max_sectors) = about.map_err(|_| DriveError)?;
        let window = self.map(memory, size);
        let Some(window) = window else {
            let caller = &self.link.caller;
            caller.space.discard(&caller.kernel, memory);
            return Err(DriveError);
        };
        let room = PAGES.min(u64::from(size) / PAGE) as usize * PAGE as usize / SECTOR;
        let most = room.min(max_sectors as usize);
        if most == 0 {
            return Err(DriveError);
        }
        Ok(Open {
            memory,
            window,
            most,
        })
    }

    fn map(&mut self, memory: CSlot, size: u32) -> Option<Rw> {
        if u64::from(size) < PAGES * PAGE {
            return None;
        }
        let area = self.area.take()?;
        match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
            Ok(window) => Some(window),
            Err((area, _)) => {
                self.area = Some(area);
                None
            }
        }
    }
}

impl world::Drive for Node<'_> {
    fn read_sectors(&mut self, first: u32, to: &mut [u8], until: Time) -> Result<(), DriveError> {
        let drive = &mut self.drive;
        let mut sector = u64::from(first);
        let most = drive.opened(until)?.most;
        for part in to.chunks_mut(most * SECTOR) {
            let sectors = (part.len() / SECTOR) as u32;
            let done = drive.link.call(until, |client, opts| {
                let req = methods::read::Request {
                    sector,
                    sectors,
                    offset: 0,
                    unknown_: u(),
                };
                let done = client.read(opts, req).map(drop);
                done.map_err(|e| Undone::<()>::lost(&e))
            });
            done.map_err(|_| DriveError)?;
            let open = drive.open.as_ref().ok_or(DriveError)?;
            if !open.window.read(0, part) {
                return Err(DriveError);
            }
            sector += u64::from(sectors);
        }
        Ok(())
    }

    fn write_sectors(&mut self, first: u32, from: &[u8], until: Time) -> Result<(), DriveError> {
        let drive = &mut self.drive;
        let mut sector = u64::from(first);
        let most = drive.opened(until)?.most;
        for part in from.chunks(most * SECTOR) {
            let sectors = (part.len() / SECTOR) as u32;
            let open = drive.open.as_ref().ok_or(DriveError)?;
            if !open.window.write(0, part) {
                return Err(DriveError);
            }
            let done = drive.link.call(until, |client, opts| {
                let req = methods::write::Request {
                    sector,
                    sectors,
                    offset: 0,
                    unknown_: u(),
                };
                let done = client.write(opts, req).map(drop);
                done.map_err(|e| Undone::<()>::lost(&e))
            });
            done.map_err(|_| DriveError)?;
            sector += u64::from(sectors);
        }
        Ok(())
    }

    fn flush(&mut self, until: Time) -> Result<(), DriveError> {
        self.drive.opened(until)?;
        let done = self.drive.link.call(until, |client, opts| {
            let done = client.flush(opts, methods::flush::Request { unknown_: u() });
            done.map(drop).map_err(|e| Undone::<()>::lost(&e))
        });
        done.map_err(|_| DriveError)
    }

    fn open_again(&mut self, until: Time) -> Result<(), DriveError> {
        self.drive.close();
        self.drive.opened(until).map(drop)
    }
}
