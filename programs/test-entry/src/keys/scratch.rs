// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second disk, as the ceremony has its own (`aspis_ceremony::disk`):
//! whole sectors, through the driver's buffer.

use aspis_ceremony::disk::{Disk, SECTOR};
use aspis_interfaces::aspis::block::v1::{self as block, methods};
use aspis_rt::kernel::Memory;
use aspis_rt::window::Rw;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::channel::WithCaps;
use idl_rt::kernel::Slot;

use super::u;
use crate::{PAGE, Process, limit, opts};

/// The serial number that `xtask` gives the scratch disk. Nothing is written
/// to any other.
const SERIAL: &[u8] = b"ASPIS-SCRATCH-1";

/// A session that has the disk.
pub(super) struct Scratch<'p> {
    client: block::Client<Session<'p, Rt>>,
    buffer: Rw,
    /// The most sectors that one request may ask for, here and by the driver.
    most: usize,
}

impl<'p> Scratch<'p> {
    pub fn open(p: &mut Process<'p, '_>) -> Scratch<'p> {
        let want = Want::all(&block::META, "test-keys");
        let channel = match Binder::new(p.caller, p.named("block")).bind(&want, limit()) {
            Ok(channel) => channel,
            Err(e) => panic!("no session with the disk: {e:?}"),
        };
        let mut client = block::Client { channel };
        match client.serial(&opts(), methods::serial::Request { unknown_: u() }) {
            Ok(r) => assert_eq!(r.serial.as_deref(), Some(SERIAL), "another disk"),
            Err(e) => panic!("serial: {e:?}"),
        }
        let most = match client.info(&opts(), methods::info::Request { unknown_: u() }) {
            Ok(r) => r.max_sectors,
            Err(e) => panic!("info: {e:?}"),
        };
        let (cap, size) = match client.open(&opts(), methods::open::Request { unknown_: u() }) {
            Ok(WithCaps { reply, mut caps }) => (caps.take(reply.buffer), reply.size),
            Err(e) => panic!("open: {e:?}"),
        };
        let Some(cap) = cap else {
            panic!("an open without a buffer");
        };
        let area = p.addresses(u64::from(size) / PAGE);
        let buffer = match Rw::map_in(area, Memory::from(Slot(cap.address)), 0) {
            Ok(b) => b,
            Err((_, e)) => panic!("can't map the buffer: {e:?}"),
        };
        Scratch {
            client,
            buffer,
            most: most.min(size / SECTOR as u32) as usize,
        }
    }

    /// Makes what was written durable.
    pub fn flush(&mut self) {
        let request = methods::flush::Request { unknown_: u() };
        if let Err(e) = self.client.flush(&opts(), request) {
            panic!("flush: {e:?}");
        }
    }
}

/// A disk that fails ends the test.
impl Disk for Scratch<'_> {
    type Error = ();

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), ()> {
        let mut sector = u64::from(first);
        for part in to.chunks_mut(self.most * SECTOR) {
            let sectors = (part.len() / SECTOR) as u32;
            let request = methods::read::Request {
                sector,
                sectors,
                offset: 0,
                unknown_: u(),
            };
            if let Err(e) = self.client.read(&opts(), request) {
                panic!("a read of {sectors} sectors at {sector}: {e:?}");
            }
            assert!(self.buffer.read(0, part));
            sector += u64::from(sectors);
        }
        Ok(())
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), ()> {
        let mut sector = u64::from(first);
        for part in from.chunks(self.most * SECTOR) {
            let sectors = (part.len() / SECTOR) as u32;
            assert!(self.buffer.write(0, part));
            let request = methods::write::Request {
                sector,
                sectors,
                offset: 0,
                unknown_: u(),
            };
            if let Err(e) = self.client.write(&opts(), request) {
                panic!("a write of {sectors} sectors at {sector}: {e:?}");
            }
            sector += u64::from(sectors);
        }
        Ok(())
    }
}
