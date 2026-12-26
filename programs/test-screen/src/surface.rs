// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A surface as its holder has it: its document, in batches, and what it is
//! told.

use alloc::vec::Vec;

use aspis_call::stream::StreamEntry;
use aspis_display_svg::batch;
use aspis_driver::{Process, limit, now_ms, opts, sleep_ms};
use aspis_interfaces::aspis::surface::v1::{self as surface, errors::Error, methods, types};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Copier, Rw};
use aspis_session::stream::Pulled;
use aspis_session::{Buffer, Long, Pull, Rt, Session};
use aspis_svg::Op;
use idl_rt::channel::{Errors, call};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Unknown};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

const PAGE: usize = 4096;

/// How soon the holder asks again for what isn't done yet.
const AGAIN_MS: u64 = 10;
/// How long it goes on asking. The whole boot test may be on a host that is
/// four times slower than a laptop.
const PATIENCE_MS: u64 = 120_000;

/// What a surface was told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    /// A frame that shows this change is on the screen.
    Shown(u64),
    Focus(bool),
    Other,
}

/// Until when to go on asking.
pub struct Patience(u64);

impl Patience {
    pub fn new() -> Self {
        Patience(now_ms() + PATIENCE_MS)
    }

    /// Sleeps for a moment, or ends the program.
    pub fn wait(&self, what: &str) {
        assert!(now_ms() < self.0, "{what}: not in time");
        sleep_ms(AGAIN_MS);
    }
}

/// `BUF` is the room for a request.
pub struct Surface<'p, const BUF: usize> {
    pub number: u64,
    client: surface::Client<Session<'p, Rt, BUF>>,
    /// Its last change.
    change: u64,
}

impl<'p, const BUF: usize> Surface<'p, BUF> {
    /// The one that this capability is the session of.
    pub fn new(p: &mut Process<'p, '_>, number: u64, cap: CSlot) -> Self {
        let mut channel = Session::new(p.caller, cap, surface::MINOR);
        let pages = BUF.div_ceil(PAGE) as u64;
        let memory = p.slot();
        if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
            panic!("no memory for a buffer: {e:?}");
        }
        let object = Memory::from(Slot(memory.address));
        let window = match Rw::map_in(p.addresses(pages), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map a buffer: {e:?}"),
        };
        let out = match Buffer::new(&p.caller.kernel, p.caller.space, memory, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer: {e:?}"),
        };
        let long = Long {
            copier: Copier::new(p.addresses(1)),
            answer: &mut [],
            out: Some(out),
        };
        assert!(channel.set_long(Some(long)).is_none(), "it had one");
        Surface {
            number,
            client: surface::Client { channel },
            change: 0,
        }
    }

    /// Sends these operations and waits until the document has them. Its
    /// number.
    pub fn draws(&mut self, ops: &[Op<'_>]) -> u64 {
        match batch::write(ops) {
            Some(octets) => self.changes(&octets),
            None => panic!("the interface has no form for a batch"),
        }
    }

    pub fn changes(&mut self, octets: &[u8]) -> u64 {
        let number = self.change + 1;
        let patience = Patience::new();
        loop {
            let req = methods::change::Request {
                number,
                operations: Bytes::Borrowed(octets),
                unknown_: Unknown::default(),
            };
            match self.client.change(&opts(), req) {
                Ok(_) => break,
                Err(e) => match e.app() {
                    Some(Error::Checking(_) | Error::Later(_)) => {}
                    _ => panic!("a change is refused: {}", name(&e)),
                },
            }
            patience.wait("a change");
        }
        self.change = number;
        number
    }

    /// Sends a batch without looking at its length first, as the generated
    /// client would. The name of the error that comes back.
    pub fn sends_unchecked(&mut self, octets: &[u8]) -> &'static str {
        let number = self.change + 1;
        let answer = call(
            &mut self.client.channel,
            &methods::change::INFO,
            &opts(),
            &|w, _, _| {
                w.u64(number)?;
                w.bytes(octets, u32::MAX)?;
                w.tail()?.finish(w)
            },
            methods::change::Reply::decode,
            &Errors {
                interface: &surface::ID,
                major: surface::META.major,
                decode: Error::decode,
            },
        );
        match answer {
            Ok(_) => panic!("a batch that is too long is taken"),
            Err(e) => name(&e),
        }
    }

    /// The same through the generated client, which refuses it itself.
    pub fn sends(&mut self, octets: &[u8]) -> &'static str {
        let req = methods::change::Request {
            number: self.change + 1,
            operations: Bytes::Borrowed(octets),
            unknown_: Unknown::default(),
        };
        match self.client.change(&opts(), req) {
            Ok(_) => panic!("a batch that is too long is taken"),
            Err(e) => name(&e),
        }
    }

    /// Reads its events until `is` says that this was the one.
    pub fn hears(&mut self, what: &str, is: impl Fn(Told) -> bool) {
        let req = methods::events::Request {
            after: None,
            unknown_: Unknown::default(),
        };
        let (id, start) = match self.client.events(&opts(), req) {
            Ok(o) => (o.id, o.start),
            Err(e) => panic!("no events: {}", name(&e)),
        };
        let mut pull = Pull::new(&mut self.client.channel, id, start, 16);
        let patience = Patience::new();
        loop {
            match pull.next(limit()) {
                Ok(Pulled::Batch(b)) => {
                    for entry in b.iter() {
                        if let StreamEntry::Item { item, .. } = entry
                            && is(told(item))
                        {
                            return;
                        }
                    }
                }
                Ok(Pulled::End(e)) => panic!("{what}: the events end: {:?}", e.reason),
                // The time is over.
                Err(_) => {}
            }
            patience.wait(what);
        }
    }
}

fn told(octets: &[u8]) -> Told {
    let mut cx = DecodeCx::new(surface::MINOR, Mode::Tolerant, 0);
    let Ok(e) = decode_all(octets, &mut cx, types::Event::decode) else {
        panic!("an event that can't be read");
    };
    match e.what {
        types::Happening::Shown(s) => Told::Shown(s.change),
        types::Happening::Focus(f) => Told::Focus(f.held),
        _ => Told::Other,
    }
}

/// An error by its name.
fn name(e: &CallError<'_, Error<'_>>) -> &'static str {
    let app = e.app().and_then(Error::name);
    app.or_else(|| e.rpc().and_then(|e| e.name()))
        .unwrap_or("an error without a name")
}

/// Fills a batch with operations that change nothing, up to this length: texts
/// of an element that shows nothing.
pub fn fill(octets: &mut Vec<u8>, element: u32, length: usize) {
    const LONGEST: usize = 4_000;
    let one = |long: usize| {
        let text = [b'x'; LONGEST];
        let text = text.get(..long).and_then(|t| core::str::from_utf8(t).ok());
        let text = text.unwrap_or_default();
        batch::write(&[Op::Text { element, text }]).unwrap_or_default()
    };
    let least = one(0).len();
    while octets.len() < length {
        let left = length - octets.len();
        // What is left after this one has room for another, or there is none.
        let long = match left {
            l if l <= LONGEST + least => l.saturating_sub(least),
            l => LONGEST.min(l - 2 * least),
        };
        octets.extend(one(long));
    }
    assert!(octets.len() == length, "a batch of {}", octets.len());
}
