// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's USB-C port as a serial port, against a model of its
//! controller and of the computer at the other end. The model is of what the
//! driver relies on. It panics where the driver does what the controller has no
//! answer for: a word that isn't in a FIFO, one too many for a packet, or DMA.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::usb_serial::*;

/// What the computer gets from an endpoint.
#[derive(Debug, PartialEq)]
enum Got {
    Packet(Vec<u8>),
    Nothing,
    Stalled,
}

#[derive(Default)]
struct Device {
    plain: HashMap<u64, u32>,
    /// What was received: an entry of GRXSTSP and its words.
    received: VecDeque<(u32, Vec<u32>)>,
    /// The words of the entry that was taken last.
    reading: VecDeque<u32>,
    /// What the driver wrote for each IN endpoint, in octets with the padding.
    written: HashMap<u64, Vec<u8>>,
    events: HashMap<u64, u32>,
    happened: u32,
    pauses: u32,
    resets: u32,
    /// Bits of GRSTCTL that stay as they are written, or IDLE, which never comes.
    stuck: u32,
    stays_host: bool,
    /// An IN endpoint never says that its NAK works.
    no_nak: bool,
}

impl Device {
    /// As the firmware leaves it after it has power.
    fn new() -> Device {
        Device {
            plain: HashMap::from([
                (GSNPSID, 0x4f54_280a),
                (GAHBCFG, DMA | INTERRUPTS),
                (ep_in(0), ENABLE | ACTIVE),
            ]),
            ..Device::default()
        }
    }

    fn at(&self, at: u64) -> u32 {
        self.plain.get(&at).copied().unwrap_or(0)
    }

    fn read(&mut self, at: u64) -> u32 {
        match at {
            GRSTCTL => (IDLE & !self.stuck) | (self.at(GRSTCTL) & self.stuck & !IDLE),
            GINTSTS => {
                let forced = self.at(GUSBCFG) & FORCE_DEVICE != 0 && self.pauses >= 25;
                let host = if forced && !self.stays_host {
                    0
                } else {
                    HOST_MODE
                };
                let received = if self.received.is_empty() {
                    0
                } else {
                    RECEIVED
                };
                host | received | self.happened
            }
            GRXSTSP => {
                assert!(self.reading.is_empty(), "words are left in the FIFO");
                let (entry, words) = self.received.pop_front().expect("nothing was received");
                self.reading = words.into();
                entry
            }
            _ if at == fifo(0) => self.reading.pop_front().expect("no word in the FIFO"),
            _ if at >= 0x1000 => panic!("reads the FIFO at {at:#x}"),
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == EVENTS => {
                self.events.get(&at).copied().unwrap_or(0)
            }
            _ => self.at(at),
        }
    }

    fn write(&mut self, at: u64, value: u32) {
        match at {
            GAHBCFG => {
                assert_eq!(value & DMA, 0, "turns DMA on");
                self.plain.insert(at, value);
            }
            GRSTCTL => {
                if value & CORE_RESET != 0 {
                    assert_eq!(self.at(GAHBCFG), 0, "resets it with DMA on");
                    let stuck = self.stuck;
                    let (stays_host, no_nak) = (self.stays_host, self.no_nak);
                    let resets = self.resets + 1;
                    *self = Device {
                        plain: HashMap::from([(GSNPSID, 0x4f54_280a)]),
                        stuck,
                        stays_host,
                        no_nak,
                        resets,
                        ..Device::default()
                    };
                }
                if value & FLUSH_TX != 0 && value & ALL_TX != 0 {
                    self.written.clear();
                } else if value & FLUSH_TX != 0 {
                    self.written.remove(&u64::from(value >> 6 & 0x1f));
                }
                if value & FLUSH_RX != 0 {
                    self.received.clear();
                    self.reading.clear();
                }
                self.plain.insert(at, value);
            }
            GINTSTS => self.happened &= !value,
            GRXSTSP | GSNPSID => panic!("writes {at:#x}"),
            _ if at >= 0x1000 => {
                let ep = at / 0x1000 - 1;
                assert_eq!(at, fifo(ep));
                assert_ne!(self.at(ep_in(ep)) & ENABLE, 0, "a word for no packet");
                let to = self.written.entry(ep).or_default();
                to.extend(value.to_le_bytes());
                let size = (self.plain[&(ep_in(ep) + SIZE)] & 0x7f) as usize;
                assert!(to.len() < size + 4, "a word too many for {ep}");
            }
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == EVENTS => {
                *self.events.entry(at).or_default() &= !value;
            }
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == 0 => self.control(at, value),
            _ => {
                self.plain.insert(at, value);
            }
        }
    }

    /// An endpoint's control register.
    fn control(&mut self, at: u64, value: u32) {
        let was = self.at(at);
        let mut now = value & !(CLEAR_NAK | SET_NAK | DATA0 | DISABLE) | was & ENABLE;
        let events = self.events.entry(at + EVENTS).or_default();
        if value & SET_NAK != 0 && now & ENABLE != 0 && !self.no_nak {
            *events |= NAK_WORKS;
        }
        if value & CLEAR_NAK != 0 {
            *events &= !NAK_WORKS;
        }
        if value & DISABLE != 0 {
            now &= !ENABLE;
            *events |= DISABLED;
        }
        if was & ENABLE == 0 && now & ENABLE != 0 && at < ep_out(0) {
            self.written.remove(&((at - ep_in(0)) / 0x20));
        }
        self.plain.insert(at, now);
    }
}

#[derive(Clone)]
struct Shared(Rc<RefCell<Device>>);

impl Registers for Shared {
    fn read(&self, at: u64) -> u32 {
        self.0.borrow_mut().read(at)
    }

    fn write(&self, at: u64, value: u32) {
        self.0.borrow_mut().write(at, value);
    }
}

/// The driver, and the computer that it is plugged into.
struct Bench {
    serial: Serial<Shared>,
    device: Rc<RefCell<Device>>,
}

fn words(octets: &[u8]) -> Vec<u32> {
    octets
        .chunks(4)
        .map(|c| {
            let mut word = [0; 4];
            word[..c.len()].copy_from_slice(c);
            u32::from_le_bytes(word)
        })
        .collect()
}

impl Bench {
    fn new(device: Device) -> Bench {
        let device = Rc::new(RefCell::new(device));
        Bench {
            serial: Serial::new(Shared(device.clone())),
            device,
        }
    }

    fn start(&mut self) -> Result<(), Failed> {
        let device = self.device.clone();
        self.serial.start(|| device.borrow_mut().pauses += 1)
    }

    /// Started, and the computer has reset the bus.
    fn there() -> Bench {
        let mut b = Bench::new(Device::new());
        b.start().unwrap();
        b.reset();
        b
    }

    /// One that a program on the computer has open.
    fn open() -> Bench {
        let mut b = Bench::there();
        b.enumerate();
        b.ask([0x21, 0x22, 1, 0, 0, 0, 0, 0]).unwrap();
        assert!(b.serial.is_open());
        b
    }

    fn reset(&mut self) {
        self.device.borrow_mut().happened |= BUS_RESET | SPEED_KNOWN;
        self.poll();
    }

    /// As the interrupt has it called: as long as there is something.
    fn poll(&mut self) {
        while self.device.borrow_mut().read(GINTSTS) & (RECEIVED | BUS_RESET) != 0 {
            self.serial.poll().unwrap();
        }
        self.serial.poll().unwrap();
    }

    fn receive(&self, ep: u64, kind: u32, octets: &[u8]) {
        let entry = ep as u32 | (octets.len() as u32) << 4 | kind << 17;
        let mut d = self.device.borrow_mut();
        d.received.push_back((entry, words(octets)));
    }

    /// The controller takes a request always, and ends a stall with it.
    fn request(&mut self, setup: [u8; 8]) {
        self.receive(0, GOT_SETUP, &setup);
        self.receive(0, SETUP_DONE, &[]);
        let mut d = self.device.borrow_mut();
        for at in [ep_in(0), ep_out(0)] {
            let now = d.at(at) & !STALL;
            d.plain.insert(at, now);
        }
    }

    /// Sends a packet, if the driver lets one come.
    fn send(&mut self, ep: u64, octets: &[u8]) -> bool {
        let control = self.device.borrow().at(ep_out(ep));
        if control & STALL != 0 || control & ENABLE == 0 {
            return false;
        }
        let mut d = self.device.borrow_mut();
        d.plain.insert(ep_out(ep), control & !ENABLE);
        drop(d);
        self.receive(ep, GOT_DATA, octets);
        self.receive(ep, GOT_ALL, &[]);
        true
    }

    fn fetch(&mut self, ep: u64) -> Got {
        let mut d = self.device.borrow_mut();
        let control = d.at(ep_in(ep));
        if control & STALL != 0 {
            return Got::Stalled;
        }
        if control & ENABLE == 0 {
            return Got::Nothing;
        }
        let size = d.at(ep_in(ep) + SIZE);
        assert_eq!(size >> 19, 1, "one packet at a time");
        let len = (size & 0x7f) as usize;
        let mut packet = d.written.remove(&ep).unwrap_or_default();
        assert_eq!(packet.len(), len.next_multiple_of(4), "words of a packet");
        packet.truncate(len);
        d.plain.insert(ep_in(ep), control & !ENABLE);
        *d.events.entry(ep_in(ep) + EVENTS).or_default() |= DONE;
        Got::Packet(packet)
    }

    /// A request without data of the computer's, up to its end. `None` if it is
    /// refused.
    fn ask(&mut self, setup: [u8; 8]) -> Option<Vec<u8>> {
        self.request(setup);
        self.poll();
        let wanted = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
        let mut answer = Vec::new();
        while setup[0] & 0x80 != 0 && answer.len() < wanted {
            match self.fetch(0) {
                Got::Packet(p) => {
                    let last = p.len() < PACKET;
                    answer.extend(p);
                    self.poll();
                    if last {
                        break;
                    }
                }
                Got::Stalled => return None,
                Got::Nothing => panic!("no answer to {setup:x?}"),
            }
        }
        if setup[0] & 0x80 != 0 && wanted > 0 {
            assert!(self.send(0, &[]), "it doesn't take the end of {setup:x?}");
        } else {
            match self.fetch(0) {
                Got::Stalled => return None,
                got => assert_eq!(got, Got::Packet(vec![]), "{setup:x?}"),
            }
        }
        self.poll();
        Some(answer)
    }

    fn descriptor(&mut self, kind: u8, which: u8, len: u16) -> Option<Vec<u8>> {
        let [low, high] = len.to_le_bytes();
        self.ask([0x80, 6, which, kind, 0, 0, low, high])
    }

    /// What a computer does with a new device.
    fn enumerate(&mut self) {
        assert_eq!(self.descriptor(1, 0, 8).unwrap().len(), 8);
        self.ask([0, 5, 9, 0, 0, 0, 0, 0]).unwrap();
        let address = self.device.borrow().at(DCFG) & ADDRESS_BITS;
        assert_eq!(address, 9 << 4);
        assert_eq!(self.descriptor(1, 0, 18).unwrap().len(), 18);
        let head = self.descriptor(2, 0, 9).unwrap();
        let whole = u16::from_le_bytes([head[2], head[3]]);
        assert_eq!(self.descriptor(2, 0, whole).unwrap().len(), whole.into());
        self.ask([0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(self.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [1]);
    }
}

#[test]
fn a_start_puts_it_on_the_bus_without_dma() {
    let mut b = Bench::new(Device::new());
    b.start().unwrap();
    let d = b.device.borrow();
    assert_eq!((d.resets, d.at(GAHBCFG)), (1, INTERRUPTS));
    assert_eq!(d.at(DCTL) & DISCONNECTED, 0);
    assert!(d.pauses >= OFF_MS);
    // The FIFOs lie one after the other in the controller's 4080 words.
    let mut end = d.at(GRXFSIZ);
    for ep in 0..=NOTICE_EP {
        let v = d.at(tx_fifo(ep));
        assert_eq!(v & 0xffff, end, "{ep}");
        end += v >> 16;
    }
    assert!(end <= 4080);
}

#[test]
fn a_start_that_fails_says_why() {
    let start = |change: fn(&mut Device)| {
        let mut d = Device::new();
        change(&mut d);
        let mut b = Bench::new(d);
        let why = b.start().unwrap_err();
        // It is off the bus, or was never touched.
        assert!(!b.serial.has_room());
        why
    };
    let none = start(|d| {
        d.plain.insert(GSNPSID, 0);
    });
    assert_eq!(none, Failed::Unknown(0));
    for change in [
        (|d| d.stuck = IDLE) as fn(&mut Device),
        |d| d.stuck = CORE_RESET,
        |d| d.stuck = FLUSH_TX,
        |d| d.stuck = FLUSH_RX,
        |d| d.stays_host = true,
    ] {
        let why = start(change);
        assert!(matches!(why, Failed::Late(_)), "{why}");
    }
}

#[test]
fn a_computer_finds_a_serial_port() {
    let mut b = Bench::there();
    b.enumerate();
    let device = b.descriptor(1, 0, 18).unwrap();
    assert_eq!(device[8..12], TEST_ID);
    // The descriptions within the configuration, by their lengths.
    let whole = b.descriptor(2, 0, 0xffff).unwrap();
    let mut rest = &whole[..];
    let mut kinds = Vec::new();
    while let Some(&len) = rest.first() {
        let (one, more) = rest.split_at(len.into());
        kinds.push(one[1]);
        rest = more;
        if one[1] == 5 {
            assert!(one[4] as usize <= PACKET && one[2] & 0x7f <= 2);
        }
    }
    assert_eq!(kinds, [2, 4, 0x24, 0x24, 0x24, 0x24, 5, 4, 5, 5]);

    assert_eq!(b.descriptor(3, 0, 255).unwrap(), [4, 3, 9, 4]);
    for (which, text) in [(1, "ASPIS"), (2, "ASPIS console"), (3, "aspis")] {
        let got = b.descriptor(3, which, 255).unwrap();
        assert_eq!((got[0] as usize, got[1]), (got.len(), 3));
        let units: Vec<u16> = got[2..]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), text);
    }
    // As many octets as were asked for, and none.
    assert_eq!(b.descriptor(3, 2, 5).unwrap().len(), 5);
    assert_eq!(b.descriptor(3, 2, 0).unwrap(), []);
}

#[test]
fn what_is_not_known_is_refused() {
    let mut b = Bench::open();
    for setup in [
        [0x80, 6, 0, 6, 0, 0, 10, 0], // what it would be at high speed
        [0x80, 6, 4, 3, 0, 0, 255, 0],
        [0x80, 6, 255, 3, 0, 0, 255, 0],
        [0, 9, 2, 0, 0, 0, 0, 0],
        [1, 11, 1, 0, 1, 0, 0, 0],
        [0x21, 0x20, 0, 0, 0, 0, 8, 0], // a line's settings that aren't 7 octets
        [0xc0, 1, 0, 0, 0, 0, 4, 0],
        [0xff; 8],
    ] {
        assert_eq!(b.ask(setup), None, "{setup:x?}");
        // The next is answered.
        assert_eq!(b.ask([0x80, 0, 0, 0, 0, 0, 2, 0]).unwrap(), [1, 0]);
    }
    assert!(b.serial.is_open());
}

#[test]
fn the_lines_settings_are_kept() {
    let mut b = Bench::open();
    let get = [0xa1, 0x21, 0, 0, 0, 0, 7, 0];
    assert_eq!(b.ask(get).unwrap(), [0x00, 0xc2, 0x01, 0, 0, 0, 8]);
    let set = |b: &mut Bench, line: &[u8]| {
        b.request([0x21, 0x20, 0, 0, 0, 0, 7, 0]);
        b.poll();
        assert!(b.send(0, line));
        b.poll();
        assert_eq!(b.fetch(0), Got::Packet(vec![]));
        b.poll();
    };
    set(&mut b, &[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(b.ask(get).unwrap(), [1, 2, 3, 4, 5, 6, 7]);
    // Fewer or more than were announced change nothing.
    set(&mut b, &[9, 9, 9]);
    set(&mut b, &[9; 64]);
    assert_eq!(b.ask(get).unwrap(), [1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn it_sends_only_to_an_open_port() {
    let mut b = Bench::there();
    assert_eq!(b.serial.send(b"nobody"), 0);
    // A port that isn't configured can't be opened.
    b.ask([0x21, 0x22, 1, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open());
    b.enumerate();
    assert_eq!(b.serial.send(b"nobody"), 0);
    b.ask([0x21, 0x22, 3, 0, 0, 0, 0, 0]).unwrap();
    assert!(b.serial.has_room());

    let long: Vec<u8> = (0..200).collect();
    let mut sent = 0;
    let mut got = Vec::new();
    while sent < long.len() {
        let n = b.serial.send(&long[sent..]);
        assert!(n > 0 && n <= SENDS);
        // One at a time.
        assert_eq!(b.serial.send(b"more"), 0);
        sent += n;
        let Got::Packet(p) = b.fetch(DATA_EP) else {
            panic!("no packet");
        };
        got.extend(p);
        b.poll();
    }
    assert_eq!(got, long);
    assert_eq!(b.serial.send(&[]), 0);
    assert!(b.serial.has_room());

    b.ask([0x21, 0x22, 2, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open());
    assert_eq!(b.serial.send(b"nobody"), 0);
}

/// Whatever is typed is taken, so that the computer never waits with it.
#[test]
fn what_is_typed_is_dropped() {
    let mut b = Bench::open();
    for len in [1, 3, 4, 63, 64, 0, 7] {
        assert!(b.send(DATA_EP, &vec![b'x'; len]), "{len}");
        b.poll();
    }
    // It isn't taken for the line's settings.
    let get = [0xa1, 0x21, 0, 0, 0, 0, 7, 0];
    assert_eq!(b.ask(get).unwrap(), [0x00, 0xc2, 0x01, 0, 0, 0, 8]);
}

#[test]
fn a_new_request_ends_the_last_answer() {
    let mut b = Bench::open();
    b.request([0x80, 6, 0, 2, 0, 0, 67, 0]);
    b.poll();
    // It fetches one packet of two, and then asks something else.
    assert!(matches!(b.fetch(0), Got::Packet(p) if p.len() == PACKET));
    b.poll();
    assert_eq!(b.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [1]);

    // An answer that can't be ended is a failure, and a start helps.
    b.request([0x80, 6, 0, 2, 0, 0, 67, 0]);
    b.poll();
    b.device.borrow_mut().no_nak = true;
    b.request([0x80, 8, 0, 0, 0, 0, 1, 0]);
    assert!(matches!(b.serial.poll(), Err(Failed::Late(_))));
    b.device.borrow_mut().no_nak = false;
    b.start().unwrap();
    b.reset();
    b.enumerate();
}

#[test]
fn a_bus_reset_closes_the_port() {
    let mut b = Bench::open();
    assert!(b.serial.send(b"lost") > 0);
    b.reset();
    assert!(!b.serial.is_open() && !b.serial.has_room());
    assert_eq!(b.device.borrow().at(DCFG) & ADDRESS_BITS, 0);
    b.enumerate();
    b.ask([0x21, 0x22, 1, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(b.serial.send(b"there"), 5);
    assert_eq!(b.fetch(DATA_EP), Got::Packet(b"there".to_vec()));
}

/// The packet that was on its way isn't mixed with the next.
#[test]
fn the_same_configuration_again() {
    let mut b = Bench::open();
    assert_eq!(b.serial.send(b"lost, and longer"), 16);
    b.ask([0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(b.serial.send(b"next"), 4);
    assert_eq!(b.fetch(DATA_EP), Got::Packet(b"next".to_vec()));
    // And none, which closes the port.
    b.ask([0, 9, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open());
    assert_eq!(b.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [0]);
}

/// One poll ends, however much the computer sends.
#[test]
fn a_flood_waits_for_the_next_poll() {
    let mut b = Bench::open();
    for _ in 0..100 {
        b.receive(DATA_EP, GOT_DATA, &[b'x'; PACKET]);
    }
    b.serial.poll().unwrap();
    assert_eq!(b.device.borrow().received.len(), 100 - AT_ONCE);
}

/// Requests, packets, fetches and resets by chance: nothing panics, in the driver
/// or in the model, and after a reset of the bus all is as at first.
#[test]
fn a_computer_that_does_anything() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    const KNOWN: [[u8; 2]; 14] = [
        [0x80, 6],
        [0, 5],
        [0, 9],
        [0x80, 8],
        [0x80, 0],
        [0x81, 0],
        [0x82, 0],
        [2, 1],
        [0x81, 10],
        [1, 11],
        [0x21, 0x20],
        [0xa1, 0x21],
        [0x21, 0x22],
        [0x21, 0x23],
    ];
    for _ in 0..200 {
        let mut b = Bench::open();
        for _ in 0..200 {
            match chance(8) {
                0..=2 => {
                    let mut setup = [0; 8].map(|_: u8| chance(256) as u8);
                    if chance(8) > 0 {
                        let known = KNOWN[chance(KNOWN.len() as u64) as usize];
                        setup[..2].copy_from_slice(&known);
                        for at in [2, 3, 4, 6] {
                            setup[at] = [0, 1, 2, 3, 7, 0x81, 0x82, 255][chance(8) as usize];
                        }
                        (setup[5], setup[7]) = (0, 0);
                    }
                    b.request(setup);
                }
                3 => {
                    let packet = vec![chance(256) as u8; chance(65) as usize];
                    b.send(chance(2), &packet);
                }
                4 | 5 => {
                    b.fetch(chance(2));
                }
                6 => {
                    b.serial.send(&[b'l'; 100][..chance(100) as usize]);
                }
                _ if chance(20) == 0 => b.reset(),
                _ => {}
            }
            if chance(3) > 0 {
                b.serial.poll().unwrap();
            }
        }
        b.reset();
        b.enumerate();
        b.ask([0x21, 0x22, 1, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(b.serial.send(b"still there"), 11);
        assert_eq!(b.fetch(DATA_EP), Got::Packet(b"still there".to_vec()));
    }
}

#[test]
fn a_record_is_a_line_as_on_the_kernels_port() {
    let mut line = Line::new();
    assert_eq!(line.left(), b"");
    line.record(false, "boot", "first light");
    assert_eq!(line.left(), b"boot: first light\r\n");
    line.went(6);
    assert_eq!(line.left(), b"first light\r\n");
    line.went(usize::MAX);
    assert_eq!(line.left(), b"");

    line.record(true, "user:2", "one\ntwo");
    let want = b"usb-console: lines were lost here\r\nuser:2: one\r\ntwo\r\n";
    assert_eq!(line.left(), want);
    // The longest there is, all of line ends.
    line.record(true, "0123456789abcdef", &"\n".repeat(1024));
    assert_eq!(line.left().len(), 35 + 18 + 2048 + 2);
    assert!(line.left().ends_with(b"\r\n"));
}
