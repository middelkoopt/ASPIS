// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager's calls, and a keyboard's.

use aspis_driver::{Process, limit, opts};
use aspis_interfaces::aspis::input::source::v1::{self as source, types::Event, types::Lights};
use aspis_interfaces::aspis::screen::v1::{self as screen, errors::Error, methods, types};
use aspis_rt::time;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::view::{Seq, Unknown};

use crate::look::Rect;
use crate::surface::{Patience, Surface};

pub use types::SurfaceKind as Kind;

/// HID's page of keys, and F12 in it, which is the attention key.
const KEYBOARD: u16 = 7;
const F12: u16 = 0x45;

pub struct Screen<'p> {
    client: screen::Client<Session<'p, Rt>>,
    /// Its size.
    pub size: (u32, u32),
    /// The console's surface, if there is one.
    pub console: Option<u64>,
}

impl<'p> Screen<'p> {
    /// Opens it, as the window manager.
    pub fn open(p: &Process<'p, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("screen"));
        let want = Want::all(&screen::META, "test-screen");
        let mut client = match binder.bind(&want, limit()) {
            Ok(channel) => screen::Client { channel },
            Err(e) => panic!("no session of the screen: {e:?}"),
        };
        let req = methods::open::Request {
            unknown_: Unknown::default(),
        };
        let (size, console) = match client.open(&opts(), req) {
            Ok(r) => ((r.width, r.height), r.console),
            Err(e) => panic!("open: {e:?}"),
        };
        Screen {
            client,
            size,
            console,
        }
    }

    /// Makes a surface and keeps its session.
    pub fn make<const BUF: usize>(
        &mut self,
        p: &mut Process<'p, '_>,
        client: u32,
        kind: Kind,
        [_, _, width, height]: Rect,
    ) -> Surface<'p, BUF> {
        let req = methods::create_surface::Request {
            client,
            kind,
            width,
            height,
            unknown_: Unknown::default(),
        };
        let mut got = match self.client.create_surface(&opts(), req) {
            Ok(got) => got,
            Err(e) => panic!("no surface: {e:?}"),
        };
        let number = got.reply.surface;
        let Some(cap) = got.caps.take(got.reply.session) else {
            panic!("a surface without its session");
        };
        drop(got);
        Surface::new(p, number, cap)
    }

    /// Gives a surface the focus, once the server knows that the attention key
    /// was pressed.
    pub fn focus(&mut self, surface: u64) {
        let patience = Patience::new();
        loop {
            let req = methods::focus::Request {
                surface: Some(surface),
                unknown_: Unknown::default(),
            };
            match self.client.focus(&opts(), req) {
                Ok(_) => return,
                Err(e) if matches!(e.app(), Some(Error::AttentionFirst(_))) => {}
                Err(e) => panic!("focus: {e:?}"),
            }
            patience.wait("the attention key");
        }
    }
}

/// A keyboard, as its driver would hand it in.
pub struct Keyboard<'p> {
    client: source::Client<Session<'p, Rt>>,
    sequence: u64,
}

impl<'p> Keyboard<'p> {
    pub fn new(p: &Process<'p, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("input"));
        let want = Want::all(&source::META, "test-screen");
        let mut client = match binder.bind(&want, limit()) {
            Ok(channel) => source::Client { channel },
            Err(e) => panic!("no session for keys: {e:?}"),
        };
        let req = source::methods::describe::Request {
            keyboard: true,
            pointer: false,
            lights: Lights(0),
            area: None,
            unknown_: Unknown::default(),
        };
        if let Err(e) = client.describe(&opts(), req) {
            panic!("describe: {e:?}");
        }
        Keyboard {
            client,
            sequence: 0,
        }
    }

    /// Presses the attention key and lets it go.
    pub fn attention(&mut self) {
        for value in [1, 0] {
            let at = match time::now().and_then(time::to_nanos) {
                Ok(ns) => ns,
                Err(e) => panic!("no clock: {e:?}"),
            };
            self.sequence += 1;
            let events = [Event {
                page: KEYBOARD,
                usage: F12,
                value,
            }];
            let req = source::methods::submit::Request {
                sequence: self.sequence,
                at,
                events: Seq::Slice(&events),
                unknown_: Unknown::default(),
            };
            if let Err(e) = self.client.submit(&opts(), req) {
                panic!("submit: {e:?}");
            }
        }
    }
}
