// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager's calls, and those of the driver of a keyboard and a mouse.

use core::cell::Cell;

use aspis_call::stream::StreamEntry;
use aspis_driver::process::Log;
use aspis_driver::{Process, limit, opts};
use aspis_interfaces::aspis::input::source::v1::{
    self as source, types::Area, types::Event as Input, types::Lights, types::Range,
};
use aspis_interfaces::aspis::screen::v1::{self as screen, errors::Error, methods, types};
use aspis_log::fixed;
use aspis_rt::time;
use aspis_session::{Binder, NotBound, Rt, Session, Want};
use idl_rt::error::CallError;
use idl_rt::view::{Seq, Unknown};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::look::Rect;
use crate::surface::{Ends, Got, Listening, Lost, Patience, Surface, is_over};

use types::LimitKind;
pub use types::SurfaceKind as Kind;

/// HID's page of axes, and a pointer's two.
const AXES: u16 = 1;
const X: u16 = 0x30;
const Y: u16 = 0x31;
/// HID's page of keys, and F12 in it, which is the attention key.
const KEYBOARD: u16 = 7;
const F12: u16 = 0x45;
/// Its page of buttons.
const BUTTONS: u16 = 9;
/// F24, with which this program asks a test build of Display SVG for what it
/// measured.
pub const ASKS: u16 = 0x73;

/// What the window manager is told.
pub enum Event<'a> {
    Is(types::Happening<'a>),
    /// Events are missing.
    Lost,
}

pub struct Screen<'p> {
    client: screen::Client<Session<'p, Rt>>,
    /// Its size.
    pub size: (u32, u32),
    /// The console's surface, if there is one.
    pub console: Option<u64>,
    /// Where this one reads its events, once it has waited for one.
    heard: Option<Listening>,
    /// How often it has waited for the attention key.
    waited: u32,
}

impl<'p> Screen<'p> {
    /// Opens it, as the window manager.
    ///
    /// The server's run may have ended just now. The next one is ready before
    /// the root server has minted this entry's grant there again (ADR 0082,
    /// rule 4), so this asks for a while.
    pub fn open(p: &Process<'p, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("screen"));
        let patience = Patience::new();
        loop {
            if let Ok(screen) = Screen::opened(&mut binder) {
                return screen;
            }
            patience.wait("the screen");
        }
    }

    fn opened(binder: &mut Binder<'p, Rt>) -> Got<Self> {
        let want = Want::all(&screen::META, "test-screen");
        let mut client = match binder.bind(&want, limit()) {
            Ok(channel) => screen::Client { channel },
            Err(NotBound::Call(_)) => return Err(Lost),
            Err(e) => panic!("no session of the screen: {e:?}"),
        };
        let req = methods::open::Request {
            unknown_: Unknown::default(),
        };
        let (size, console) = match client.open(&opts(), req) {
            Ok(r) => ((r.width, r.height), r.console),
            Err(e) if is_over(e.rpc()) => return Err(Lost),
            Err(e) => panic!("open: {e:?}"),
        };
        Ok(Screen {
            client,
            size,
            console,
            heard: None,
            waited: 0,
        })
    }

    /// Makes a surface and keeps its session.
    pub fn make<const BUF: usize>(
        &mut self,
        p: &mut Process<'p, '_>,
        client: u32,
        kind: Kind,
        at: Rect,
    ) -> Got<Surface<'p, BUF>> {
        let ends = self.ends(p, client, kind, at, BUF)?;
        Ok(Surface::new(p.caller, ends))
    }

    /// Makes one for whichever thread is to have it.
    pub fn ends(
        &mut self,
        p: &mut Process<'p, '_>,
        client: u32,
        kind: Kind,
        [_, _, width, height]: Rect,
        room: usize,
    ) -> Got<Ends> {
        let req = methods::create_surface::Request {
            client,
            kind,
            width,
            height,
            unknown_: Unknown::default(),
        };
        let mut got = match self.client.create_surface(&opts(), req) {
            Ok(got) => got,
            Err(e) if is_over(e.rpc()) => return Err(Lost),
            Err(e) => panic!("no surface: {e:?}"),
        };
        let number = got.reply.surface;
        let Some(cap) = got.caps.take(got.reply.session) else {
            panic!("a surface without its session");
        };
        drop(got);
        Ok(Ends::new(p, (number, cap), room))
    }

    /// The name of the error for one window more.
    pub fn refuses(&mut self, client: u32, width: u32, height: u32) -> Got<&'static str> {
        let req = methods::create_surface::Request {
            client,
            kind: Kind::WINDOW,
            width,
            height,
            unknown_: Unknown::default(),
        };
        match self.client.create_surface(&opts(), req) {
            Ok(_) => panic!("one more surface than there may be"),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => Ok(name(&e)),
        }
    }

    /// Gives a surface another size, or the name of the error.
    pub fn resizes(
        &mut self,
        surface: u64,
        width: u32,
        height: u32,
    ) -> Got<Result<(), &'static str>> {
        let req = methods::resize_surface::Request {
            surface,
            width,
            height,
            unknown_: Unknown::default(),
        };
        match self.client.resize_surface(&opts(), req) {
            Ok(_) => Ok(Ok(())),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => Ok(Err(name(&e))),
        }
    }

    /// Has the server keep its events for this window manager from now on.
    pub fn listens(&mut self) -> Got<Listening> {
        self.listens_after(None)
    }

    /// The same for the events behind this position. Without one, those that were
    /// read come again.
    pub fn listens_after(&mut self, after: Option<u64>) -> Got<Listening> {
        let req = methods::events::Request {
            after,
            unknown_: Unknown::default(),
        };
        match self.client.events(&opts(), req) {
            Ok(o) => Ok(Listening::new(o.id, o.start)),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => panic!("no events: {}", name(&e)),
        }
    }

    /// Waits until a surface that doesn't have the focus was clicked, and says
    /// which, and the event's position. Whoever asks has listened before.
    pub fn hears_click(&mut self, l: Listening) -> Got<(u64, u64)> {
        let surface = Cell::new(0);
        let heard = l.waits(&mut self.client.channel, "a click", |item| {
            let mut cx = DecodeCx::new(screen::MINOR, Mode::Tolerant, 0);
            match decode_all(item, &mut cx, types::Event::decode).map(|e| e.what) {
                Ok(types::Happening::Clicked(c)) => {
                    surface.set(c.surface);
                    true
                }
                _ => false,
            }
        })?;
        Ok((surface.get(), heard))
    }

    /// Reads what has come, each with its position, without waiting. Whether there
    /// was anything.
    pub fn reads(&mut self, l: &mut Listening, mut hears: impl FnMut(u64, Event<'_>)) -> Got<bool> {
        l.pull(&mut self.client.channel, |entry| match entry {
            StreamEntry::Item { position, item } => {
                let mut cx = DecodeCx::new(screen::MINOR, Mode::Tolerant, 0);
                match decode_all(item, &mut cx, types::Event::decode) {
                    Ok(e) => hears(position, Event::Is(e.what)),
                    Err(_) => panic!("an event that can't be read"),
                }
            }
            StreamEntry::Lost { position, .. } => hears(position, Event::Lost),
            StreamEntry::Progress { .. } => {}
        })
    }

    /// Waits until a person, or a run's script, has pressed the attention key once
    /// more. The log asks for it once this one listens, and counts.
    pub fn waits_for_attention(&mut self, log: &Log) -> Got<()> {
        let mut heard = match self.heard {
            Some(l) => l,
            None => self.listens()?,
        };
        self.waited += 1;
        fixed!(log, INFO, "it waits for F12, time {}", self.waited);
        let patience = Patience::new();
        let mut pressed = false;
        while !pressed {
            self.reads(&mut heard, |_, e| {
                pressed |= matches!(e, Event::Is(types::Happening::Attention(_)));
            })?;
            patience.wait("the attention key");
        }
        self.heard = Some(heard);
        Ok(())
    }

    /// Overwrites what was read or sent last.
    pub fn forgets(&mut self) {
        self.client.channel.clear_messages();
    }

    /// Gives a surface the focus, once the server knows that the attention key
    /// was pressed.
    pub fn focus(&mut self, surface: u64) -> Got<()> {
        let patience = Patience::new();
        while !self.tries_focus(surface)? {
            patience.wait("the attention key");
        }
        Ok(())
    }

    /// The same, asked once. False if the attention key has to be pressed
    /// first, or was pressed since.
    pub fn tries_focus(&mut self, surface: u64) -> Got<bool> {
        let req = methods::focus::Request {
            surface: Some(surface),
            unknown_: Unknown::default(),
        };
        match self.client.focus(&opts(), req) {
            Ok(_) => Ok(true),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) if matches!(e.app(), Some(Error::AttentionFirst(_))) => Ok(false),
            Err(e) => panic!("focus: {e:?}"),
        }
    }
}

/// An error by its name, and that of the limit that is reached.
fn name(e: &CallError<'_, Error<'_>>) -> &'static str {
    match e.app() {
        Some(Error::OverLimit(o)) if o.limit == LimitKind::SURFACES => "surfaces",
        Some(Error::OverLimit(o)) if o.limit == LimitKind::PIXELS => "pixels",
        Some(e) => e.name().unwrap_or("an error without a name"),
        None => "no answer",
    }
}

/// A keyboard that has a tablet too, as their driver would hand them in. A table
/// with real drivers gives this program no grant for one, and then it can press
/// nothing.
pub struct Keyboard<'p> {
    client: Option<source::Client<Session<'p, Rt>>>,
    sequence: u64,
}

impl<'p> Keyboard<'p> {
    /// As [`Screen::open`], since both grants are on the same server. `size` is the
    /// screen's, each of whose pixels is a place of the tablet's.
    pub fn new(p: &Process<'p, '_>, size: (u32, u32)) -> Self {
        if p.start.cap("input").is_none() {
            return Keyboard {
                client: None,
                sequence: 0,
            };
        }
        let mut binder = Binder::new(p.caller, p.named("input"));
        let patience = Patience::new();
        loop {
            if let Ok(keyboard) = Keyboard::opened(&mut binder, size) {
                return keyboard;
            }
            patience.wait("the keyboard's server");
        }
    }

    fn opened(binder: &mut Binder<'p, Rt>, (width, height): (u32, u32)) -> Got<Self> {
        let want = Want::all(&source::META, "test-screen");
        let mut client = match binder.bind(&want, limit()) {
            Ok(channel) => source::Client { channel },
            Err(NotBound::Call(_)) => return Err(Lost),
            Err(e) => panic!("no session for keys: {e:?}"),
        };
        let to = |side: u32| Range {
            min: 0,
            max: side.saturating_sub(1) as i32,
        };
        let req = source::methods::describe::Request {
            keyboard: true,
            pointer: true,
            lights: Lights(0),
            area: Some(Area {
                x: to(width),
                y: to(height),
            }),
            unknown_: Unknown::default(),
        };
        match client.describe(&opts(), req) {
            Ok(_) => {}
            Err(e) if is_over(e.rpc()) => return Err(Lost),
            Err(e) => panic!("describe: {e:?}"),
        }
        Ok(Keyboard {
            client: Some(client),
            sequence: 0,
        })
    }

    /// Whether it can press anything.
    pub const fn is_there(&self) -> bool {
        self.client.is_some()
    }

    /// Presses the attention key and lets it go.
    pub fn attention(&mut self) -> Got<()> {
        self.press(F12)
    }

    /// Presses this key and lets it go.
    pub fn press(&mut self, usage: u16) -> Got<()> {
        for value in [1, 0] {
            self.submits(&[Input {
                page: KEYBOARD,
                usage,
                value,
            }])?;
        }
        Ok(())
    }

    /// Has the pointer at this pixel.
    pub fn points(&mut self, (x, y): (u32, u32)) -> Got<()> {
        self.submits(&[(X, x), (Y, y)].map(|(usage, value)| Input {
            page: AXES,
            usage,
            value: value as i32,
        }))
    }

    /// The tablet's first button goes down, or up.
    pub fn button(&mut self, down: bool) -> Got<()> {
        self.submits(&[Input {
            page: BUTTONS,
            usage: 1,
            value: down.into(),
        }])
    }

    /// What the device says at one time.
    fn submits(&mut self, events: &[Input]) -> Got<()> {
        let Some(client) = &mut self.client else {
            panic!("it has no keyboard of its own");
        };
        let at = match time::now().and_then(time::to_nanos) {
            Ok(ns) => ns,
            Err(e) => panic!("no clock: {e:?}"),
        };
        self.sequence += 1;
        let req = source::methods::submit::Request {
            sequence: self.sequence,
            at,
            events: Seq::Slice(events),
            unknown_: Unknown::default(),
        };
        match client.submit(&opts(), req) {
            Ok(_) => Ok(()),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => panic!("submit: {e:?}"),
        }
    }
}
