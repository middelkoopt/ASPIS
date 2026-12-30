// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seam between the input devices and the desk: `aspis.input.source` for
//! each driver, and the one function through which every key and every movement
//! gets to the desk ([`give`]).
//!
//! **Only a test build has it.** In the table `screen-input` the drivers of a
//! keyboard and of a tablet call it, and in the others the boot tests' stand-in,
//! which sends what a driver would.
//!
//! **When the keys go to somebody else, every key goes up first**
//! ([`Inputs::follow`]). A letter that is held over a click would be repeated
//! into the new window otherwise, and a Shift that is held would count there.

use aspis_call::accounts::Payer;
use aspis_call::limits::Served;
use aspis_call::server::Host;
use aspis_display_svg::limits::ATTENTION;
use aspis_display_svg::{Action, Desk, Fixed, Key, PIXEL, Point, Size};
use aspis_input::input::{Input, Output};
use aspis_input::layout::Locks;
use aspis_input::repeat::Press;
use aspis_input::source::{Refusal, Source};
use aspis_input::usage::{self, Usage, keys};
use aspis_interfaces::aspis::input::source::v1::methods::{describe, lost, submit};
use aspis_interfaces::aspis::input::source::v1::{self as source, errors::Error, types::Lights};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use aspis_rt::slots::CSlot;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;
use zeroize::Zeroize;

use crate::meter;
use crate::shared::now;

pub const SERVED: Served = Served {
    meta: &source::META,
    highest_minor: source::MINOR,
};

/// As many as `aspis-input` has places for.
const DRIVERS: usize = 4;
/// Most octets of what one key types.
const TEXT: usize = 8;

/// One grant's device.
struct Device {
    payer: Payer,
    source: Source,
    /// The number and the badge of the session that has it, if there is one.
    session: Option<(u64, u64)>,
}

/// The keyboards and pointers, and what they hold.
pub struct Inputs {
    input: Input,
    devices: [Option<Device>; DRIVERS],
    state: State,
    /// The desk's [`Desk::moves`] that the input side knows of.
    moves: u64,
}

/// What a movement and a key have beside them.
#[derive(Clone, Copy)]
struct State {
    /// The pixel that the pointer is on.
    at: (u32, u32),
    held: usage::Modifiers,
    locks: Locks,
}

impl State {
    fn modifiers(&self) -> Modifiers {
        let all = [
            (self.held.any(usage::Modifiers::SHIFT), Modifiers::SHIFT),
            (self.held.any(usage::Modifiers::CONTROL), Modifiers::CONTROL),
            (self.held.any(usage::Modifiers::ALT), Modifiers::ALT),
            (self.held.any(usage::Modifiers::GUI), Modifiers::META),
            (self.locks.caps, Modifiers::CAPS_LOCK),
            (self.locks.num, Modifiers::NUM_LOCK),
        ];
        let there = all.into_iter().filter(|(is, _)| *is);
        Modifiers(there.fold(0, |sum, (_, m)| sum | m.0))
    }

    fn point(&self, action: PointerAction, button: u16, wheel: i32) -> Point {
        // The middle of the pixel. A screen is at most `limits::SIDE` wide.
        let place = |pixel: u32| {
            let pixel = Fixed::try_from(pixel).unwrap_or(0);
            pixel.saturating_mul(PIXEL).saturating_add(PIXEL / 2)
        };
        Point {
            action,
            x: place(self.at.0),
            y: place(self.at.1),
            button,
            wheel,
            modifiers: self.modifiers(),
        }
    }
}

/// **Every event gets to the desk here,** whatever device it is from.
fn give(desk: &mut Desk<u16>, state: &mut State, event: &Output) {
    let mut key = |state: &State, usage: Usage, action, text: &str| {
        let number = u32::from(usage.page()) << 16 | u32::from(usage.id());
        if let Some(key) = Key::new(number, action, state.modifiers(), text) {
            desk.key(&key);
        }
    };
    let typed = |press: &Press, to: &mut [u8; TEXT]| {
        let mut long = 0;
        for c in press.text.chars() {
            if let Some(room) = to.get_mut(long..long + c.len_utf8()) {
                long += c.encode_utf8(room).len();
            }
        }
        long
    };
    let mut octets = [0; TEXT];
    match event {
        Output::Down(press) => {
            state.held = press.modifiers;
            state.locks.caps ^= press.usage == keys::CAPS_LOCK;
            state.locks.num ^= press.usage == keys::NUM_LOCK;
            let long = typed(press, &mut octets);
            let text = octets
                .get(..long)
                .and_then(|o| core::str::from_utf8(o).ok());
            key(state, press.usage, Action::Down, text.unwrap_or(""));
        }
        Output::Repeat(press) => {
            let long = typed(press, &mut octets);
            let text = octets
                .get(..long)
                .and_then(|o| core::str::from_utf8(o).ok());
            key(state, press.usage, Action::Repeat, text.unwrap_or(""));
        }
        Output::Up {
            usage, modifiers, ..
        } => {
            state.held = *modifiers;
            key(state, *usage, Action::Up, "");
        }
        Output::Attention => {
            meter::pressed();
            // All that was down is up.
            state.held = usage::Modifiers::NONE;
            for action in [Action::Down, Action::Up] {
                if let Some(key) = Key::new(ATTENTION.usage, action, state.modifiers(), "") {
                    desk.key(&key);
                }
            }
        }
        Output::Moved { x, y } => {
            meter::moved();
            state.at = (*x, *y);
            desk.point(state.point(PointerAction::MOVED, 0, 0));
        }
        Output::Button {
            number,
            down,
            modifiers,
        } => {
            state.held = *modifiers;
            let action = match down {
                true => PointerAction::DOWN,
                false => PointerAction::UP,
            };
            desk.point(state.point(action, *number, 0));
        }
        Output::Wheel { steps } => desk.point(state.point(PointerAction::WHEEL, 0, *steps)),
        Output::Lost => desk.lost(),
    }
    octets.zeroize();
}

impl Inputs {
    pub fn new(screen: Size) -> Self {
        let input = Input::new(screen.width, screen.height);
        Inputs {
            state: State {
                at: input.pointer(),
                held: usage::Modifiers::NONE,
                locks: input.locks(),
            },
            input,
            devices: [const { None }; DRIVERS],
            moves: 0,
        }
    }

    /// The driver's call.
    pub fn dispatch(
        &mut self,
        desk: &mut Desk<u16>,
        host: &mut dyn Host<CSlot>,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let session = host.session();
        let mut call = Call {
            session: session.number,
            payer: session.payer,
            inputs: self,
            desk,
        };
        source::dispatch(&mut call, req, resp);
    }

    /// Runs `f` for the device of this grant, and hands the desk what comes
    /// out.
    fn with<R>(
        &mut self,
        desk: &mut Desk<u16>,
        payer: Payer,
        f: impl FnOnce(&mut Device, &mut Input, u64, &mut dyn FnMut(Output)) -> R,
    ) -> R {
        self.follow(desk);
        let Inputs {
            input,
            devices,
            state,
            ..
        } = self;
        let is = |d: &Option<Device>| d.as_ref().is_some_and(|d| d.payer == payer);
        let free = |d: &Option<Device>| d.as_ref().is_none_or(|d| d.session.is_none());
        let at = devices.iter().position(is);
        let at = at.or_else(|| devices.iter().position(free));
        let Some(place) = at.and_then(|at| devices.get_mut(at)) else {
            panic!("more grants than there can be");
        };
        if !is(place) {
            *place = None;
        }
        let device = place.get_or_insert_with(|| Device {
            payer,
            source: Source::new(),
            session: None,
        });
        state.locks = input.locks();
        let mut out = |mut event: Output| {
            give(desk, state, &event);
            event.zeroize();
        };
        f(device, input, now(), &mut out)
    }

    /// If the keys go to somebody else now, or to nobody, every key goes up
    /// where its down went, and one that is still held counts for nobody until
    /// it is pressed again. Whether that was so.
    fn follow(&mut self, desk: &mut Desk<u16>) -> bool {
        if desk.moves() == self.moves {
            return false;
        }
        let state = &mut self.state;
        self.input.release_all(now(), &mut |mut event: Output| {
            give(desk, state, &event);
            event.zeroize();
        });
        self.moves = desk.moves();
        true
    }

    /// When [`Inputs::after`] has something to do, if nobody calls before.
    pub fn next(&self) -> Option<u64> {
        self.input.next()
    }

    /// Ends the sessions that `knows` doesn't know by their badge, and repeats
    /// a key that is held. Whether there was a key.
    pub fn after(&mut self, desk: &mut Desk<u16>, knows: impl Fn(u64) -> bool) -> bool {
        let mut any = self.follow(desk);
        for at in 0..self.devices.len() {
            let Some(Some(d)) = self.devices.get(at) else {
                continue;
            };
            let (payer, Some((number, badge))) = (d.payer, d.session) else {
                continue;
            };
            if !knows(badge) {
                any = true;
                self.with(desk, payer, |d, input, now, mut out| {
                    d.source.end(input, now, number, &mut out);
                    d.session = None;
                });
            }
        }
        let time = now();
        if self.input.next().is_some_and(|at| at <= time) {
            any = true;
            let state = &mut self.state;
            self.input.due(time, &mut |mut event: Output| {
                give(desk, state, &event);
                event.zeroize();
            });
            // The desk has it, or dropped it.
            self.input.taken();
        }
        any
    }

    pub fn resize(&mut self, desk: &mut Desk<u16>, size: Size) {
        let state = &mut self.state;
        let out = &mut |event: Output| give(desk, state, &event);
        self.input.resize(size.width, size.height, out);
    }
}

/// One call, by the session of this number and account.
struct Call<'i, 'd> {
    inputs: &'i mut Inputs,
    desk: &'d mut Desk<u16>,
    session: u64,
    payer: Payer,
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn no<'a>(why: Refusal) -> Fail<'a, Error<'a>> {
    Fail::app(why.into())
}

impl source::Server for Call<'_, '_> {
    type Cap = CSlot;

    fn describe<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: describe::Request<'a>,
    ) -> Answer<'a, describe::Reply<'a>> {
        let (session, badge) = (self.session, cx.badge);
        let lights = self
            .inputs
            .with(self.desk, self.payer, |d, input, now, mut out| {
                let r = d.source.describe(input, now, session, &req, &mut out);
                if r.is_ok() {
                    d.session = Some((session, badge));
                }
                r
            })
            .map_err(no)?;
        Ok(describe::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: submit::Request<'a>,
    ) -> Answer<'a, submit::Reply<'a>> {
        let session = self.session;
        let is_asked = |e: source::types::Event| (e.usage, e.value) == (meter::ASKS, 1);
        if req.events.iter().any(is_asked) {
            meter::ask();
        }
        let is_letter =
            |e: &source::types::Event| (e.page, e.value) == (7, 1) && (4..=0x1d).contains(&e.usage);
        for _ in req.events.iter().filter(is_letter) {
            meter::letter(req.at);
        }
        let lights: Lights = self
            .inputs
            .with(self.desk, self.payer, |d, input, now, mut out| {
                d.source.submit(input, now, session, &req, &mut out)
            })
            .map_err(no)?;
        Ok(submit::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }

    fn lost<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: lost::Request<'a>,
    ) -> Answer<'a, lost::Reply<'a>> {
        let session = self.session;
        let lights = self
            .inputs
            .with(self.desk, self.payer, |d, input, now, mut out| {
                d.source.lost(input, now, session, &req, &mut out)
            })
            .map_err(no)?;
        Ok(lost::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }
}
