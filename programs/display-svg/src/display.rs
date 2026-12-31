// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The display's driver as this program has it (`aspis.display`): one session,
//! one output, one buffer. Only the thread that draws has one, but for the one
//! question at the start, which also decides which of two drivers it is
//! (`keys`).

use aspis_call::MAX_INLINE;
use aspis_driver::Calls;
use aspis_interfaces::aspis::display::v1 as display;
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_session::{Binder, Kernel, NotBound, Rt, Session, Until, Want};
use idl_rt::cap::CapArg;
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::CallError;
use idl_rt::view::{Bytes, Seq, Str, Unknown};
use klog::Level;
use klog::screen::OnScreen;

use aspis_display_svg::layer::Pointer;
use aspis_display_svg::look::{ARROW_HEIGHT, ARROW_WIDTH};
use aspis_display_svg::{ArrowImage, Size};
use aspis_raster::{Format, PixelRect};

use crate::shared::Kernels;
use display::errors::Error;
use display::methods;
use display::types::{PixelFormat, Rect};

/// How long the driver may take over one call. It has its own check whether it
/// still lives, 100 s (`tools/boot-manifest/src/entries/bootfb.rs`), and if it
/// ends, the call ends too.
const CALL_NS: u64 = 100_000_000_000;
/// How long it may take to give a buffer back that it has shown.
const RELEASE_NS: u64 = 1_000_000_000;

/// Most rectangles of a frame.
const PARTS: usize = display::consts::MAX_DAMAGE as usize;
const NO_PART: Rect = Rect {
    x: 0,
    y: 0,
    width: 0,
    height: 0,
};
/// A pixel's octets.
pub const PIXEL: u32 = 4;

/// The arrow's image goes into a message, with room for what is around it. A
/// larger one would need a request in memory of its own.
const _: () = assert!((ARROW_WIDTH * ARROW_HEIGHT * PIXEL) as usize + 200 <= MAX_INLINE);

/// Why a call did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The driver has the output no more, or doesn't answer, or another client
    /// has it: the session is of no use. With the number of its error in the
    /// interface, or 0.
    Gone(u32),
    /// The buffer's memory couldn't be read.
    BufferLost,
}

const NOT_SUPPORTED: u32 = 8;
const NO_MEMORY: u32 = 11;
const BAD_POINTER: u32 = 12;

impl Why {
    fn of(e: CallError<'_, Error<'_>>) -> Why {
        match e.app() {
            Some(Error::BufferLost(_)) => Why::BufferLost,
            Some(Error::NoSuchOutput(_)) => Why::Gone(1),
            Some(Error::AlreadyClaimed(_)) => Why::Gone(2),
            Some(Error::NotClaimed(_)) => Why::Gone(3),
            Some(Error::BadBuffer(_)) => Why::Gone(4),
            Some(Error::TooManyBuffers(_)) => Why::Gone(5),
            Some(Error::NoSuchBuffer(_)) => Why::Gone(6),
            Some(Error::BadDamage(_)) => Why::Gone(7),
            Some(Error::NotSupported(_)) => Why::Gone(NOT_SUPPORTED),
            Some(Error::OutputGone(_)) => Why::Gone(9),
            Some(Error::NoMemory(_)) => Why::Gone(NO_MEMORY),
            Some(Error::BadPointer(_)) => Why::Gone(BAD_POINTER),
            _ => Why::Gone(0),
        }
    }
}

/// The screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    number: u32,
    pub size: Size,
    pub format: Format,
    /// The side of the layer that it has for a pointer, or 0.
    pointer_side: u32,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// So long from now, in counts.
fn after(ns: u64) -> u64 {
    match Deadline::after(ns) {
        Ok(d) => d.counts(),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

fn opts() -> CallOptions {
    CallOptions::new(Until::At(after(CALL_NS)).deadline())
}

/// A session with the driver.
pub struct Display<'c> {
    client: display::Client<Session<'c, Rt>>,
    calls: &'c Calls<'c>,
}

impl<'c> Display<'c> {
    pub fn bind(calls: &'c Calls<'c>, binder: &mut Binder<'c, Rt>) -> Result<Self, Why> {
        // As the entry's grant has them, which is without `mode`.
        let groups = ["read", "draw"].map(Str::Borrowed);
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&display::META, "display-svg")
        };
        match binder.bind(&want, Until::At(after(CALL_NS))) {
            Ok(channel) => Ok(Display {
                client: display::Client { channel },
                calls,
            }),
            // The driver's run ended, or the next one is ready and the root
            // server hasn't minted this entry's grant there again (ADR 0082,
            // rule 4).
            Err(NotBound::Call(_)) => Err(Why::Gone(0)),
            Err(e) => panic!("no session with the display's driver: {e:?}"),
        }
    }

    /// Its first output, if it has any in a format that can be drawn.
    pub fn output(&mut self) -> Result<Option<Output>, Why> {
        let request = methods::outputs::Request {
            unknown_: unknown(),
        };
        let r = self.client.outputs(&opts(), request).map_err(Why::of)?;
        Ok(r.outputs.iter().find_map(|o| {
            let format = match o.format {
                PixelFormat::BGRX8888 => Format::Bgrx8888,
                PixelFormat::RGBX8888 => Format::Rgbx8888,
                _ => return None,
            };
            let size = Size {
                width: o.width,
                height: o.height,
            };
            Some(Output {
                number: o.number,
                size,
                format,
                pointer_side: o.pointer_side,
            })
        }))
    }

    /// Takes the output, and then it is this process's. With the kernel's
    /// console, if that was on it until now.
    fn claim(&mut self, output: &Output) -> Result<Option<Kernels>, Why> {
        let request = methods::claim::Request {
            output: output.number,
            unknown_: unknown(),
        };
        let r = self.client.claim(&opts(), request).map_err(Why::of)?;
        Ok(r.console.map(|c| Kernels {
            on_screen: OnScreen {
                position: c.position,
                line: c.line,
                columns: c.columns,
                rows: c.rows,
                first_row: c.first_row,
                cursor_column: c.cursor_column,
                cursor_row: c.cursor_row,
            },
            cell_height: c.cell_height,
            level: level(c.level),
        }))
    }

    /// Takes the output, and hands it the buffer in `memory`, whose rows have
    /// nothing between them.
    pub fn take(
        mut self,
        output: Output,
        memory: &CSlot,
    ) -> Result<(Screen<'c>, Option<Kernels>), Why> {
        let console = self.claim(&output)?;
        let request = methods::points::Request {
            output: output.number,
            unknown_: unknown(),
        };
        let r = self.client.points(&opts(), request).map_err(Why::of)?;
        let WithCaps { reply, mut caps } = r;
        let (released, presented) = (caps.take(reply.released), caps.take(reply.presented));
        // The buffer's return is all that matters here.
        if let Some(slot) = presented {
            self.calls.space.discard(&self.calls.kernel, slot);
        }
        let Some(released) = released else {
            return Err(Why::Gone(0));
        };
        let mut screen = Screen {
            display: self,
            output,
            buffer: 0,
            released,
        };
        match screen.import(memory) {
            Ok(()) => Ok((screen, console)),
            Err(e) => {
                screen.end();
                Err(e)
            }
        }
    }
}

/// The kernel's level of this number. One that isn't known shows everything.
fn level(number: u8) -> Level {
    let all = [
        Level::Debug,
        Level::Info,
        Level::Notice,
        Level::Warning,
        Level::Error,
    ];
    all.get(usize::from(number)).copied().unwrap_or(Level::Info)
}

/// The output, for as long as this process has it.
pub struct Screen<'c> {
    display: Display<'c>,
    output: Output,
    buffer: u32,
    /// The frames whose buffer the driver has given back.
    released: CSlot,
}

impl Screen<'_> {
    /// Hands over the buffer, also once more after [`Why::BufferLost`].
    pub fn import(&mut self, memory: &CSlot) -> Result<(), Why> {
        if self.buffer != 0 {
            let request = methods::drop_buffer::Request {
                buffer: self.buffer,
                unknown_: unknown(),
            };
            let r = self.display.client.drop_buffer(&opts(), request);
            r.map_err(Why::of)?;
        }
        let Size { width, height } = self.output.size;
        let request = methods::import_buffer::Request {
            memory: CapArg::Share(memory),
            format: match self.output.format {
                Format::Bgrx8888 => PixelFormat::BGRX8888,
                Format::Rgbx8888 => PixelFormat::RGBX8888,
            },
            width,
            height,
            stride: width * PIXEL,
            unknown_: unknown(),
        };
        let r = self.display.client.import_buffer(&opts(), request);
        self.buffer = r.map_err(Why::of)?.buffer;
        Ok(())
    }

    /// Shows what changed in the buffer. Once it is done, the buffer may be
    /// written again. Both drivers have it copied by then, the one of the
    /// firmware's framebuffer by itself and that of a virtio GPU by its device,
    /// so nothing waits here. One that scans the buffer itself out would have to
    /// be asked after the next frame instead, and there is none.
    pub fn present(&mut self, parts: &[PixelRect]) -> Result<(), Why> {
        let mut damage = [NO_PART; PARTS];
        let mut count = 0;
        for (to, part) in damage.iter_mut().zip(parts) {
            *to = Rect {
                x: part.x0.unsigned_abs(),
                y: part.y0.unsigned_abs(),
                width: part.width(),
                height: part.height(),
            };
            count += 1;
        }
        let request = methods::present::Request {
            output: self.output.number,
            buffer: self.buffer,
            damage: Seq::Slice(damage.get(..count).unwrap_or(&[])),
            unknown_: unknown(),
        };
        let r = self.display.client.present(&opts(), request);
        let frame = r.map_err(Why::of)?.frame;
        let kernel = &self.display.calls.kernel;
        match kernel.wait_count(self.released, frame, Some(after(RELEASE_NS))) {
            Ok(_) => Ok(()),
            Err(_) => Err(Why::Gone(0)),
        }
    }

    /// Gives the pointer's layer the arrow, which isn't shown before it has a
    /// place. False if the output has no layer that takes it. Then it is drawn
    /// into the picture.
    pub fn takes_arrow(&mut self, arrow: &ArrowImage) -> Result<bool, Why> {
        if arrow.width.max(arrow.height) > self.output.pointer_side {
            return Ok(false);
        }
        let (hot_x, hot_y) = arrow.points;
        let request = methods::set_pointer::Request {
            output: self.output.number,
            pixels: Some(Bytes::Borrowed(arrow.pixels())),
            width: arrow.width,
            height: arrow.height,
            hot_x,
            hot_y,
            unknown_: unknown(),
        };
        let r = self.display.client.set_pointer(&opts(), request);
        match r.map(drop).map_err(Why::of) {
            Ok(()) => Ok(true),
            Err(Why::Gone(NOT_SUPPORTED | NO_MEMORY | BAD_POINTER)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Moves the arrow on its layer, or hides it. No frame is drawn for that.
    pub fn points(&mut self, to: Pointer) -> Result<(), Why> {
        let request = methods::move_pointer::Request {
            output: self.output.number,
            x: to.x,
            y: to.y,
            shown: to.shown,
            unknown_: unknown(),
        };
        let r = self.display.client.move_pointer(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    /// Whether the output is still this session's. Only a call says that the
    /// driver's run is over, or that another driver has the screen. A claim that
    /// there is already changes nothing (`aspis.display`).
    pub fn is_ours(&mut self) -> Result<(), Why> {
        let output = self.output;
        self.display.claim(&output).map(|_| ())
    }

    /// The session is of no use any more.
    pub fn end(self) {
        let calls = self.display.calls;
        calls.space.discard(&calls.kernel, self.released);
    }
}
