// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver as a client has it (`aspis.display`): one session, and what it
//! answers in a form that outlives the answer.

use aspis_call::MAX_INLINE;
use aspis_driver::Process;
use aspis_driver::{limit, opts};
use aspis_interfaces::aspis::display::v1 as display;
use aspis_rt::kernel::Eventcount;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Binder, Buffer, Long, NotBound, Rt, Session, Want};
use idl_rt::cap::CapArg;
use idl_rt::channel::WithCaps;
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Seq, Str, Unknown};

use display::errors::Error;
use display::methods;
pub use display::types::{PixelFormat, Rect};

/// The one output.
pub const OUTPUT: u32 = 0;

/// Why a call did nothing, or not all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    AlreadyClaimed,
    NotClaimed,
    NoSuchOutput,
    BadBuffer,
    /// With the most that the driver takes.
    TooManyBuffers(u32),
    NoSuchBuffer,
    BadDamage,
    NotSupported,
    OutputGone,
    BufferLost,
    NoMemory,
    BadPointer,
    /// The session has no right to the method.
    NotGranted,
    /// The session is over, or nobody answered.
    Gone,
}

impl Why {
    /// Any other answer is this test's own mistake, or the driver's.
    fn of(e: CallError<'_, Error<'_>>) -> Why {
        match (e.app(), e.rpc()) {
            (Some(Error::AlreadyClaimed(_)), _) => Why::AlreadyClaimed,
            (Some(Error::NotClaimed(_)), _) => Why::NotClaimed,
            (Some(Error::NoSuchOutput(_)), _) => Why::NoSuchOutput,
            (Some(Error::BadBuffer(_)), _) => Why::BadBuffer,
            (Some(Error::TooManyBuffers(d)), _) => Why::TooManyBuffers(d.maximum),
            (Some(Error::NoSuchBuffer(_)), _) => Why::NoSuchBuffer,
            (Some(Error::BadDamage(_)), _) => Why::BadDamage,
            (Some(Error::NotSupported(_)), _) => Why::NotSupported,
            (Some(Error::OutputGone(_)), _) => Why::OutputGone,
            (Some(Error::BufferLost(_)), _) => Why::BufferLost,
            (Some(Error::NoMemory(_)), _) => Why::NoMemory,
            (Some(Error::BadPointer(_)), _) => Why::BadPointer,
            (_, Some(RpcError::MethodNotGranted(_))) => Why::NotGranted,
            (
                _,
                Some(
                    RpcError::SessionEnded(_)
                    | RpcError::Unreachable(_)
                    | RpcError::Indeterminate(_)
                    | RpcError::DeadlinePassed(_)
                    | RpcError::Canceled(_),
                ),
            ) => Why::Gone,
            _ => panic!("an answer that nothing here can cause: {e:?}"),
        }
    }
}

/// What a claim says of the kernel's console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Console {
    pub rows: u32,
    pub columns: u32,
    pub first_row: u32,
    pub cell_width: u32,
    pub cell_height: u32,
}

/// The output's eventcounts.
pub struct Points {
    pub released: Eventcount,
    pub presented: Eventcount,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// A session, whose requests may have `BUF` octets.
pub struct Display<'c, const BUF: usize = MAX_INLINE> {
    client: display::Client<Session<'c, Rt, BUF>>,
}

/// Room for a pointer's image.
pub const LONG: usize = display::consts::MAX_IMAGE as usize + 512;
const LONG_PAGES: u64 = LONG.div_ceil(4_096) as u64;

impl<'c> Display<'c, LONG> {
    /// A session with all methods, a pointer's image among them.
    pub fn with_pointer(
        p: &mut Process<'c, '_>,
        binder: &mut Binder<'c, Rt>,
    ) -> Result<Display<'c, LONG>, Why> {
        let want = Want::all(&display::META, "test-display");
        let mut channel = match binder.bind_with::<LONG>(&want, limit()) {
            Ok(channel) => channel,
            Err(e) => return Err(refused(e)),
        };
        let memory = p.slot();
        if let Err(e) = p.start.untyped.make_memory(LONG_PAGES, &memory) {
            panic!("no memory for long requests: {e:?}");
        }
        let object = Memory::from(Slot(memory.address));
        let window = match Rw::map_in(p.addresses(LONG_PAGES), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map it: {e:?}"),
        };
        let out = match Buffer::new(&p.caller.kernel, p.caller.space, memory, window) {
            Ok(out) => out,
            Err(e) => panic!("no buffer: {e:?}"),
        };
        let long = Long {
            copier: Copier::new(p.addresses(1)),
            answer: &mut [],
            out: Some(out),
        };
        assert!(channel.set_long(Some(long)).is_none(), "it had one");
        let client = display::Client { channel };
        Ok(Display { client })
    }
}

/// Why there is no session.
fn refused(why: NotBound<'_>) -> Why {
    match why {
        // What the grant doesn't allow isn't there for whoever holds it.
        NotBound::Call(e)
            if matches!(
                e.rpc(),
                Some(RpcError::BindRefused(_) | RpcError::NoSuchObject(_))
            ) =>
        {
            Why::NotGranted
        }
        NotBound::Call(_) => Why::Gone,
        e => panic!("bind: {e:?}"),
    }
}

impl<'c> Display<'c> {
    /// A session with the methods of these groups, or with all:
    /// [`Why::NotGranted`] when the grant has less.
    pub fn bind(binder: &mut Binder<'c, Rt>, groups: Option<&[&str]>) -> Result<Display<'c>, Why> {
        let mut names = [const { Str::Borrowed("") }; 3];
        let groups = groups.map(|g| {
            let names = &mut names[..g.len()];
            for (to, name) in names.iter_mut().zip(g) {
                *to = Str::Borrowed(name);
            }
            &*names
        });
        let want = Want {
            groups,
            ..Want::all(&display::META, "test-display")
        };
        match binder.bind(&want, limit()) {
            Ok(channel) => {
                let client = display::Client { channel };
                Ok(Display { client })
            }
            Err(e) => Err(refused(e)),
        }
    }

    /// The same with all methods, from a driver that is there.
    pub fn open(binder: &mut Binder<'c, Rt>) -> Display<'c> {
        match Display::bind(binder, None) {
            Ok(d) => d,
            Err(e) => panic!("no session: {e:?}"),
        }
    }
}

impl<const BUF: usize> Display<'_, BUF> {
    /// Ends the session, and says whether the driver heard it.
    pub fn close(mut self) -> bool {
        self.client.channel.close_now()
    }

    /// The only output: its width, its height and its format.
    pub fn output(&mut self) -> Result<(u32, u32, PixelFormat), Why> {
        match self.outputs()? {
            Some((width, height, format, _)) => Ok((width, height, format)),
            None => panic!("not one output"),
        }
    }

    /// The same with the side of its layer for a pointer. None without an output.
    pub fn outputs(&mut self) -> Result<Option<(u32, u32, PixelFormat, u32)>, Why> {
        let request = methods::outputs::Request {
            unknown_: unknown(),
        };
        let r = self.client.outputs(&opts(), request).map_err(Why::of)?;
        let mut all = r.outputs.iter();
        match (all.next(), all.next()) {
            (None, _) => Ok(None),
            (Some(o), None) if o.number == OUTPUT => {
                Ok(Some((o.width, o.height, o.format, o.pointer_side)))
            }
            _ => panic!("not one output"),
        }
    }

    /// The first of the output's modes, and whether `wanted` is among them.
    pub fn modes(&mut self, wanted: (u32, u32)) -> Result<((u32, u32), bool), Why> {
        let request = methods::modes::Request {
            output: OUTPUT,
            unknown_: unknown(),
        };
        let r = self.client.modes(&opts(), request).map_err(Why::of)?;
        let mut all = r.modes.iter().map(|m| (m.width, m.height)).peekable();
        match all.peek().copied() {
            Some(first) => Ok((first, all.any(|m| m == wanted))),
            None => panic!("no mode"),
        }
    }

    /// Gives the pointer an image of this many pixels a side, or takes it away.
    pub fn set_pointer(
        &mut self,
        pixels: Option<&[u8]>,
        side: u32,
        (hot_x, hot_y): (u32, u32),
    ) -> Result<(), Why> {
        let request = methods::set_pointer::Request {
            output: OUTPUT,
            pixels: pixels.map(Bytes::Borrowed),
            width: side,
            height: side,
            hot_x,
            hot_y,
            unknown_: unknown(),
        };
        let r = self.client.set_pointer(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    pub fn move_pointer(&mut self, (x, y): (u32, u32), shown: bool) -> Result<(), Why> {
        let request = methods::move_pointer::Request {
            output: OUTPUT,
            x,
            y,
            shown,
            unknown_: unknown(),
        };
        let r = self.client.move_pointer(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    pub fn claim(&mut self) -> Result<Option<Console>, Why> {
        let request = methods::claim::Request {
            output: OUTPUT,
            unknown_: unknown(),
        };
        let r = self.client.claim(&opts(), request).map_err(Why::of)?;
        Ok(r.console.map(|c| Console {
            rows: c.rows,
            columns: c.columns,
            first_row: c.first_row,
            cell_width: c.cell_width,
            cell_height: c.cell_height,
        }))
    }

    /// The buffer's ID. The driver gets a copy of the capability.
    pub fn import(
        &mut self,
        memory: &CSlot,
        format: PixelFormat,
        (width, height, stride): (u32, u32, u32),
    ) -> Result<u32, Why> {
        let request = methods::import_buffer::Request {
            memory: CapArg::Share(memory),
            format,
            width,
            height,
            stride,
            unknown_: unknown(),
        };
        let r = self.client.import_buffer(&opts(), request);
        r.map(|r| r.buffer).map_err(Why::of)
    }

    pub fn drop_buffer(&mut self, buffer: u32) -> Result<(), Why> {
        let request = methods::drop_buffer::Request {
            buffer,
            unknown_: unknown(),
        };
        let r = self.client.drop_buffer(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    /// The frame's number.
    pub fn present(&mut self, buffer: u32, damage: &[Rect]) -> Result<u64, Why> {
        let request = methods::present::Request {
            output: OUTPUT,
            buffer,
            damage: Seq::Slice(damage),
            unknown_: unknown(),
        };
        let r = self.client.present(&opts(), request);
        r.map(|r| r.frame).map_err(Why::of)
    }

    pub fn points(&mut self) -> Result<Points, Why> {
        let request = methods::points::Request {
            output: OUTPUT,
            unknown_: unknown(),
        };
        let r = self.client.points(&opts(), request).map_err(Why::of)?;
        let WithCaps { reply, mut caps } = r;
        let (released, presented) = (caps.take(reply.released), caps.take(reply.presented));
        let count = |s: Option<CSlot>| match s {
            Some(s) => Eventcount::from(Slot(s.address)),
            None => panic!("a point without its capability"),
        };
        Ok(Points {
            released: count(released),
            presented: count(presented),
        })
    }

    pub fn set_mode(&mut self, width: u32, height: u32) -> Result<(), Why> {
        let request = methods::set_mode::Request {
            output: OUTPUT,
            width,
            height,
            refresh_millihertz: None,
            unknown_: unknown(),
        };
        let r = self.client.set_mode(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    pub fn flip(&mut self, buffer: u32) -> Result<(), Why> {
        let request = methods::flip::Request {
            output: OUTPUT,
            buffer,
            unknown_: unknown(),
        };
        let r = self.client.flip(&opts(), request);
        r.map(drop).map_err(Why::of)
    }
}
