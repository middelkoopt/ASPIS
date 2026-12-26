// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server: the numbers of the realm's object IDs, and the object
//! with which the realm's provider starts.
//!
//! **Only the hash of the first administrator's code is written,** as
//! `aspis_provider::rows::first_contents` makes it. The provider's key goes
//! with it, which the volume encrypts like all else.

use aspis_ceremony::world::{self, FirstLogin, SequenceError, StoreError, Time};
use aspis_driver::Process;
use aspis_interfaces::aspis::{
    page_error::v1 as page_error,
    sequence::v1::{self as sequence, errors::Error as NoNumbers},
    store::v1::{self as store, errors::Error, methods},
};
use aspis_object_id::{Uuid, well_known};
use aspis_provider::rows::{OBJECT, first_contents};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Access, Area, Paged},
};
use aspis_session::{Caller, Rt, Session};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    kernel::Slot,
    view::Seq,
};

use super::{Node, PAGE, u};
use crate::link::{Kind, Link, Undone, now};

/// The grant for the provider's objects, whose role is the provider's number
/// at the storage server ([`aspis_provider::rows::MANAGER`]), and the session
/// of the sequence numbers.
const STORE: &str = "store";
const NUMBERS: &str = "numbers";

/// How long a page of the object may take, in nanoseconds. **A page that comes
/// later ends the program,** and there is no realm.
const PAGE_LIMIT: u64 = 60_000_000_000;
/// How often a change is tried that couldn't all be written back. Each try
/// has less to do.
const TRIES: u32 = 8;

type Client<'p> = store::Client<Session<'p, Rt>>;
type Numbers<'p> = sequence::Client<Session<'p, Rt>>;

pub struct Store<'p> {
    objects: Link<'p, Client<'p>>,
    numbers: Link<'p, Numbers<'p>>,
    /// Where the object is mapped. None while it is, and once an unmap has
    /// failed.
    area: Option<Area>,
}

/// Why a try to store the object ended.
enum No {
    Error(StoreError),
    /// The next try has less to do.
    Unfinished,
}

impl<'p> Store<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let objects = Kind {
            meta: &store::META,
            groups: None,
            client: |mut channel: Session<'p, Rt>| {
                // `first_login` tries again itself.
                channel.set_auto_retries(0);
                store::Client { channel }
            },
            channel: |client: &mut Client<'p>| &mut client.channel,
        };
        let numbers = Kind {
            meta: &sequence::META,
            groups: None,
            client: |channel| sequence::Client { channel },
            channel: |client: &mut Numbers<'p>| &mut client.channel,
        };
        Store {
            objects: Link::new(p.caller, p.named(STORE), objects, None),
            numbers: Link::given(p.caller, p.named(NUMBERS), sequence::MINOR, numbers),
            area: Some(p.addresses((OBJECT as u64).div_ceil(PAGE))),
        }
    }

    /// Writes `contents` as the whole object `id`, and commits it.
    fn store(&mut self, id: [u8; 32], contents: &[u8], until: Time) -> Result<(), StoreError> {
        for _ in 0..TRIES {
            match self.once(id, contents, until) {
                Ok(()) => return Ok(()),
                Err(No::Unfinished) => {}
                Err(No::Error(error)) => {
                    // A commit is for what was changed on its own session.
                    self.objects.forget();
                    return Err(error);
                }
            }
        }
        self.objects.forget();
        Err(StoreError::Unfinished)
    }

    fn once(&mut self, id: [u8; 32], contents: &[u8], until: Time) -> Result<(), No> {
        let memory = self.object(id, until)?;
        let written = self.write(memory, contents);
        let caller = &self.objects.caller;
        caller.space.discard(&caller.kernel, memory);
        written.map_err(No::Error)?;
        self.call(until, |client, opts| {
            let objects = [id];
            let req = methods::commit::Request {
                objects: Seq::Slice(&objects),
                unknown_: u(),
            };
            client.commit(opts, req).map(drop).map_err(|e| of(&e))
        })?;
        // Nobody needs it open any more. If this fails, the end of the session
        // closes it.
        let _ = self.call(until, |client, opts| {
            let req = methods::close::Request {
                object: id,
                unknown_: u(),
            };
            client.close(opts, req).map(drop).map_err(|e| of(&e))
        });
        Ok(())
    }

    /// The object's memory: that of the one that is there, or of a new one.
    fn object(&mut self, object: [u8; 32], until: Time) -> Result<CSlot, No> {
        let caller = self.objects.caller.clone();
        let maximum = OBJECT as u64;
        let there = self.call(until, |client, opts| {
            let req = methods::open::Request {
                object,
                maximum,
                unknown_: u(),
            };
            match client.open(opts, req) {
                Ok(WithCaps { reply, mut caps }) => {
                    let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
                    Ok(Some((kept(&caller, memory, errors)?, reply.size)))
                }
                Err(e) if matches!(e.app(), Some(Error::NoSuchObject(_))) => Ok(None),
                Err(e) => Err(of(&e)),
            }
        })?;
        if let Some((memory, size)) = there {
            if size != maximum {
                let resized = self.call(until, |client, opts| {
                    let req = methods::resize::Request {
                        object,
                        size: maximum,
                        unknown_: u(),
                    };
                    client.resize(opts, req).map(drop).map_err(|e| of(&e))
                });
                if let Err(no) = resized {
                    caller.space.discard(&caller.kernel, memory);
                    return Err(no);
                }
            }
            return Ok(memory);
        }
        self.call(until, |client, opts| {
            let req = methods::create::Request {
                object,
                size: maximum,
                maximum,
                unknown_: u(),
            };
            let WithCaps { reply, mut caps } = client.create(opts, req).map_err(|e| of(&e))?;
            let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
            kept(&caller, memory, errors)
        })
    }

    /// Writes all of the object through a window.
    fn write(&mut self, memory: CSlot, contents: &[u8]) -> Result<(), StoreError> {
        let area = self.area.take().ok_or(StoreError::Other)?;
        let fetch = self.objects.caller.timing.counts(PAGE_LIMIT);
        let memory = Memory::from(Slot(memory.address));
        let window = match Paged::map_in(area, memory, 0, Access::ReadWrite, fetch) {
            Ok(window) => window,
            Err((area, _)) => {
                self.area = Some(area);
                return Err(StoreError::Other);
            }
        };
        let is_written = window.write(0, contents);
        self.area = window.unmap().ok();
        // Nothing may write into a committed page.
        let is_unmapped = self.area.is_some();
        (is_written && is_unmapped)
            .then_some(())
            .ok_or(StoreError::Other)
    }

    fn call<T>(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut Client<'p>, &CallOptions) -> Result<T, Undone<Said>>,
    ) -> Result<T, No> {
        if now(&self.objects.caller) >= until {
            return Err(No::Error(StoreError::NoAnswer));
        }
        let done = self.objects.call(until, once);
        done.map_err(|e| match e.said {
            Some(Said::Unfinished) => No::Unfinished,
            Some(Said::Error(error)) => No::Error(error),
            None => No::Error(StoreError::NoAnswer),
        })
    }
}

/// What the storage server said.
enum Said {
    Error(StoreError),
    Unfinished,
}

fn of(e: &idl_rt::error::CallError<'_, Error<'_>>) -> Undone<Said> {
    Undone::of(e, |e| {
        Some(match e {
            Error::WriteBackUnfinished(_) => Said::Unfinished,
            Error::NoSpace(_) | Error::TooLarge(_) => Said::Error(StoreError::NoSpace),
            Error::VolumeOffline(_) => Said::Error(StoreError::VolumeOffline),
            // The disk failed in the middle.
            Error::MediaError(_) => Said::Error(StoreError::Unfinished),
            _ => Said::Error(StoreError::Other),
        })
    })
}

/// The memory object of an answer. The session that says why a page can't be
/// read is closed: nobody asks.
fn kept(
    caller: &Caller<'_, Rt>,
    memory: Option<CSlot>,
    errors: Option<CSlot>,
) -> Result<CSlot, Undone<Said>> {
    if let Some(cap) = errors {
        drop(Session::<Rt>::new(caller, cap, page_error::MINOR));
    }
    memory.ok_or(Undone::UNUSABLE)
}

impl world::Sequence for Node<'_> {
    fn reserve(
        &mut self,
        authority: &Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), SequenceError> {
        let authority = authority.octets();
        let given = self.store.numbers.call(until, |client, opts| {
            let req = sequence::methods::reserve::Request {
                authority,
                count,
                unknown_: u(),
            };
            let given = client.reserve(opts, req);
            given.map(|r| (r.first, r.last)).map_err(|e| {
                Undone::of(&e, |e| match e {
                    NoNumbers::NoSuchAuthority(_) => Some(SequenceError::NoSuchAuthority),
                    NoNumbers::Exhausted(_) => Some(SequenceError::Exhausted),
                    NoNumbers::VolumeOffline(_) => Some(SequenceError::VolumeOffline),
                    _ => None,
                })
            })
        });
        given.map_err(|e| e.said.unwrap_or(SequenceError::NoAnswer))
    }
}

impl world::Logins for Node<'_> {
    fn first_login(&mut self, first: &FirstLogin<'_>, until: Time) -> Result<(), StoreError> {
        let made = Some(first.made.seconds());
        let contents = first_contents(first.administrator, first.code, made, first.key);
        let contents = contents.ok_or(StoreError::Other)?;
        let id = well_known::provider_state(*first.node).ok_or(StoreError::Other)?;
        self.store.store(id.octets(), &contents, until)
    }
}
