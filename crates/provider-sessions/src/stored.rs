// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server, as the provider uses it: the provider's one object, and
//! the numbers for new object IDs.
//!
//! **Pages go through a mapping, and never through a message:** the store's
//! calls for a page aren't for secrets, and the object has the hashes of
//! passphrases. So a page is asked about before it is touched. If the storage
//! server ends in between, the access faults and the process ends with it, as
//! that of the key service does. The root server starts both again.
//!
//! **Slots are committed on the session that they were written on.** A new run
//! of the storage server knows nothing of what the last one was told, and would
//! commit nothing and say that it is done. When it isn't known what became of a
//! commit, what isn't committed is dropped before the object is used again.

use alloc::{vec, vec::Vec};

use aspis_crypto::Zeroizing;
use aspis_interfaces::aspis::{
    page_error::v1 as page_error, sequence::v1 as sequence, store::v1 as store,
};
use aspis_object_id::{Block, Counter, ObjectId, Uuid, well_known};
use aspis_provider::{
    outside::{NoAnswer, Write},
    rows::{OBJECT, SLOT, SLOTS},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session, Until};
use aspis_tree_replica::Time;
use idl_rt::{
    channel::{CallOptions, WithCaps},
    view::{Seq, Unknown},
    wire::Id,
};

use crate::{
    keys::Status,
    link::{Kind, Link, Undone, Why, count},
};

/// The octets of a page of the store.
pub const PAGE: usize = 4_096;
/// The slots in a page.
const IN_ONE: usize = PAGE / SLOT;
const _: () = assert!(IN_ONE * SLOT == PAGE && OBJECT == SLOTS * SLOT);

/// How many numbers for new IDs are taken at once. What a run leaves of them
/// is lost.
pub const NUMBERS: u32 = 16;

/// How often a commit is tried that couldn't write everything back. Each try
/// has less to do.
const TRIES: u32 = 16;

/// Where one page of the object is mapped at a time. [`crate::Mapped`] is the
/// real one. An access to a page that isn't in memory waits for the storage
/// server for at most `fetch` counts, and **then the thread faults** (module
/// docs).
pub trait Page {
    /// Copies a page of the memory object. False if it can't be mapped.
    fn load(&mut self, object: CSlot, page: u64, fetch: u64, to: &mut [u8; PAGE]) -> bool;
    /// Writes a page of it. False if it can't be mapped, and then nothing is
    /// written.
    fn save(&mut self, object: CSlot, page: u64, fetch: u64, from: &[u8; PAGE]) -> bool;
}

/// What the program has of the storage server. All of it stays the program's.
#[derive(Clone, Copy, Debug)]
pub struct Grants {
    /// The bind grant for `aspis.store`, with the role
    /// [`MANAGER`](aspis_provider::rows::MANAGER).
    pub object: CSlot,
    /// The session of `aspis.sequence` that the storage server offers. It
    /// can't be bound again, so once it is over there are no more numbers, and
    /// the root server starts this program again too.
    pub numbers: CSlot,
}

type Objects<'a, K> = store::Client<Session<'a, K>>;
type Numbers<'a, K> = sequence::Client<Session<'a, K>>;

/// The storage server (module docs).
pub struct Stored<'a, K: Kernel, P> {
    objects: Link<'a, K, Objects<'a, K>>,
    numbers: Link<'a, K, Numbers<'a, K>>,
    page: P,
    /// The provider's object, once it was opened.
    object: Option<ObjectId>,
    /// Its memory may hold a change that wasn't committed. It may at the start
    /// too: this process's last run may have left one.
    unsure: bool,
    /// Numbers that nobody has yet, and the authority that they are under.
    block: Option<(Uuid, Block)>,
}

/// It says nothing of what went through it.
impl<K: Kernel, P> core::fmt::Debug for Stored<'_, K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stored").finish_non_exhaustive()
    }
}

/// The object while it is open.
struct Open<'a, K: Kernel> {
    memory: CSlot,
    /// Says whether a page of it can be read.
    errors: page_error::Client<Session<'a, K>>,
}

fn unknown<'u>() -> Unknown<'u> {
    Unknown::default()
}

/// What the store's errors mean here.
fn own(e: &store::errors::Error<'_>) -> Why {
    use store::errors::Error;
    match e {
        Error::NoSuchObject(_) => Why::Gone,
        Error::WriteBackUnfinished(_) => Why::Unfinished,
        // The disk failed in the middle, or it is an error of a later minor.
        Error::MediaError(_) | Error::Unknown_ { .. } => Why::Unknown,
        // All others are refusals, and nothing was committed.
        _ => Why::Refused,
    }
}

/// The block of these numbers. None if they can't be one.
fn block(first: u64, last: u64) -> Option<Block> {
    let size = last.checked_sub(first)?.checked_add(1)?;
    let mut counter = Counter::resume(Some(first.checked_sub(1)?));
    let pending = counter.reserve(size).ok()?;
    let block = pending.recorded();
    (block.bounds() == Some((first, last))).then_some(block)
}

/// The room for a page, on the heap and cleared after its use.
fn room() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(vec![0; PAGE])
}

impl<'a, K: Kernel, P: Page> Stored<'a, K, P> {
    /// It does nothing yet.
    pub fn new(caller: &Caller<'a, K>, grants: Grants, page: P) -> Self {
        let objects = Kind {
            meta: &store::META,
            groups: None,
            client: |channel| store::Client { channel },
            channel: |client: &mut Objects<'a, K>| &mut client.channel,
        };
        let numbers = Kind {
            meta: &sequence::META,
            groups: None,
            client: |channel| sequence::Client { channel },
            channel: |client: &mut Numbers<'a, K>| &mut client.channel,
        };
        Stored {
            objects: Link::new(caller, grants.object, objects),
            numbers: Link::given(caller, grants.numbers, sequence::MINOR, numbers),
            page,
            object: None,
            unsure: true,
            block: None,
        }
    }

    // ---- The object ------------------------------------------------------

    /// Drops what may be written in the object and isn't committed.
    fn settle(&mut self, id: &ObjectId, until: Time) -> Result<(), Undone> {
        if !self.unsure {
            return Ok(());
        }
        let object = id.octets();
        self.objects.ask(until, |client, opts| {
            let unknown_ = unknown();
            let request = store::methods::revert::Request { object, unknown_ };
            let done = client.revert(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, own))
        })?;
        self.unsure = false;
        Ok(())
    }

    /// Opens an object as it was last committed.
    fn open_one(&mut self, id: &ObjectId, until: Time) -> Result<Open<'a, K>, Undone> {
        self.settle(id, until)?;
        let object = id.octets();
        let caller = self.objects.caller.clone();
        self.objects.ask(until, |client, opts| {
            let request = store::methods::open::Request {
                object,
                maximum: OBJECT as u64,
                unknown_: unknown(),
            };
            let answer = client
                .open(opts, request)
                .map_err(|e| Undone::of(&e, own))?;
            let WithCaps { reply, mut caps } = answer;
            // The capabilities are this thread's from here.
            let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
            let errors = errors.map(|cap| page_error::Client {
                channel: Session::new(&caller, cap, page_error::MINOR),
            });
            match (memory, errors) {
                (Some(memory), Some(errors)) if reply.size == OBJECT as u64 => {
                    Ok(Open { memory, errors })
                }
                (memory, _) => {
                    if let Some(memory) = memory {
                        caller.space.discard(&caller.kernel, memory);
                    }
                    Err(Undone::UNUSABLE)
                }
            }
        })
    }

    /// Opens the provider's object, which is under the node's authority. **A
    /// node that gave up its last identity still has the object under that:**
    /// nobody makes a second one.
    fn open(&mut self, status: Option<Status>, until: Time) -> Result<Open<'a, K>, Undone> {
        let ids = match (self.object, status) {
            (Some(id), _) => [Some(id), None],
            (None, Some(status)) => {
                let of = |authority| well_known::provider_state(authority);
                [of(status.node), status.former.and_then(of)]
            }
            (None, None) => [None, None],
        };
        let mut last = Undone {
            why: Why::Refused,
            over: false,
        };
        for id in ids.into_iter().flatten() {
            match self.open_one(&id, until) {
                Ok(open) => {
                    self.object = Some(id);
                    return Ok(open);
                }
                Err(e) if e.why == Why::Gone => last = e,
                Err(e) => return Err(e),
            }
        }
        self.object = None;
        Err(last)
    }

    /// Whether it still has to hear who the node is.
    pub fn needs_node(&self) -> bool {
        self.object.is_none()
    }

    fn give_up(&self, open: Open<'a, K>) {
        let caller = &self.objects.caller;
        caller.space.discard(&caller.kernel, open.memory);
        // The session is closed with its drop.
    }

    /// How many counts are left until then.
    fn left(&self, until: Time) -> Result<u64, NoAnswer> {
        let caller = &self.objects.caller;
        let left = count(caller, until).saturating_sub(caller.kernel.now());
        // With no time left an access would fault.
        (left > 0).then_some(left).ok_or(NoAnswer)
    }

    /// Copies a page out of the object, after asking whether it can be read.
    fn load(
        &mut self,
        open: &mut Open<'a, K>,
        page: usize,
        to: &mut [u8],
        until: Time,
    ) -> Result<(), NoAnswer> {
        let to = to.first_chunk_mut::<PAGE>().ok_or(NoAnswer)?;
        let caller = &self.objects.caller;
        let by = count(caller, until);
        self.left(until)?;
        {
            let _apart = caller.kernel.serve(None);
            let opts = CallOptions::new(Until::At(by).deadline());
            let offset = (page * PAGE) as u64;
            let unknown_ = unknown();
            let request = page_error::methods::page_error::Request { offset, unknown_ };
            let answer = open.errors.page_error(&opts, request);
            answer.map(drop).map_err(|_| NoAnswer)?;
        }
        let left = self.left(until)?;
        let loaded = self.page.load(open.memory, page as u64, left, to);
        loaded.then_some(()).ok_or(NoAnswer)
    }

    /// The octets of `count` slots from `first` on, as they were last
    /// committed.
    pub fn read(
        &mut self,
        status: Option<Status>,
        first: usize,
        count: usize,
        until: Time,
    ) -> Result<Zeroizing<Vec<u8>>, NoAnswer> {
        let end = first.checked_add(count).filter(|end| *end <= SLOTS);
        let end = end.ok_or(NoAnswer)?;
        let mut out = Zeroizing::new(Vec::with_capacity(count * SLOT));
        if count == 0 {
            return Ok(out);
        }
        let mut open = self.open(status, until).map_err(|_| NoAnswer)?;
        let mut page = room();
        let mut read = Ok(());
        for n in first / IN_ONE..end.div_ceil(IN_ONE) {
            read = self.load(&mut open, n, &mut page, until);
            if read.is_err() {
                break;
            }
            let from = first.max(n * IN_ONE) - n * IN_ONE;
            let to = end.min((n + 1) * IN_ONE) - n * IN_ONE;
            out.extend_from_slice(page.get(from * SLOT..to * SLOT).unwrap_or_default());
        }
        self.give_up(open);
        read.map(|()| out)
    }

    /// Stores these slots in one change. **`Ok` says that they are on the
    /// disk.** After anything else nobody knows, and the next use of the object
    /// begins with what was last committed.
    pub fn commit(
        &mut self,
        status: Option<Status>,
        slots: &[Write],
        until: Time,
    ) -> Result<(), NoAnswer> {
        if slots
            .iter()
            .any(|write| write.slot >= SLOTS || write.octets.len() != SLOT)
        {
            return Err(NoAnswer);
        }
        let mut pages: Vec<usize> = slots.iter().map(|write| write.slot / IN_ONE).collect();
        pages.sort_unstable();
        pages.dedup();
        if pages.is_empty() {
            return Ok(());
        }
        let mut open = self.open(status, until).map_err(|_| NoAnswer)?;
        self.unsure = true;
        let written = pages
            .iter()
            .try_for_each(|n| self.write_page(&mut open, *n, slots, until));
        self.give_up(open);
        written?;
        let done = self.commit_object(until);
        // No message has a row. It is cleared all the same, so that nobody has
        // to know that.
        self.objects.clear();
        done.map_err(|_| NoAnswer)?;
        self.unsure = false;
        Ok(())
    }

    /// Writes a page's slots over what it has. The page is read before.
    fn write_page(
        &mut self,
        open: &mut Open<'a, K>,
        n: usize,
        slots: &[Write],
        until: Time,
    ) -> Result<(), NoAnswer> {
        let mut page = room();
        self.load(open, n, &mut page, until)?;
        for write in slots.iter().filter(|write| write.slot / IN_ONE == n) {
            let at = write.slot % IN_ONE * SLOT;
            let to = page.get_mut(at..at + SLOT).ok_or(NoAnswer)?;
            to.copy_from_slice(&write.octets);
        }
        let left = self.left(until)?;
        let page = page.first_chunk::<PAGE>().ok_or(NoAnswer)?;
        let saved = self.page.save(open.memory, n as u64, left, page);
        saved.then_some(()).ok_or(NoAnswer)
    }

    fn commit_object(&mut self, until: Time) -> Result<(), Undone> {
        let objects: [Id; 1] = [self.object.ok_or(Undone::UNUSABLE)?.octets()];
        let mut tries = 0;
        loop {
            tries += 1;
            // The runtime may send it again by itself: the same slots are
            // committed, on the same session.
            let done = self.objects.call(until, |client, opts| {
                let request = store::methods::commit::Request {
                    objects: Seq::Slice(&objects),
                    unknown_: unknown(),
                };
                let done = client.commit(opts, request).map(drop);
                done.map_err(|e| Undone::of(&e, own))
            });
            match done {
                Err(e) if e.why == Why::Unfinished && !e.over && tries < TRIES => {}
                done => return done,
            }
        }
    }

    // ---- Numbers ---------------------------------------------------------

    /// A number under this authority that nobody ever got. **It is stored
    /// before it is given.**
    pub fn number(&mut self, node: Uuid, until: Time) -> Result<u64, NoAnswer> {
        if let Some((of, block)) = &mut self.block
            && *of == node
            && let Some(number) = block.issue()
        {
            return Ok(number);
        }
        // Those of an answer that got lost are never used.
        let taken = self.numbers.call(until, |client, opts| {
            let request = sequence::methods::reserve::Request {
                authority: node.octets(),
                count: NUMBERS,
                unknown_: unknown(),
            };
            let reply = client.reserve(opts, request);
            let reply = reply.map_err(|e| Undone::of(&e, |_| Why::Refused))?;
            block(reply.first, reply.last).ok_or(Undone::UNUSABLE)
        });
        let mut block = taken.map_err(|_| NoAnswer)?;
        let number = block.issue().ok_or(NoAnswer);
        self.block = Some((node, block));
        number
    }
}
