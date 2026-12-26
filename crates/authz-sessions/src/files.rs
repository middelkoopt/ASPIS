// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server, as the service uses it: its files, each a stored
//! object that is mapped whole, and the numbers for their IDs.
//!
//! **Nothing is ever committed on another session than the one it was
//! changed on.** A new run of the storage server knows nothing of what the
//! last one was told. It would commit nothing, and say that it is done, while
//! the pages of the last one's memory might still take writes. So only
//! [`revert`](aspis_authz::world::Files::revert) makes a session, and it
//! forgets every window of the one before.
//!
//! **A revert goes through every object that the service has,** as the storage
//! server lists them, and not only through the open ones: a run that crashed
//! may have left changes in any of them, or whole new objects. The storage
//! server reverts one object a call and closes it. So this can take more
//! than one turn. It goes on where it was, and only at its end are the files
//! that were open mapped again.
//!
//! **A page that the disk can't read ends the program,** as one that never
//! comes does. A question before each access would cost a call for each page.
//! The root server's log says why.

use alloc::{collections::BTreeSet, vec::Vec};

use aspis_authz::{
    limits::PAGE_LIMIT,
    world::{File, StoreError, Time},
};
use aspis_interfaces::aspis::{
    page_error::v1 as page_error,
    sequence::v1 as sequence,
    store::v1::{self as store, errors::Error, methods},
};
use aspis_object_id::{Block, Class, Counter, ObjectId, Random, Uuid, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    view::{Seq, Unknown},
    wire::Id,
};

use crate::{
    link::{Kind, Link, Undone, Why, now},
    maps::{Maps, longest, places},
};

/// How many numbers for new IDs are taken at once. What a run leaves of them
/// is lost, and a set needs one at the most.
pub const NUMBERS: u32 = 16;

/// How often a change is tried that couldn't all be written back. Each try
/// has less to do, and takes seconds.
const TRIES: u32 = 8;

/// What the program has of the storage server. All of it stays the program's.
#[derive(Clone, Copy, Debug)]
pub struct Grants {
    /// The bind grant for `aspis.store`.
    pub objects: CSlot,
    /// The session of `aspis.sequence` that the storage server offers. It
    /// can't be bound again, so once it is over there are no more numbers, and
    /// the root server starts this program again too.
    pub numbers: CSlot,
}

type Objects<'a, K> = store::Client<Session<'a, K>>;
type Numbers<'a, K> = sequence::Client<Session<'a, K>>;

/// What is mapped of a file.
struct Open<W> {
    window: W,
    place: usize,
    memory: CSlot,
}

/// A file that the service has open.
struct Entry<W> {
    file: File,
    id: ObjectId,
    size: u64,
    /// None once it is deleted, and while a revert is under way.
    open: Option<Open<W>>,
}

/// An object that was opened: its size, and what is mapped of it.
type Opened<W> = (u64, Open<W>);

/// A revert that is under way.
#[derive(Default)]
struct Going {
    /// The search for the service's objects has begun, and is over.
    begun: bool,
    done: bool,
    /// A part of the list can't be read.
    missing: bool,
    /// What was found, and what of it is still to be reverted.
    seen: BTreeSet<ObjectId>,
    left: Vec<ObjectId>,
}

/// The storage server (module docs).
pub struct Stored<'a, K: Kernel, M: Maps> {
    objects: Link<'a, K, Objects<'a, K>>,
    numbers: Link<'a, K, Numbers<'a, K>>,
    maps: M,
    /// The node's authority, once the key service has said it, and numbers
    /// under it that nobody has yet.
    node: Option<Uuid>,
    block: Option<Block>,
    files: Vec<Entry<M::Window>>,
    /// Something may have changed since the last commit, or the last revert
    /// that was done. A revert that is under way changes nothing.
    touched: bool,
    going: Option<Going>,
    /// What the last revert went through, if the list of objects is damaged.
    /// An object that isn't in it is reverted before it is opened.
    listed: Option<BTreeSet<ObjectId>>,
}

impl<K: Kernel, M: Maps> core::fmt::Debug for Stored<'_, K, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stored").finish_non_exhaustive()
    }
}

fn unknown<'u>() -> Unknown<'u> {
    Unknown::default()
}

/// What the object store's errors mean.
fn object_error(e: &Error<'_>) -> Why {
    match e {
        Error::NoSuchObject(_) => Why::Gone,
        Error::TooLarge(_) | Error::NoSpace(_) => Why::Full,
        Error::WriteBackUnfinished(_) => Why::Unfinished,
        // All of them are refusals, and nothing was committed.
        Error::ObjectExists(_)
        | Error::InvalidObject(_)
        | Error::OverMaximum(_)
        | Error::InvalidSet(_)
        | Error::NoSuchAttribute(_)
        | Error::InvalidAttribute(_)
        | Error::VolumeOffline(_)
        | Error::TooManyOpen(_)
        | Error::ObjectIsOpen(_)
        | Error::DamagedPage(_)
        | Error::PastEnd(_) => Why::Refused,
        // `media_error`: the disk failed in the middle. Or it is an error of
        // a later minor.
        _ => Why::Unknown,
    }
}

/// What the service hears.
fn told(undone: Undone) -> StoreError {
    match undone.why {
        Why::Refused | Why::Gone | Why::Unfinished => StoreError::Refused,
        Why::Full => StoreError::Full,
        Why::Unknown => StoreError::Unknown,
    }
}

/// The block of these numbers. None if they can't be one.
fn block(first: u64, last: u64) -> Option<Block> {
    let size = last.checked_sub(first)?.checked_add(1)?;
    let mut counter = Counter::resume(Some(first.checked_sub(1)?));
    let pending = counter.reserve(size).ok()?;
    ((pending.first(), pending.last()) == (first, last)).then(|| pending.recorded())
}

impl<'a, K: Kernel, M: Maps> Stored<'a, K, M> {
    /// It does nothing yet.
    pub fn new(caller: &Caller<'a, K>, grants: Grants, maps: M) -> Self {
        let objects = Kind {
            meta: &store::META,
            groups: None,
            client: |mut channel: Session<'a, K>| {
                // `change` tries again itself, and minds the time. The runtime
                // would send a last time that can't be answered any more, and
                // so make a refusal an unknown outcome.
                channel.set_auto_retries(0);
                store::Client { channel }
            },
            channel: |client: &mut Objects<'a, K>| &mut client.channel,
        };
        let numbers = Kind {
            meta: &sequence::META,
            groups: None,
            client: |channel| sequence::Client { channel },
            channel: |client: &mut Numbers<'a, K>| &mut client.channel,
        };
        Stored {
            objects: Link::new(caller, grants.objects, objects),
            numbers: Link::given(caller, grants.numbers, sequence::MINOR, numbers),
            maps,
            node: None,
            block: None,
            files: Vec::new(),
            touched: true,
            going: None,
            listed: None,
        }
    }

    /// The node has this authority, which new IDs are under.
    pub fn set_node(&mut self, node: Uuid) {
        if self.node != Some(node) {
            self.node = Some(node);
            self.block = None;
        }
    }

    /// A call on the session that is there. A change that couldn't all be
    /// written back is tried again, as long as there is as much time left as
    /// the last try took.
    fn change<T>(
        &mut self,
        until: Time,
        mut once: impl FnMut(&mut Objects<'a, K>, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, Undone> {
        let mut left = TRIES;
        loop {
            left -= 1;
            let began = now(&self.objects.caller);
            let done = self.objects.call(until, &mut once);
            if !matches!(&done, Err(undone) if undone.why == Why::Unfinished) {
                return done;
            }
            let after = now(&self.objects.caller);
            if left == 0 || until.since(after) <= after.since(began) {
                return done;
            }
        }
    }

    /// Whether a session is there that nothing is unsure on. If the last one
    /// is over and nothing was changed on it, a revert makes a new one, and
    /// maps the files anew. **If that isn't done yet, no file may be mapped,**
    /// and so the service hears that nobody knows. It goes on here or in
    /// [`revert`](aspis_authz::world::Files::revert).
    fn ready(&mut self, until: Time) -> Result<(), StoreError> {
        if self.objects.is_bound() && self.going.is_none() {
            return Ok(());
        }
        if self.touched {
            return Err(StoreError::Refused);
        }
        self.revert_all(until).map_err(|_| StoreError::Unknown)
    }

    fn place_of(&self, file: File) -> Option<usize> {
        self.files.iter().position(|entry| entry.file == file)
    }

    fn window(&self, file: File) -> &Open<M::Window> {
        let entry = self.files.iter().find(|entry| entry.file == file);
        match entry.and_then(|entry| entry.open.as_ref()) {
            Some(open) => open,
            // As a page that never comes: the program ends, and the next run
            // begins with what was committed.
            None => panic!("a file that isn't mapped"),
        }
    }

    /// Unmaps a file, and gives its memory back.
    fn release(&mut self, open: Open<M::Window>) {
        self.maps.unmap(open.place, open.window);
        let caller = &self.objects.caller;
        caller.space.discard(&caller.kernel, open.memory);
    }

    /// Takes a file out of those that are open.
    fn drop_entry(&mut self, file: File) {
        if let Some(at) = self.place_of(file) {
            let entry = self.files.swap_remove(at);
            if let Some(open) = entry.open {
                self.release(open);
            }
        }
    }

    /// Maps what an answer brought.
    fn map(&mut self, file: File, memory: CSlot) -> Option<Open<M::Window>> {
        let caller = &self.objects.caller;
        let fetch = caller.timing.counts(PAGE_LIMIT);
        let taken = |place| {
            let mut open = self.files.iter().filter_map(|entry| entry.open.as_ref());
            open.any(|open| open.place == place)
        };
        let free = places(file).filter(|place| !taken(*place));
        let mapped = free
            .into_iter()
            .find_map(|place| Some((place, self.maps.map(place, memory, fetch)?)));
        match mapped {
            Some((place, window)) => Some(Open {
                window,
                place,
                memory,
            }),
            None => {
                caller.space.discard(&caller.kernel, memory);
                None
            }
        }
    }

    /// The memory object of an answer. The session that says why a page can't
    /// be read is closed: nobody asks (module docs).
    fn memory(
        caller: &Caller<'a, K>,
        memory: Option<CSlot>,
        errors: Option<CSlot>,
    ) -> Result<CSlot, Undone> {
        if let Some(cap) = errors {
            drop(Session::<K>::new(caller, cap, page_error::MINOR));
        }
        memory.ok_or(Undone::UNUSABLE)
    }

    /// Opens an object and maps it. None if there is no such object.
    fn open_object(
        &mut self,
        file: File,
        id: &ObjectId,
        until: Time,
    ) -> Result<Option<Opened<M::Window>>, Undone> {
        let caller = self.objects.caller.clone();
        let object = id.octets();
        let maximum = longest(file);
        let opened = self.objects.call(until, |client, opts| {
            let request = methods::open::Request {
                object,
                maximum,
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } = client
                .open(opts, request)
                .map_err(|e| Undone::of(&e, object_error))?;
            let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
            Ok((Self::memory(&caller, memory, errors)?, reply.size))
        });
        let (memory, size) = match opened {
            Ok(opened) => opened,
            Err(Undone { why: Why::Gone, .. }) => return Ok(None),
            Err(undone) => return Err(undone),
        };
        let open = self.map(file, memory).ok_or(Undone {
            why: Why::Refused,
            over: false,
        })?;
        Ok(Some((size, open)))
    }

    /// Drops an object's changes. One that isn't there has none.
    fn revert_one(&mut self, id: &ObjectId, until: Time) -> Result<(), Undone> {
        let object = id.octets();
        let done = self.objects.call(until, |client, opts| {
            let unknown_ = unknown();
            let request = methods::revert::Request { object, unknown_ };
            let done = client.revert(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        });
        match done {
            Err(Undone { why: Why::Gone, .. }) => Ok(()),
            done => done,
        }
    }

    /// Asks for more of the service's objects.
    fn search(&mut self, going: &mut Going, until: Time) -> Result<(), Undone> {
        let from_start = !going.begun;
        // An answer that is lost for good took the place of the search with
        // it, so the search then begins anew.
        going.begun = false;
        let (found, done, missing) = self.objects.call(until, |client, opts| {
            let request = methods::objects::Request {
                from_start,
                unknown_: unknown(),
            };
            let reply = client
                .objects(opts, request)
                .map_err(|e| Undone::of(&e, object_error))?;
            let found: Vec<Id> = reply.objects.iter().collect();
            Ok((found, reply.done, reply.missing))
        })?;
        going.begun = true;
        going.done = done;
        going.missing |= missing;
        for id in found.into_iter().map(ObjectId::from_octets) {
            if going.seen.insert(id) {
                going.left.push(id);
            }
        }
        Ok(())
    }

    fn revert_all(&mut self, until: Time) -> Result<(), StoreError> {
        // Without a session, what an earlier turn did of it was told to
        // another run of the server.
        let going = self.going.take().filter(|_| self.objects.is_bound());
        let mut going = match going {
            Some(going) => going,
            None => {
                let open: Vec<_> = self
                    .files
                    .iter_mut()
                    .filter_map(|e| e.open.take())
                    .collect();
                for open in open {
                    self.release(open);
                }
                Going::default()
            }
        };
        let done = self.go_on(&mut going, until);
        match done {
            Ok(()) => {
                self.touched = false;
                self.listed = going.missing.then_some(going.seen);
            }
            Err(_) => self.going = Some(going),
        }
        done.map_err(told)
    }

    fn go_on(&mut self, going: &mut Going, until: Time) -> Result<(), Undone> {
        self.objects.bind(until)?;
        while !going.done {
            self.search(going, until)?;
        }
        // The open ones, if the list left them out.
        for entry in &self.files {
            if going.seen.insert(entry.id) {
                going.left.push(entry.id);
            }
        }
        while let Some(id) = going.left.last().copied() {
            self.revert_one(&id, until)?;
            going.left.pop();
        }
        let closed = |entry: &Entry<M::Window>| entry.open.is_none();
        while let Some(at) = self.files.iter().position(closed) {
            let Some(entry) = self.files.get(at) else {
                break;
            };
            let (file, id) = (entry.file, entry.id);
            match (self.open_object(file, &id, until)?, self.files.get_mut(at)) {
                (Some((size, open)), Some(entry)) => {
                    entry.size = size;
                    entry.open = Some(open);
                }
                _ => {
                    self.files.swap_remove(at);
                }
            }
        }
        Ok(())
    }

    /// The ID of a new file.
    fn new_id(&mut self, file: File, random: [u8; 5], until: Time) -> Result<ObjectId, StoreError> {
        let node = self.node.ok_or(StoreError::Refused)?;
        if file == File::State {
            return well_known::authz_state(node).ok_or(StoreError::Refused);
        }
        let number = match self.block.as_mut().and_then(Block::issue) {
            Some(number) => number,
            None => {
                let mut block = self.reserve(node, until).map_err(told)?;
                let number = block.issue().ok_or(StoreError::Unknown)?;
                self.block = Some(block);
                number
            }
        };
        let version = ObjectId::VERSION_1;
        let random = Random::from_octets(random);
        let id = ObjectId::from_parts(node, number, version, Class::GENERAL, random);
        Ok(id)
    }

    /// Takes numbers. Those of an answer that got lost are never used.
    fn reserve(&mut self, node: Uuid, until: Time) -> Result<Block, Undone> {
        self.numbers.ask(until, |client, opts| {
            let request = sequence::methods::reserve::Request {
                authority: node.octets(),
                count: NUMBERS,
                unknown_: unknown(),
            };
            let reply = client.reserve(opts, request).map_err(|e| {
                // The numbers of an authority don't come to an end, and any
                // other error says that there are none now.
                Undone::of(&e, |_| Why::Refused)
            })?;
            block(reply.first, reply.last).ok_or(Undone::UNUSABLE)
        })
    }
}

impl<K: Kernel, M: Maps> aspis_authz::world::Files for Stored<'_, K, M> {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.revert_all(until)
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.ready(until)?;
        if let Some(at) = self.place_of(file)
            && let Some(entry) = self.files.get(at)
        {
            if entry.id == *id && entry.open.is_some() {
                return Ok(Some(entry.size));
            }
            self.close(file, until)?;
        }
        if self.listed.as_ref().is_some_and(|seen| !seen.contains(id)) {
            self.revert_one(id, until).map_err(told)?;
            if let Some(seen) = &mut self.listed {
                seen.insert(*id);
            }
        }
        let opened = self.open_object(file, id, until).map_err(told)?;
        Ok(opened.map(|(size, open)| {
            self.files.push(Entry {
                file,
                id: *id,
                size,
                open: Some(open),
            });
            size
        }))
    }

    /// The object is closed at the storage server first. If that is refused,
    /// the file stays open. **If nobody knows, the memory may be gone,** and so
    /// nothing stays mapped.
    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.ready(until)?;
        let Some(id) = self.place_of(file).and_then(|at| self.files.get(at)) else {
            return Ok(());
        };
        let object = id.id.octets();
        let done = self.change(until, |client, opts| {
            let unknown_ = unknown();
            let request = methods::close::Request { object, unknown_ };
            let done = client.close(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        });
        match done {
            Ok(()) | Err(Undone { why: Why::Gone, .. }) => {
                self.drop_entry(file);
                Ok(())
            }
            Err(undone) => {
                if undone.why == Why::Unknown {
                    self.drop_entry(file);
                }
                Err(told(undone))
            }
        }
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        self.ready(until)?;
        if self.place_of(file).is_some() {
            return Err(StoreError::Refused);
        }
        let id = self.new_id(file, random, until)?;
        self.touched = true;
        let caller = self.objects.caller.clone();
        let object = id.octets();
        let memory = self.change(until, |client, opts| {
            let request = methods::create::Request {
                object,
                size,
                maximum: longest(file),
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } = client
                .create(opts, request)
                .map_err(|e| Undone::of(&e, object_error))?;
            let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
            Self::memory(&caller, memory, errors)
        });
        let memory = memory.map_err(told)?;
        // The object is there now, so nobody can say that nothing changed.
        let open = self.map(file, memory).ok_or(StoreError::Unknown)?;
        if let Some(seen) = &mut self.listed {
            seen.insert(id);
        }
        self.files.push(Entry {
            file,
            id,
            size,
            open: Some(open),
        });
        Ok(id)
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.ready(until)?;
        let at = self.place_of(file).ok_or(StoreError::Refused)?;
        let id = self.files.get(at).ok_or(StoreError::Refused)?.id;
        self.touched = true;
        let object = id.octets();
        let done = self.change(until, |client, opts| {
            let unknown_ = unknown();
            let request = methods::delete::Request { object, unknown_ };
            let done = client.delete(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        });
        done.map_err(told)?;
        // Its entry stays until the commit that names it.
        if let Some(open) = self.files.get_mut(at).and_then(|entry| entry.open.take()) {
            self.release(open);
        }
        Ok(())
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.ready(until)?;
        let at = self.place_of(file).ok_or(StoreError::Refused)?;
        let object = self.files.get(at).ok_or(StoreError::Refused)?.id.octets();
        self.touched = true;
        let done = self.change(until, |client, opts| {
            let request = methods::resize::Request {
                object,
                size,
                unknown_: unknown(),
            };
            let done = client.resize(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        });
        done.map_err(told)?;
        if let Some(entry) = self.files.get_mut(at) {
            entry.size = size;
        }
        Ok(())
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        let there = self.maps.read(&self.window(file).window, at, out);
        assert!(there, "a page that isn't there");
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.touched = true;
        let there = self.maps.write(&self.window(file).window, at, octets);
        assert!(there, "a page that isn't there");
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        if self.going.is_some() {
            return Err(StoreError::Refused);
        }
        let mut objects: Vec<Id> = Vec::with_capacity(files.len());
        for file in files {
            let entry = self.files.iter().find(|entry| entry.file == *file);
            let id = entry.ok_or(StoreError::Refused)?.id.octets();
            if !objects.contains(&id) {
                objects.push(id);
            }
        }
        let done = self.change(until, |client, opts| {
            let request = methods::commit::Request {
                objects: Seq::Slice(&objects),
                unknown_: unknown(),
            };
            let done = client.commit(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        });
        done.map_err(told)?;
        self.touched = false;
        let named = |entry: &Entry<M::Window>| objects.contains(&entry.id.octets());
        self.files
            .retain(|entry| entry.open.is_some() || !named(entry));
        Ok(())
    }
}

/// The memory of what is open goes back. The storage server keeps the objects
/// open until its next revert, which every run of the service begins with.
impl<K: Kernel, M: Maps> Drop for Stored<'_, K, M> {
    fn drop(&mut self) {
        let open: Vec<_> = self
            .files
            .iter_mut()
            .filter_map(|e| e.open.take())
            .collect();
        for open in open {
            self.release(open);
        }
    }
}
