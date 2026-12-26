// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service: `aspis.authz` for the changes that are the
//! ceremony's alone, and `aspis.tree` to read back what the realm has.
//!
//! **The first tree goes in one message of up to 128 KiB.** A session has room
//! for its longest request in itself, so the session that sends it is another
//! one, with a frame of its own ([`Tree::wide`]).

use alloc::vec::Vec;

use aspis_ceremony::{
    genesis::{FileKind, Genesis},
    world::{self, AuthzStatus, Newest, NoAnswer, Part, ReadError, SetError, Time},
};
use aspis_driver::Process;
use aspis_interfaces::aspis::{
    authz::v1::{self as authz, errors::Error, methods, types},
    tree::v1::{self as tree, errors::Error as Unread, methods as reading},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::{Buffer, Long, Rt, Session};
use aspis_tree::Path;
use idl_rt::{
    channel::{CallOptions, WithCaps},
    view::{Array, Bytes, Seq},
};

use super::{Changes, Node, PAGE, long, memory, u};
use crate::link::{Kind, Link, Undone};

/// The grant, whose role is the ceremony's.
const AUTHZ: &str = "authz";

/// The longest request: the first tree with its files.
const FOUND: usize = 131_072;

type Client<'p> = authz::Client<Session<'p, Rt>>;
type Wide<'p> = authz::Client<Session<'p, Rt, FOUND>>;
type Reader<'p> = tree::Client<Session<'p, Rt>>;

pub struct Tree<'p> {
    authz: Link<'p, Client<'p>>,
    /// The grant again, and what a long request needs, while no session has it.
    grant: CSlot,
    room: Option<Long<'p, Rt>>,
    tree: Link<'p, Reader<'p>>,
    changes: Changes,
}

impl<'p> Tree<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let small = Kind {
            meta: &authz::META,
            groups: None,
            client: |channel| authz::Client { channel },
            channel: |client: &mut Client<'p>| &mut client.channel,
        };
        let reads = Kind {
            meta: &tree::META,
            groups: None,
            client: |channel| tree::Client { channel },
            channel: |client: &mut Reader<'p>| &mut client.channel,
        };
        let (at, window) = memory(p, (FOUND as u64).div_ceil(PAGE));
        let out = match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
            Ok(out) => out,
            Err(e) => panic!("no buffer: {e:?}"),
        };
        let room = Long {
            out: Some(out),
            ..long(p)
        };
        let (small_room, read_room) = (long(p), long(p));
        let grant = p.named(AUTHZ);
        Tree {
            authz: Link::new(p.caller, grant, small, Some(small_room)),
            grant,
            room: Some(room),
            tree: Link::new(p.caller, grant, reads, Some(read_room)),
            changes: Changes::default(),
        }
    }

    pub fn changes(&mut self) -> &mut Changes {
        &mut self.changes
    }

    fn watch(&mut self, until: Time) {
        if self.changes.is_there() {
            return;
        }
        let points = self.authz.ask(until, |client, opts| {
            let req = methods::wait_points::Request { unknown_: u() };
            let WithCaps { reply, mut caps } = client
                .wait_points(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            Ok(caps.take(reply.changed))
        });
        if let Ok(changed) = points {
            self.changes.set(&self.authz.caller, changed);
        }
    }

    /// Makes one call with a long request. **Its session is made for this call
    /// alone,** since it is large, and goes with this frame.
    #[inline(never)]
    fn wide(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut Wide<'p>, &CallOptions) -> Result<u64, Undone<SetError>>,
    ) -> Result<u64, SetError> {
        let kind = Kind {
            meta: &authz::META,
            groups: None,
            client: |channel| authz::Client { channel },
            channel: |client: &mut Wide<'p>| &mut client.channel,
        };
        let mut link = Link::new(&self.authz.caller, self.grant, kind, self.room.take());
        let done = link.call(until, once);
        self.room = link.into_long();
        done.map_err(undone)
    }

    /// Hands the realm in.
    fn found(
        &mut self,
        realm: &ObjectId,
        genesis: &Genesis,
        actor: &ObjectId,
        until: Time,
    ) -> Result<u64, SetError> {
        let paths: Vec<_> = genesis.changes.iter().map(|c| c.path.octets()).collect();
        let changes = genesis.changes.iter().zip(&paths).map(|(put, path)| {
            types::Change::Put(types::Put {
                path: Array(Seq::Slice(path)),
                length: put.length,
                was: None,
            })
        });
        let changes: Vec<_> = changes.collect();
        let files = genesis.files.iter().map(|file| types::File {
            kind: types::u1::FileKind(file.kind.0),
            length: file.length,
        });
        let files: Vec<_> = files.collect();
        self.wide(until, |client, opts| {
            let req = methods::found::Request {
                realm: realm.octets(),
                changes: Seq::from(&changes[..]),
                records: Bytes::from(&genesis.records[..]),
                files: Seq::from(&files[..]),
                octets: Bytes::from(&genesis.octets[..]),
                actor: Some(actor.octets()),
                unknown_: u(),
            };
            let done = client.found(opts, req);
            done.map(|r| r.epoch).map_err(|e| Undone::of(&e, refused))
        })
    }

    fn set_crl(&mut self, crl: &[u8], until: Time) -> Result<u64, SetError> {
        self.wide(until, |client, opts| {
            let req = methods::set_crl::Request {
                crl: Bytes::Borrowed(crl),
                unknown_: u(),
            };
            let done = client.set_crl(opts, req);
            done.map(|r| r.epoch).map_err(|e| Undone::of(&e, refused))
        })
    }
}

/// What a refused change means. The rest is what the ceremony's calls can't
/// have.
fn refused(e: &Error<'_>) -> Option<SetError> {
    Some(match e {
        Error::Invalid(why) => SetError::Invalid {
            why: why.why,
            index: why.index,
        },
        Error::NoSpace(_) => SetError::NoSpace,
        Error::Spread(_) => SetError::Spread,
        Error::LogFull(_) => SetError::LogFull,
        Error::Sealed(_) => SetError::Sealed,
        Error::NoState(_) => SetError::NoState,
        Error::NotNow(why) => SetError::NotNow(why.waits_for),
        Error::Unsigned(at) => SetError::Unsigned(at.epoch),
        Error::Unfinished(_) => SetError::Unfinished,
        _ => SetError::Other,
    })
}

fn undone(e: Undone<SetError>) -> SetError {
    e.said.unwrap_or(SetError::NoAnswer)
}

fn unread(e: &Unread<'_>) -> Option<ReadError> {
    Some(match e {
        Unread::NotNow(_) => ReadError::NotNow,
        Unread::Moved(to) => ReadError::Moved(to.epoch),
        Unread::NoRecord(_) | Unread::NoFile(_) => ReadError::NotThere,
        _ => ReadError::Other,
    })
}

fn lost(e: Undone<ReadError>) -> ReadError {
    e.said.unwrap_or(ReadError::NoAnswer)
}

impl world::Authz for Node<'_> {
    fn authz_status(&mut self, until: Time) -> Result<AuthzStatus, NoAnswer> {
        self.authz.watch(until);
        let status = self.authz.authz.ask(until, |client, opts| {
            let req = methods::status::Request { unknown_: u() };
            let s = client
                .status(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            Ok(AuthzStatus {
                phase: s.phase,
                realm: s.realm.map(ObjectId::from_octets),
                epoch: s.epoch,
                signed_epoch: s.signed_epoch,
                crl_number: s.crl_number,
            })
        });
        status.map_err(|_| NoAnswer)
    }

    fn settle(&mut self, node: &Uuid, was: Option<&Uuid>, until: Time) -> Result<(), SetError> {
        let done = self.authz.authz.call(until, |client, opts| {
            let req = methods::settle::Request {
                node: node.octets(),
                was: was.map(Uuid::octets),
                unknown_: u(),
            };
            let done = client.settle(opts, req).map(drop);
            done.map_err(|e| Undone::of(&e, refused))
        });
        done.map_err(undone)
    }

    fn found(
        &mut self,
        realm: &ObjectId,
        genesis: &Genesis,
        actor: &ObjectId,
        until: Time,
    ) -> Result<u64, SetError> {
        self.authz.found(realm, genesis, actor, until)
    }

    fn set_crl(&mut self, crl: &[u8], until: Time) -> Result<u64, SetError> {
        self.authz.set_crl(crl, until)
    }

    fn newest(&mut self, until: Time) -> Result<Newest, ReadError> {
        let newest = self.authz.tree.ask(until, |client, opts| {
            let n = client
                .newest(opts, reading::newest::Request { unknown_: u() })
                .map_err(|e| Undone::of(&e, unread))?;
            Ok(Newest {
                root: n.root.as_ref().map(|root| root.to_vec()),
                current: n.current,
                crl_number: n.crl_number,
            })
        });
        newest.map_err(lost)
    }

    fn items(
        &mut self,
        epoch: u64,
        under: &[u8],
        after: Option<&Path>,
        until: Time,
    ) -> Result<(Vec<u8>, bool), ReadError> {
        let after = after.map(Path::octets);
        let items = self.authz.tree.ask(until, |client, opts| {
            let req = reading::list::Request {
                epoch,
                under: Bytes::Borrowed(under),
                after: after.as_ref().map(|path| Array(Seq::Slice(path))),
                unknown_: u(),
            };
            let listed = client.list(opts, req).map_err(|e| Undone::of(&e, unread))?;
            Ok((listed.items.to_vec(), listed.more))
        });
        items.map_err(lost)
    }

    fn record(
        &mut self,
        epoch: u64,
        path: &Path,
        from: u32,
        until: Time,
    ) -> Result<Part, ReadError> {
        let path = path.octets();
        let part = self.authz.tree.ask(until, |client, opts| {
            let req = reading::record::Request {
                epoch,
                path: Array(Seq::Slice(&path)),
                from,
                unknown_: u(),
            };
            let r = client
                .record(opts, req)
                .map_err(|e| Undone::of(&e, unread))?;
            Ok(Part {
                part: r.part.to_vec(),
                length: r.length,
            })
        });
        part.map_err(lost)
    }

    fn file(&mut self, kind: FileKind, from: u32, until: Time) -> Result<Part, ReadError> {
        let part = self.authz.tree.ask(until, |client, opts| {
            let req = reading::file::Request {
                which: tree::types::FileKind(kind.0),
                from,
                unknown_: u(),
            };
            let r = client.file(opts, req).map_err(|e| Undone::of(&e, unread))?;
            Ok(Part {
                part: r.part.to_vec(),
                length: r.length,
            })
        });
        part.map_err(lost)
    }
}
