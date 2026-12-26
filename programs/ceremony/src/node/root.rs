// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service, for the realm's root key: one session of
//! `aspis.keys.root`, whose end erases the key.
//!
//! **Each message that had the recovery key in it is cleared,** also after a
//! call that failed. The key goes from there into the one buffer that clears
//! itself ([`RecoveryKey`]).

use alloc::{boxed::Box, vec::Vec};

use aspis_ceremony::{
    hand_over::RecoveryKey,
    world::{self, Digest, RootError, RootPublic, Signature, Time},
};
use aspis_crypto::Zeroizing;
use aspis_driver::Process;
use aspis_interfaces::aspis::keys::{
    root::v1::{self as root, errors::Error, methods},
    v1::types::WaitsFor,
};
use aspis_object_id::ObjectId;
use aspis_session::{Rt, Session};
use idl_rt::{
    channel::CallOptions,
    view::{Array, Bytes, Seq},
};

use super::{
    Node,
    keys::{MANAGE, boxed},
    long, octets, u,
};
use crate::link::{Kind, Link, Undone};

type Client<'p> = root::Client<Session<'p, Rt>>;

pub struct Root<'p>(Link<'p, Client<'p>>);

impl<'p> Root<'p> {
    /// Through the grant that also allows the management.
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let kind = Kind {
            meta: &root::META,
            groups: None,
            client: |channel| root::Client { channel },
            channel: |client: &mut Client<'p>| &mut client.channel,
        };
        let room = Some(long(p));
        Root(Link::new(p.caller, p.named(MANAGE), kind, room))
    }

    /// Makes a call once. The root key is the session's, so a new session has
    /// none, and says so.
    fn call<T>(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut Client<'p>, &CallOptions) -> Result<T, Undone<RootError>>,
    ) -> Result<T, RootError> {
        let done = self.0.call(until, once);
        done.map_err(|e| e.said.unwrap_or(RootError::NoAnswer))
    }

    /// The same for a message with the recovery key.
    fn secretly<T>(
        &mut self,
        until: Time,
        once: impl FnOnce(&mut Client<'p>, &CallOptions) -> Result<T, Undone<RootError>>,
    ) -> Result<T, RootError> {
        let done = self.call(until, |client, opts| {
            let done = once(client, opts);
            // Here, since a session that is over is gone after this.
            client.channel.clear_messages();
            done
        });
        self.0.clear();
        done
    }
}

fn no(e: &Error<'_>) -> Option<RootError> {
    Some(match e {
        Error::NotNow(why) => RootError::NotNow(WaitsFor(why.waits_for.0)),
        Error::Stopped(_) => RootError::Stopped,
        Error::NoSpare(_) => RootError::NoSpare,
        Error::Busy(_) => RootError::Busy,
        Error::NoRoot(_) => RootError::NoRoot,
        Error::NotSealed(_) => RootError::NotSealed,
        Error::AlreadySaved(_) => RootError::AlreadySaved,
        Error::OutOfOrder(why) => RootError::OutOfOrder { filled: why.filled },
        Error::BadFile(_) => RootError::BadFile,
        Error::Unchecked(_) => RootError::Unchecked,
        Error::UsedUp(_) => RootError::UsedUp,
        _ => return None,
    })
}

fn public(key: &[u8], emergency: &Array<'_, u8, 32>) -> Result<RootPublic, Undone<RootError>> {
    Ok(RootPublic {
        public_key: boxed(key).ok_or(Undone::UNUSABLE)?,
        emergency: octets(emergency),
    })
}

impl world::RootKey for Node<'_> {
    fn make(
        &mut self,
        realm: &ObjectId,
        generation: u32,
        until: Time,
    ) -> Result<RootPublic, RootError> {
        let realm = realm.octets();
        self.root.call(until, |client, opts| {
            let req = methods::make::Request {
                realm,
                generation,
                unknown_: u(),
            };
            let made = client.make(opts, req).map_err(|e| Undone::of(&e, no))?;
            public(&made.public_key, &made.emergency)
        })
    }

    fn fill(&mut self, offset: u16, piece: &[u8], until: Time) -> Result<(), RootError> {
        self.root.call(until, |client, opts| {
            let req = methods::fill::Request {
                offset,
                piece: Bytes::Borrowed(piece),
                unknown_: u(),
            };
            let done = client.fill(opts, req).map(drop);
            done.map_err(|e| Undone::of(&e, no))
        })
    }

    fn open(
        &mut self,
        length: u16,
        recovery: &RecoveryKey,
        until: Time,
    ) -> Result<RootPublic, RootError> {
        self.root.secretly(until, |client, opts| {
            let req = methods::open::Request {
                length,
                recovery: Array(Seq::Slice(&recovery.octets()[..])),
                unknown_: u(),
            };
            let opened = client.open(opts, req).map_err(|e| Undone::of(&e, no))?;
            public(&opened.public_key, &opened.emergency)
        })
    }

    fn sign(&mut self, digest: &Digest, until: Time) -> Result<Box<Signature>, RootError> {
        self.root.call(until, |client, opts| {
            let req = methods::sign::Request {
                digest: Array(Seq::Slice(digest)),
                unknown_: u(),
            };
            let signed = client.sign(opts, req).map_err(|e| Undone::of(&e, no))?;
            boxed(&signed.signature).ok_or(Undone::UNUSABLE)
        })
    }

    fn emergency(&mut self, until: Time) -> Result<Vec<u8>, RootError> {
        self.root.call(until, |client, opts| {
            let given = client.emergency(opts, methods::emergency::Request { unknown_: u() });
            given
                .map(|r| r.public_key.to_vec())
                .map_err(|e| Undone::of(&e, no))
        })
    }

    fn seal(&mut self, until: Time) -> Result<(), RootError> {
        self.root.call(until, |client, opts| {
            let done = client.seal(opts, methods::seal::Request { unknown_: u() });
            done.map(drop).map_err(|e| Undone::of(&e, no))
        })
    }

    fn sealed(&mut self, until: Time) -> Result<Vec<u8>, RootError> {
        self.root.call(until, |client, opts| {
            let given = client.sealed(opts, methods::sealed::Request { unknown_: u() });
            given
                .map(|r| r.file.to_vec())
                .map_err(|e| Undone::of(&e, no))
        })
    }

    fn recovery(&mut self, until: Time) -> Result<RecoveryKey, RootError> {
        self.root.secretly(until, |client, opts| {
            let given = client
                .recovery(opts, methods::recovery::Request { unknown_: u() })
                .map_err(|e| Undone::of(&e, no))?;
            let mut key = Zeroizing::new([0; 32]);
            for (to, octet) in key.iter_mut().zip(given.key.iter()) {
                *to = octet;
            }
            RecoveryKey::copied(&key).ok_or(Undone::says(RootError::NotSealed))
        })
    }

    fn check(&mut self, length: u16, recovery: &RecoveryKey, until: Time) -> Result<(), RootError> {
        self.root.secretly(until, |client, opts| {
            let req = methods::check::Request {
                length,
                recovery: Array(Seq::Slice(&recovery.octets()[..])),
                unknown_: u(),
            };
            let done = client.check(opts, req).map(drop);
            done.map_err(|e| Undone::of(&e, no))
        })
    }

    fn end(&mut self, until: Time) -> Result<(), RootError> {
        self.root.call(until, |client, opts| {
            let done = client.end(opts, methods::end::Request { unknown_: u() });
            done.map(drop).map_err(|e| Undone::of(&e, no))
        })
    }

    fn leave(&mut self) {
        self.root.0.forget();
    }
}
