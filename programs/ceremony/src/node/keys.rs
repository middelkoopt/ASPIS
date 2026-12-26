// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service, for the keys that the node keeps: `aspis.keys.manage`, and
//! one session of `aspis.keys` for each of the two certificate authorities
//! (CAs).

use alloc::{boxed::Box, vec::Vec};

use aspis_ceremony::{
    questions::{KeyState, Purpose, Row},
    world::{
        self, Digest, EmergencyDigest, KeyError, KeyStatus, NoAnswer, PublicKey, SignError,
        Signature, Time,
    },
};
use aspis_driver::Process;
use aspis_interfaces::aspis::keys::{
    manage::v1::{
        self as manage,
        errors::Error,
        methods,
        types::{self, Which, u2},
    },
    v1::{self as keys, errors::Error as SignRefused, methods as signing, types::WaitsFor},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_session::{Rt, Session};
use aspis_time::Date;
use aspis_x509::RealmDomain;
use idl_rt::{
    channel::WithCaps,
    view::{Array, Seq, Str},
};

use super::{Changes, Node, long, octets, u};
use crate::link::{Kind, Link, Undone};

/// The grants: the management with the root key, and one for each CA's key,
/// whose role is its purpose.
pub const MANAGE: &str = "manage";
const RPC_CA: &str = "rpc_ca";
const HTTPS_CA: &str = "https_ca";

/// The methods that the grant allows.
const GROUPS: &[Str<'static>] = &[
    Str::Borrowed("watch"),
    Str::Borrowed("make"),
    Str::Borrowed("certify"),
];

type Manage<'p> = manage::Client<Session<'p, Rt>>;
type Signer<'p> = keys::Client<Session<'p, Rt>>;

pub struct Keys<'p> {
    manage: Link<'p, Manage<'p>>,
    changes: Changes,
    rpc_ca: Link<'p, Signer<'p>>,
    https_ca: Link<'p, Signer<'p>>,
}

impl<'p> Keys<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Self {
        let kind = Kind {
            meta: &manage::META,
            groups: Some(GROUPS),
            client: |channel| manage::Client { channel },
            channel: |client: &mut Manage<'p>| &mut client.channel,
        };
        let room = Some(long(p));
        Keys {
            manage: Link::new(p.caller, p.named(MANAGE), kind, room),
            changes: Changes::default(),
            rpc_ca: Self::signer(p, RPC_CA),
            https_ca: Self::signer(p, HTTPS_CA),
        }
    }

    fn signer(p: &mut Process<'p, '_>, grant: &str) -> Link<'p, Signer<'p>> {
        let kind = Kind {
            meta: &keys::META,
            groups: None,
            client: |channel| keys::Client { channel },
            channel: |client: &mut Signer<'p>| &mut client.channel,
        };
        let room = Some(long(p));
        Link::new(p.caller, p.named(grant), kind, room)
    }

    pub fn changes(&mut self) -> &mut Changes {
        &mut self.changes
    }

    /// Asks for the service's eventcount, if it isn't there. Without it the
    /// run looks again every few seconds.
    fn watch(&mut self, until: Time) {
        if self.changes.is_there() {
            return;
        }
        let points = self.manage.ask(until, |client, opts| {
            let req = methods::wait_points::Request { unknown_: u() };
            let WithCaps { reply, mut caps } = client
                .wait_points(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            Ok(caps.take(reply.changed))
        });
        if let Ok(changed) = points {
            self.changes.set(&self.manage.caller, changed);
        }
    }
}

/// What the management's refusals mean. An error that a method can't have says
/// nothing.
fn refused(e: &Error<'_>) -> Option<KeyError> {
    Some(match e {
        Error::NotNow(why) => KeyError::NotNow(WaitsFor(why.waits_for.0)),
        Error::Stopped(_) => KeyError::Stopped,
        Error::Exists(there) => KeyError::Exists(ObjectId::from_octets(there.key)),
        Error::NoSpare(_) => KeyError::NoSpare,
        Error::NoRoom(_) => KeyError::NoRoom,
        Error::NoSuchKey(_) => KeyError::NoSuchKey,
        Error::Damaged(_) => KeyError::Damaged,
        Error::StorageOffline(_) => KeyError::StorageOffline,
        Error::OtherRealm(_) => KeyError::OtherRealm,
        Error::BadRealm(_) => KeyError::BadRealm,
        Error::Unfinished(_) => KeyError::Unfinished,
        Error::BadDate(_) => KeyError::BadDate,
        Error::NoEmergency(_) => KeyError::NoEmergency,
        _ => return None,
    })
}

fn undone(e: Undone<KeyError>) -> KeyError {
    e.said.unwrap_or(KeyError::NoAnswer)
}

impl world::KeyService for Node<'_> {
    fn status(&mut self, until: Time) -> Result<KeyStatus, NoAnswer> {
        self.keys.watch(until);
        let status = self.keys.manage.ask(until, |client, opts| {
            let req = methods::status::Request { unknown_: u() };
            let s = client
                .status(opts, req)
                .map_err(|e| Undone::<()>::lost(&e))?;
            // A name that isn't one is no answer.
            let realm = match &s.realm {
                Some(name) => Some(RealmDomain::parse(name).map_err(|_| Undone::UNUSABLE)?),
                None => None,
            };
            Ok(KeyStatus {
                phase: s.phase,
                problem: s.problem,
                waits_for: s.waits_for.map(|what| WaitsFor(what.0)),
                node: s.node.map(Uuid::from_octets),
                former: s.former.map(Uuid::from_octets),
                realm,
                emergency: s.emergency.as_ref().map(octets),
            })
        });
        status.map_err(|_| NoAnswer)
    }

    fn list(&mut self, until: Time) -> Result<Vec<Row>, NoAnswer> {
        let rows = self.keys.manage.ask(until, |client, opts| {
            let req = methods::list::Request { unknown_: u() };
            let r = client.list(opts, req).map_err(|e| Undone::<()>::lost(&e))?;
            let rows = r.rows.iter().map(|row| Row {
                row: row.row,
                state: KeyState(row.state.0),
                key: row.key.map(ObjectId::from_octets),
                purpose: row.purpose.map(|purpose| Purpose(purpose.0)),
            });
            Ok(rows.collect())
        });
        rows.map_err(|_| NoAnswer)
    }

    fn create(&mut self, purpose: Purpose, until: Time) -> Result<ObjectId, KeyError> {
        let made = self.keys.manage.call(until, |client, opts| {
            let unknown_ = u();
            let purpose = types::Purpose(purpose.0);
            let req = methods::create::Request { purpose, unknown_ };
            let made = client.create(opts, req);
            made.map(|r| ObjectId::from_octets(r.key))
                .map_err(|e| Undone::of(&e, refused))
        });
        made.map_err(undone)
    }

    fn destroy(&mut self, key: &ObjectId, until: Time) -> Result<(), KeyError> {
        let key = key.octets();
        let done = self.keys.manage.call(until, |client, opts| {
            let unknown_ = u();
            let done = client.destroy(opts, methods::destroy::Request { key, unknown_ });
            done.map(drop).map_err(|e| Undone::of(&e, refused))
        });
        done.map_err(undone)
    }

    fn destroy_row(&mut self, row: u8, until: Time) -> Result<(), KeyError> {
        let done = self.keys.manage.call(until, |client, opts| {
            let unknown_ = u();
            let done = client.destroy_row(opts, methods::destroy_row::Request { row, unknown_ });
            done.map(drop).map_err(|e| Undone::of(&e, refused))
        });
        done.map_err(undone)
    }

    fn public_key(
        &mut self,
        key: Option<&ObjectId>,
        until: Time,
    ) -> Result<Box<PublicKey>, KeyError> {
        let key = key.map(ObjectId::octets);
        let public = self.keys.manage.ask(until, |client, opts| {
            let unknown_ = u();
            let public = client
                .public_key(opts, methods::public_key::Request { key, unknown_ })
                .map_err(|e| Undone::of(&e, refused))?;
            boxed(&public.public_key).ok_or(Undone::UNUSABLE)
        });
        public.map_err(undone)
    }

    fn certify_node(
        &mut self,
        realm: &RealmDomain,
        at: Date,
        emergency: Option<&EmergencyDigest>,
        until: Time,
    ) -> Result<Vec<u8>, KeyError> {
        let made = self.keys.manage.ask(until, |client, opts| {
            let req = methods::certify_node::Request {
                realm: Str::Borrowed(realm.as_str()),
                at: u2::Date {
                    seconds: at.seconds(),
                    nanos: at.nanos(),
                },
                emergency: emergency.map(|digest| Array(Seq::Slice(&digest[..]))),
                which: Which::OPERATIONAL,
                unknown_: u(),
            };
            let made = client.certify_node(opts, req);
            made.map(|r| r.certificate.to_vec())
                .map_err(|e| Undone::of(&e, refused))
        });
        made.map_err(undone)
    }

    fn sign(
        &mut self,
        purpose: Purpose,
        key: &ObjectId,
        digest: &Digest,
        until: Time,
    ) -> Result<Box<Signature>, SignError> {
        let link = match purpose {
            Purpose::RPC_CA => &mut self.keys.rpc_ca,
            Purpose::HTTPS_CA => &mut self.keys.https_ca,
            // The grants are for no other.
            _ => return Err(SignError::NoKey),
        };
        let signed = link.ask(until, |client, opts| {
            let no = |e: &SignRefused<'_>| match e {
                SignRefused::NotNow(why) => Some(SignError::NotNow(why.waits_for)),
                SignRefused::Locked(_) => Some(SignError::Locked),
                SignRefused::NoKey(_) => Some(SignError::NoKey),
                SignRefused::Stopped(_) => Some(SignError::Stopped),
                _ => None,
            };
            // A session is of the key that its purpose had at the bind.
            let info = client
                .info(opts, signing::info::Request { unknown_: u() })
                .map_err(|e| Undone::of(&e, no))?;
            if info.key != key.octets() {
                return Err(Undone::says(SignError::NoKey));
            }
            let req = signing::sign::Request {
                digest: Array(Seq::Slice(digest)),
                unknown_: u(),
            };
            let signed = client.sign(opts, req).map_err(|e| Undone::of(&e, no))?;
            boxed(&signed.signature).ok_or(Undone::UNUSABLE)
        });
        if matches!(&signed, Err(e) if e.said == Some(SignError::NoKey)) {
            link.forget();
        }
        signed.map_err(|e| e.said.unwrap_or(SignError::NoAnswer))
    }
}

/// These octets, if there are as many. They go to the heap first and never
/// through the stack.
pub fn boxed<const N: usize>(octets: &[u8]) -> Option<Box<[u8; N]>> {
    Vec::from(octets).into_boxed_slice().try_into().ok()
}
