// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The names of a node that has just started: `/services` with `entropy`, an
//! object that nobody describes, and `names`, the name service itself.

use alloc::vec::Vec;

use aspis_driver::{Process, limit, opts};
use aspis_interfaces::aspis::collection::v1 as collection;
use aspis_interfaces::aspis::directory::v1::{self as directory, errors::Error, methods};
use aspis_object_id::well_known;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::view::{Bytes, Unknown};

use crate::stand_in::person;

type Directory<'s> = directory::Client<Session<'s, Rt>>;

/// Deeper than any line of the list goes, and more entries than a directory
/// has there.
const DEEPEST: usize = 16;
const MOST: usize = 1_000;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Empties `/`, and makes those anew.
pub fn begin_anew(p: &Process<'_, '_>, grant: CSlot) {
    let mut binder = Binder::new(p.caller, grant);
    let want = Want::all(&directory::META, "names");
    let mut root = match binder.bind(&want, limit()) {
        Ok(channel) => Directory { channel },
        Err(e) => panic!("no directory: {e:?}"),
    };
    empty(p, &mut root, 0);
    let services = b"services";
    let made = root.make_directory(
        &opts(),
        methods::make_directory::Request {
            name: Bytes::Borrowed(services),
            unknown_: u(),
        },
    );
    if let Err(e) = made {
        panic!("can't make /services: {e:?}");
    }
    let mut services = open(p, &mut root, services);
    let names = well_known::reserved(well_known::NAME_SERVICE).map(|id| id.octets());
    let all = [("entropy", Some(person(9))), ("names", names)];
    for (name, object) in all {
        let Some(object) = object else {
            panic!("{name} has no ID");
        };
        let made = services.link(
            &opts(),
            methods::link::Request {
                name: Bytes::Borrowed(name.as_bytes()),
                object,
                unknown_: u(),
            },
        );
        if let Err(e) = made {
            panic!("can't link {name}: {e:?}");
        }
    }
}

fn open<'s>(p: &Process<'s, '_>, of: &mut Directory<'s>, name: &[u8]) -> Directory<'s> {
    let mut got = match of.open(
        &opts(),
        methods::open::Request {
            path: Bytes::Borrowed(name),
            interface: directory::ID,
            major: directory::MAJOR,
            min_minor: 0,
            unknown_: u(),
        },
    ) {
        Ok(got) => got,
        Err(e) => panic!("can't open a directory: {e:?}"),
    };
    let minor = got.reply.minor.unwrap_or(0);
    let cap = got.reply.session.take();
    let cap = cap.and_then(|s| got.caps.take_session(s, &directory::META, 0).ok());
    let Some(cap) = cap else {
        panic!("no session of a directory");
    };
    Directory {
        channel: Session::new(p.caller, cap, minor),
    }
}

/// The first entry of a directory, and whether it is one itself.
fn first(p: &Process<'_, '_>, of: &mut Directory<'_>) -> Option<(Vec<u8>, bool)> {
    let mut got = match of.open_collection(
        &opts(),
        methods::open_collection::Request {
            path: Bytes::Borrowed(b""),
            min_minor: 0,
            unknown_: u(),
        },
    ) {
        Ok(got) => got,
        Err(e) => panic!("can't list a directory: {e:?}"),
    };
    let minor = got.reply.minor.unwrap_or(0);
    let cap = got.reply.session.take();
    let cap = cap.and_then(|s| got.caps.take_session(s, &collection::META, 0).ok());
    let Some(cap) = cap else {
        panic!("no session of a collection");
    };
    let mut list = collection::Client {
        channel: Session::<Rt>::new(p.caller, cap, minor),
    };
    let page = list.list(
        &opts(),
        collection::methods::list::Request {
            after_key: None,
            limit: Some(1),
            unknown_: u(),
        },
    );
    match page {
        Ok(page) => {
            let row = page.rows.iter().next()?;
            Some((
                row.key.to_vec(),
                row.kind == collection::types::MemberKind::COLLECTION,
            ))
        }
        Err(e) => panic!("can't list a directory: {e:?}"),
    }
}

fn empty<'s>(p: &Process<'s, '_>, of: &mut Directory<'s>, depth: usize) {
    assert!(depth < DEEPEST, "directories in a circle");
    for _ in 0..MOST {
        let Some((name, is_directory)) = first(p, of) else {
            return;
        };
        let unlink = |of: &mut Directory<'s>| {
            let req = methods::unlink::Request {
                name: Bytes::Borrowed(&name),
                directory: is_directory,
                unknown_: u(),
            };
            match of.unlink(&opts(), req) {
                Ok(_) => true,
                Err(e) if matches!(e.app(), Some(Error::NotEmpty(_))) => false,
                Err(e) => panic!("can't remove an entry: {e:?}"),
            }
        };
        if !unlink(of) {
            empty(p, &mut open(p, of, &name), depth + 1);
            assert!(unlink(of), "a directory that isn't empty");
        }
    }
    panic!("a directory that never gets empty");
}
