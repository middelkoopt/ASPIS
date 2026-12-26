// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What there is to choose from, for a completion: the names in a directory, and
//! the servers of the node.
//!
//! **Both only read, over a session of the person's,** so they offer no name
//! that `ld` or `pst` would hide. Whatever goes wrong ends them early, and what
//! came until then counts. Each server has the same time for all, and no page
//! can keep them longer.

use aspis_interfaces::aspis::{
    collection::v1::{methods::list, types::MemberKind},
    node::v1::{self as node, methods::servers},
};
use aspis_names::resolve::Variables;
use aspis_session::{Caller, Kernel, Session, Until};
use idl_rt::{
    channel::CallOptions,
    view::{Bytes, Unknown},
};

use crate::path::{Names, comes_after, copy};

/// Hands on the names in the directory `path` that begin with `begins`, each with
/// whether it is a directory. `root` is a session of `/`, for `walk` and
/// `open_collection`. It ends when `each` says so.
pub fn entries<'a, K: Kernel + 'a>(
    caller: &Caller<'a, K>,
    root: Session<'a, K>,
    variables: Variables<'a>,
    path: &[u8],
    begins: &[u8],
    until: Until,
    mut each: impl FnMut(&[u8], bool) -> bool,
) {
    let mut names = Names::over(caller, root, variables);
    let Ok(mut list) = names.list(caller, path, until) else {
        return;
    };
    let opts = CallOptions::new(until.deadline());
    // They come in the order of their octets, and every name that begins with
    // `ab` comes behind `a`.
    let before = begins.split_last().map_or(&[][..], |(_, before)| before);
    let Ok(mut last) = copy(before) else {
        return;
    };
    // Each page begins behind the last name of the one before.
    loop {
        let req = list::Request {
            after_key: (!last.is_empty()).then_some(Bytes::Borrowed(&last)),
            limit: None,
            unknown_: Unknown::default(),
        };
        let Ok(page) = list.list(&opts, req) else {
            return;
        };
        let mut newest = None;
        for row in page.rows.iter() {
            if !comes_after(newest.as_deref().unwrap_or(&last), &row.key) {
                return;
            }
            if row.key.starts_with(begins) {
                if !each(&row.key, row.kind == MemberKind::COLLECTION) {
                    return;
                }
            } else if &row.key[..] > begins {
                return;
            }
            let Ok(name) = copy(&row.key) else {
                return;
            };
            newest = Some(name);
        }
        match newest {
            Some(newest) if page.more => last = newest,
            _ => return,
        }
    }
}

/// Hands on the names of the node's servers and programs. `node` is a session of
/// the node, for `servers`. It ends when `each` says so.
pub fn servers<K: Kernel>(node: Session<'_, K>, until: Until, mut each: impl FnMut(&[u8]) -> bool) {
    let mut client = node::Client { channel: node };
    let opts = CallOptions::new(until.deadline());
    let mut from = 0;
    // Each page begins behind the one before.
    loop {
        let req = servers::Request {
            from,
            unknown_: Unknown::default(),
        };
        let Ok(page) = client.servers(&opts, req) else {
            return;
        };
        for server in page.servers.iter() {
            if !each(server.name.as_bytes()) {
                return;
            }
        }
        match page.next {
            Some(next) if next > from => from = next,
            _ => return,
        }
    }
}
