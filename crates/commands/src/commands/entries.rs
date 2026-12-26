// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Directories and what is in them: `ld`, `crd`, `chn`, `dlt`, `crl`, `dll` and
//! `obty`.
//!
//! A server gives names of any octets. They get into rows as they are, and the
//! pipe writes them so that they forge nothing. What can't be an entry's name is
//! refused, since a path that somebody made of it would lead elsewhere.

use alloc::{string::String, vec::Vec};

use aspis_interfaces::aspis::{
    base::v1 as base,
    collection::v1::{self as collection, types::MemberKind},
    directory::v1::{self as directory, methods, types},
};
use aspis_names::{
    client::{Failed, at_link, refused},
    name::is_entry_name,
    resolve::{Answer, End, Error},
};
use aspis_object_id::ObjectId;
use aspis_session::{Kernel, Session, Until};
use aspis_words::{
    ending::Why,
    pipe::{Field, Record},
};
use idl_rt::{
    channel::CallOptions,
    error::RpcError,
    view::{Bytes, Unknown},
};

use super::terms::{self, MEMBER_KIND};
use crate::{
    path::{Found, Names, at_a_directory, copy, failed, joined, split, whole},
    run::{Halt, Run, said, warned},
    sentences::{MISTAKE, NO_LINK, NO_SENSE, NOT_DESCRIBED},
    text::add,
    world::World,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The paths that were given. Each has been checked to be one.
fn paths<'r, 'a, K: Kernel, W: World<'a, K>>(
    run: &Run<'r, 'a, K, W>,
) -> impl Iterator<Item = &'r [u8]> + use<'r, 'a, K, W> {
    let count = run.asked().arguments.len();
    let asked = run.asked();
    (0..count).filter_map(move |n| match asked.arguments.get(n)? {
        aspis_words::check::Value::Octets(path) => Some(&path[..]),
        _ => None,
    })
}

/// Lists directories, and describes what isn't one.
pub fn ld<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let itself = run.asked().has("ent");
    let methods: &[&str] = if itself {
        &["walk"]
    } else {
        &["walk", "open_collection"]
    };
    let mut names = Names::new(run, methods)?;
    let count = run.asked().arguments.len();
    if count == 0 {
        return one(run, &mut names, b"", false, itself);
    }
    for path in paths(run) {
        one(run, &mut names, path, count > 1, itself)?;
        run.did();
    }
    Ok(())
}

/// Lists one directory. An empty path is the working directory. `in_front` says
/// that the names have the path before them, since there are several.
fn one<'r, 'a, K: Kernel, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
    names: &mut Names<'a, K>,
    typed: &'r [u8],
    in_front: bool,
    itself: bool,
) -> Result<(), Halt> {
    run.step()?;
    let path = if typed.is_empty() {
        copy(run.setting().directory)?
    } else {
        whole(run.setting().directory, typed)?
    };
    let until = run.until();
    let found = names.look(&path, !itself, until);
    let found = found.map_err(|e| failed(run, e))?;
    if itself || found.end != End::Directory {
        let name = if typed.is_empty() {
            run.setting().directory
        } else {
            typed
        };
        run.row(entry(run, name, &found, None))?;
        return run.flow();
    }

    let caller = run.world().caller();
    let opened = names.resolve(&path, until, |client, path, opts| {
        let req = methods::open_collection::Request {
            path: Bytes::Borrowed(path),
            min_minor: 0,
            unknown_: u(),
        };
        let mut got = client.open_collection(opts, req).map_err(refused)?;
        let reply = got.reply;
        let minor = reply.minor.unwrap_or(0);
        let taken = reply
            .session
            .map(|session| got.caps.take_bound(session, &collection::META, 0, minor));
        // Whatever came is a session from here on, and closes itself.
        let session = match taken {
            None => None,
            Some(Ok((cap, minor))) => Some(Session::<K>::new(&caller, cap, minor)),
            Some(Err(short)) => {
                drop(short.cap.map(|cap| Session::<K>::new(&caller, cap, 0)));
                return Err(Failed::Session);
            }
        };
        Ok(match reply.result {
            types::Opened::Directory(_) => (Answer::Directory, session),
            types::Opened::Link(link) => (at_link(link)?, None),
            _ => (Answer::Elsewhere, None),
        })
    });
    let channel = opened.map_err(|e| failed(run, e))?;
    let mut channel = channel.ok_or_else(|| failed(run, Failed::Session))?;
    channel.set_auto_retries(0);
    let mut list = collection::Client { channel };

    if !in_front {
        run.entries_of(typed);
    }
    let leads = run.shows_column("target");
    let mut last: Vec<u8> = Vec::new();
    // Each page begins behind the last name of the one before.
    loop {
        run.step()?;
        let req = collection::methods::list::Request {
            after_key: (!last.is_empty()).then_some(Bytes::Borrowed(&last)),
            limit: None,
            unknown_: u(),
        };
        let page = list.list(&run.options(), req);
        let page = page.map_err(|e| run.failed(&e))?;
        let mut newest = None;
        for row in page.rows.iter() {
            let before = newest.as_deref().unwrap_or(&last[..]);
            if !comes_after(before, &row.key) {
                return Err(said(NO_SENSE));
            }
            let found = Found {
                end: End::Object,
                kind: row.kind.0,
                object: row.object,
                target: if leads && is_link(row.kind.0) {
                    run.step()?;
                    target(names, &joined(&path, &row.key)?, run.until())
                        .map_err(|e| failed(run, e))?
                } else {
                    None
                },
            };
            let record = if in_front {
                let name = joined(typed, &row.key)?;
                entry(run, &name, &found, Some(row.position))
            } else {
                entry(run, &row.key, &found, Some(row.position))
            };
            run.row(record)?;
            newest = Some(copy(&row.key)?);
        }
        let more = page.more;
        run.flow()?;
        match newest {
            Some(newest) if more => last = newest,
            None if more => return Err(said(NO_SENSE)),
            _ => return Ok(()),
        }
    }
}

/// Whether a server may give this name after that one. An answer with any other
/// is none: a path made of it would lead elsewhere, or the pages never end.
fn comes_after(before: &[u8], name: &[u8]) -> bool {
    is_entry_name(name) && name > before
}

fn is_link(kind: u8) -> bool {
    let (symbolic, variant) = (MemberKind::SYMBOLIC_LINK, MemberKind::VARIANT_LINK);
    kind == symbolic.0 || kind == variant.0
}

/// Where a link leads. None if it is gone meanwhile.
fn target<K: Kernel>(
    names: &mut Names<'_, K>,
    path: &[u8],
    until: Until,
) -> Result<Option<Vec<u8>>, Failed> {
    match names.look(path, false, until) {
        Ok(found) => Ok(found.target),
        Err(Failed::Path(Error::NoSuchName)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn entry<'a, K: Kernel, W: World<'a, K>>(
    run: &Run<'_, 'a, K, W>,
    name: &[u8],
    found: &Found,
    position: Option<u64>,
) -> Result<Record, aspis_words::pipe::Unfit> {
    Record::row(&run.asked().columns, |column| match column.name {
        "name" => Field::Octets(name),
        "kind" => terms::field(MEMBER_KIND, found.kind),
        "object" => id(found.object),
        "position" => position.map_or(Field::Lacks, Field::Number),
        "target" => found.target.as_deref().map_or(Field::Lacks, Field::Octets),
        _ => Field::Lacks,
    })
}

fn id(id: Option<idl_rt::wire::Id>) -> Field<'static> {
    id.map_or(Field::Lacks, |id| Field::Id(ObjectId::from_octets(id)))
}

/// Makes directories.
pub fn crd<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let mut names = Names::new(run, &["open", "make_directory"])?;
    for typed in paths(run) {
        let path = whole(run.setting().directory, typed)?;
        let (parent, name) = split(&path).map_err(|e| failed(run, e))?;
        let parent = names.open(parent, run.until());
        let mut parent = parent.map_err(|e| failed(run, e))?;
        let opts = run.sends(&[typed])?;
        let req = methods::make_directory::Request {
            name: Bytes::Borrowed(name),
            unknown_: u(),
        };
        let made = parent.make_directory(&opts, req);
        made.map_err(|e| run.failed(&e))?;
        run.did();
    }
    Ok(())
}

/// Gives an entry another name.
pub fn chn<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let (typed, new) = two(run)?;
    let mut names = Names::new(run, &["open", "rename"])?;
    let path = whole(run.setting().directory, typed)?;
    let (parent, name) = split(&path).map_err(|e| failed(run, e))?;
    let parent = names.open(parent, run.until());
    let mut parent = parent.map_err(|e| failed(run, e))?;
    let opts = run.sends(&[typed, new])?;
    let req = methods::rename::Request {
        from: Bytes::Borrowed(name),
        to: Bytes::Borrowed(new),
        unknown_: u(),
    };
    let renamed = parent.rename(&opts, req);
    renamed.map_err(|e| run.failed(&e))?;
    run.did();
    Ok(())
}

/// Both arguments of a command that has two.
fn two<'r, 'a, K: Kernel, W: World<'a, K>>(
    run: &Run<'r, 'a, K, W>,
) -> Result<(&'r [u8], &'r [u8]), Halt> {
    run.argument(0)
        .zip(run.argument(1))
        .ok_or_else(|| said(MISTAKE))
}

/// Deletes empty directories.
pub fn dlt<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let mut names = Names::new(run, &["open", "unlink"])?;
    for typed in paths(run) {
        unlink(run, &mut names, typed, true)?;
        if run.asked().has("l") {
            run.did_to(typed)?;
        } else {
            run.did();
        }
    }
    Ok(())
}

/// Takes a name away. The answer has come when this is over, and the command
/// says so.
fn unlink<'r, 'a, K: Kernel, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
    names: &mut Names<'a, K>,
    typed: &'r [u8],
    directory: bool,
) -> Result<(), Halt> {
    let path = whole(run.setting().directory, typed)?;
    let (parent, name) = split(&path).map_err(|e| failed(run, e))?;
    let parent = names.open(parent, run.until());
    let mut parent = parent.map_err(|e| failed(run, e))?;
    let opts = run.sends(&[typed])?;
    let req = methods::unlink::Request {
        name: Bytes::Borrowed(name),
        directory,
        unknown_: u(),
    };
    let unlinked = parent.unlink(&opts, req);
    unlinked.map_err(|e| run.failed(&e))?;
    Ok(())
}

/// Makes a link. One whose target has a variable in it is a variant link, since
/// nobody else would fill it in (ADR 0078, rule 9).
pub fn crl<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let (typed, target) = two(run)?;
    let varies = target.windows(2).any(|two| two == b"$(");
    let method = if varies {
        "link_variant"
    } else {
        "link_symbolic"
    };
    let mut names = Names::new(run, &["open", method])?;
    let path = whole(run.setting().directory, typed)?;
    let (parent, name) = split(&path).map_err(|e| failed(run, e))?;
    let parent = names.open(parent, run.until());
    let mut parent = parent.map_err(|e| failed(run, e))?;
    let opts = run.sends(&[typed, target])?;
    let (name, target) = (Bytes::Borrowed(name), Bytes::Borrowed(target));
    let linked = if varies {
        let req = methods::link_variant::Request {
            name,
            target,
            unknown_: u(),
        };
        parent.link_variant(&opts, req).map(drop)
    } else {
        let req = methods::link_symbolic::Request {
            name,
            target,
            unknown_: u(),
        };
        parent.link_symbolic(&opts, req).map(drop)
    };
    linked.map_err(|e| run.failed(&e))?;
    run.did();
    Ok(())
}

/// Deletes links. It looks first whether each is one: the server would take an
/// object's name away too.
pub fn dll<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let mut names = Names::new(run, &["walk", "open", "unlink"])?;
    for typed in paths(run) {
        let path = whole(run.setting().directory, typed)?;
        let found = names.look(&path, false, run.until());
        match found.map_err(|e| failed(run, e))?.end {
            End::Link => {}
            End::Directory => return Err(run.failure(at_a_directory())),
            End::Object => return Err(said(NO_LINK)),
        }
        unlink(run, &mut names, typed, false)?;
        run.did();
    }
    Ok(())
}

/// Shows what objects are.
pub fn obty<'r, 'a, K: Kernel, W: World<'a, K>>(run: &mut Run<'r, 'a, K, W>) -> Result<(), Halt> {
    let mut names = Names::new(run, &["walk"])?;
    for typed in paths(run) {
        run.step()?;
        let path = whole(run.setting().directory, typed)?;
        let found = names.look(&path, true, run.until());
        let found = found.map_err(|e| failed(run, e))?;
        // That something is a directory its name says already. Only the rest is
        // for the object to say.
        let is_directory = found.end == End::Directory;
        let mut kind = is_directory.then_some(Field::Word(directory::NAME));
        let mut interfaces = String::new();
        if let Some(object) = found.object
            && (!is_directory || run.shows_column("interfaces"))
        {
            let info = describe(run, object)?;
            if let Some(info) = info {
                kind = info.0.map(terms::type_of).or(kind);
                interfaces = info.1;
            } else if !is_directory {
                return Err(warned(NOT_DESCRIBED));
            }
        } else if !is_directory {
            return Err(warned(NOT_DESCRIBED));
        }
        let record = Record::row(&run.asked().columns, |column| match column.name {
            "path" => Field::Octets(typed),
            "type" => kind.unwrap_or(Field::Lacks),
            "object" => id(found.object),
            "interfaces" if !interfaces.is_empty() => Field::Octets(interfaces.as_bytes()),
            _ => Field::Lacks,
        });
        run.row(record)?;
        run.flow()?;
        run.did();
    }
    Ok(())
}

/// An object's type and its interfaces, as it says them itself. None if it has
/// no manager that says such a thing.
fn describe<'a, K: Kernel, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    object: idl_rt::wire::Id,
) -> Result<Option<(Option<idl_rt::wire::Id>, String)>, Halt> {
    let channel = match run.session(&base::META, Some(object), &["describe"]) {
        Ok(channel) => channel,
        Err(Halt(Why::Failed(failure))) if is_nobody(&failure.key) => return Ok(None),
        Err(halt) => return Err(halt),
    };
    let mut client = base::Client { channel };
    let opts: CallOptions = run.options();
    let req = base::methods::describe::Request { unknown_: u() };
    let info = client.describe(&opts, req);
    let info = info.map_err(|e| run.failed(&e))?.info;
    let mut text = String::new();
    for (n, of) in info.interfaces.iter().enumerate() {
        if n > 0 {
            add(&mut text, format_args!(" "))?;
        }
        terms::interface(&mut text, of.interface, of.major, of.highest_minor)?;
    }
    Ok(Some((info.r#type, text)))
}

/// Whether an error says that no manager answers for an object so.
fn is_nobody(key: &idl_rt::error::ErrorKey) -> bool {
    use aspis_interfaces::aspis::rpc::v1::errors::detail;
    let all = [
        RpcError::NoSuchObject(detail::NoSuchObject { unknown_: u() }),
        RpcError::NoSuchInterface(detail::NoSuchInterface { unknown_: u() }),
    ];
    all.iter().any(|e| e.key() == *key)
}

#[cfg(test)]
mod tests {
    use super::comes_after;

    #[test]
    fn a_page_has_names_in_their_order_and_nothing_else() {
        for (before, name) in [
            (&b""[..], &b"a"[..]),
            (b"a", b"b"),
            (b"a", b"a\n"),
            (b"\x7f", b"\xff"),
        ] {
            assert!(comes_after(before, name), "{name:?}");
        }
        for name in [&b""[..], b".", b"..", b"a/b", b"/", b"a\0", &[b'a'; 256]] {
            assert!(!comes_after(b"", name), "{name:?}");
        }
        assert!(!comes_after(b"a", b"a") && !comes_after(b"b", b"a"));
    }
}
