// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Paths as a person typed them: from the working directory on, through links,
//! to what they name (ADR 0078, rules 4 and 9).

use alloc::vec::Vec;

use aspis_interfaces::aspis::{
    collection::v1 as collection,
    directory::v1::{self as directory, errors, methods, types, types::MemberKind},
};
use aspis_names::{
    client::{Client, Failed, From, Namespace, at_link, refused},
    name::is_entry_name,
    resolve::{Answer, End, Error, Variables},
};
use aspis_session::{Caller, Kernel, Session, Until};
use aspis_words::{NoMemory, ending::Failure};
use idl_rt::{
    channel::CallOptions,
    error::Outcome,
    view::{Bytes, Unknown},
    wire::Id,
};

use crate::{
    run::{Halt, Run, said},
    sentences::{
        ELSEWHERE, LONG_PATH, MANY_LINKS, MANY_STEPS, MISTAKE, NO_SENSE, NO_SESSION, NO_VALUE,
    },
    world::World,
};

/// The names, from the root on, over one session of a directory.
pub struct Names<'a, K: Kernel + 'a> {
    space: Namespace<'a, K, 1>,
}

/// What a path names.
pub struct Found {
    pub end: End,
    /// What `aspis.collection` calls it.
    pub kind: u8,
    /// Its ID, where it has one and isn't a link.
    pub object: Option<Id>,
    /// Where it leads, if it is a link.
    pub target: Option<Vec<u8>>,
}

impl<'a, K: Kernel + 'a> Names<'a, K> {
    /// For these methods of `aspis.directory`.
    pub fn new<W: World<'a, K>>(
        run: &mut Run<'_, 'a, K, W>,
        methods: &[&str],
    ) -> Result<Self, Halt> {
        let root = run.session(&directory::META, None, methods)?;
        let world = run.world();
        Ok(Names::over(&world.caller(), root, world.variables()))
    }

    /// Over a session of `/` that somebody has already.
    pub fn over(caller: &Caller<'a, K>, root: Session<'a, K>, variables: Variables<'a>) -> Self {
        Names {
            space: Namespace::given(caller, root, variables),
        }
    }

    /// The entries of the directory that a whole path names. The session never
    /// sends a call again by itself.
    pub fn list(
        &mut self,
        caller: &Caller<'a, K>,
        path: &[u8],
        until: Until,
    ) -> Result<collection::Client<Session<'a, K>>, Failed> {
        let channel = self.resolve(path, until, |client, path, opts| {
            let req = methods::open_collection::Request {
                path: Bytes::Borrowed(path),
                min_minor: 0,
                unknown_: Unknown::default(),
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
                Some(Ok((cap, minor))) => Some(Session::<K>::new(caller, cap, minor)),
                Some(Err(short)) => {
                    drop(short.cap.map(|cap| Session::<K>::new(caller, cap, 0)));
                    return Err(Failed::Session);
                }
            };
            Ok(match reply.result {
                types::Opened::Directory(_) => (Answer::Directory, session),
                types::Opened::Link(link) => (at_link(link)?, None),
                _ => (Answer::Elsewhere, None),
            })
        })?;
        let mut channel = channel.ok_or(Failed::Session)?;
        channel.set_auto_retries(0);
        Ok(collection::Client { channel })
    }

    /// What a whole path names. `follow` says whether a link at its end is
    /// followed.
    pub fn look(&mut self, path: &[u8], follow: bool, until: Until) -> Result<Found, Failed> {
        let (end, (kind, object, target), _) =
            self.space.resolve(path, From::Table, follow, until, walk)?;
        Ok(Found {
            end,
            kind,
            object,
            target,
        })
    }

    /// What the entry `name` of an open directory is. **No path is resolved
    /// here,** and a link isn't followed.
    pub fn entry(parent: &mut Client<'a, K>, name: &[u8], until: Until) -> Result<End, Failed> {
        let (answer, _) = walk(parent, name, &CallOptions::new(until.deadline()))?;
        match answer {
            Answer::Directory => Ok(End::Directory),
            Answer::Object => Ok(End::Object),
            Answer::Link { consumed, .. } if consumed == name.len() => Ok(End::Link),
            Answer::Link { .. } => Err(Failed::Path(Error::BadAnswer)),
            Answer::Elsewhere => Err(Failed::Path(Error::Elsewhere)),
        }
    }

    /// Makes a call with the last part of a path
    /// ([`Namespace::resolve`]).
    pub fn resolve<T>(
        &mut self,
        path: &[u8],
        until: Until,
        last: impl for<'c> FnMut(
            &'c mut Client<'a, K>,
            &[u8],
            &CallOptions,
        ) -> Result<(Answer<'c>, T), Failed>,
    ) -> Result<T, Failed> {
        let (_, got, _) = self.space.resolve(path, From::Table, true, until, last)?;
        Ok(got)
    }

    /// Opens the directory in which something is to change. It never sends a
    /// call again by itself.
    pub fn open(&mut self, path: &[u8], until: Until) -> Result<Client<'a, K>, Failed> {
        let mut opened = self.space.open(path, From::Table, until)?;
        opened.client.channel.set_auto_retries(0);
        Ok(opened.client)
    }
}

/// The working directory that a typed path makes: the path of the directory that
/// it leads to, with no link and no `..` in it. So `..` goes up from there, and
/// what the path led through may change.
pub fn directory<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    typed: &[u8],
) -> Result<Vec<u8>, Halt> {
    let mut names = Names::new(run, &["walk"])?;
    let path = whole(run.setting().directory, typed)?;
    let until = run.until();
    let found = names.space.resolve(&path, From::Table, true, until, walk);
    match found.map_err(|e| failed(run, e))? {
        (End::Directory, _, path) => Ok(copy(&path)?),
        _ => Err(failed(run, Failed::Path(Error::NotADirectory))),
    }
}

/// Whether a server may give this name after that one. An answer with any other
/// is none: a path made of it would lead elsewhere, or the pages never end.
pub fn comes_after(before: &[u8], name: &[u8]) -> bool {
    is_entry_name(name) && name > before
}

type Entry = (u8, Option<Id>, Option<Vec<u8>>);

fn walk<'c, K: Kernel>(
    client: &'c mut Client<'_, K>,
    path: &[u8],
    opts: &CallOptions,
) -> Result<(Answer<'c>, Entry), Failed> {
    let req = methods::walk::Request {
        path: Bytes::Borrowed(path),
        unknown_: Unknown::default(),
    };
    Ok(match client.walk(opts, req).map_err(refused)?.result {
        types::Walked::Entry(e) if e.directory => (Answer::Directory, (e.kind.0, e.object, None)),
        types::Walked::Entry(e) => (Answer::Object, (e.kind.0, e.object, None)),
        types::Walked::Link(link) => {
            let (kind, target) = (link.kind.0, copy(&link.target));
            // Without memory for it nobody can say where the link leads.
            let target = target.map_err(|NoMemory| Failed::Session)?;
            (at_link(link)?, (kind, None, Some(target)))
        }
        _ => (Answer::Elsewhere, (MemberKind::OBJECT.0, None, None)),
    })
}

/// Why a path led nowhere, for the ending.
pub fn failed<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    why: Failed,
) -> Halt {
    let path = |e: errors::Error<'_>| Failure {
        outcome: Outcome::Refused,
        key: e.key(),
    };
    let failure = match why {
        Failed::Call { outcome, key, .. } => Failure { outcome, key },
        Failed::Session => return said(NO_SESSION),
        Failed::Path(Error::NoSuchName) => path(no_such_entry()),
        Failed::Path(Error::NotADirectory) => path(not_a_directory()),
        Failed::Path(Error::InvalidPath) => path(invalid_path()),
        Failed::Path(Error::TooLong) => return said(LONG_PATH),
        Failed::Path(Error::TooManyLinks) => return said(MANY_LINKS),
        Failed::Path(Error::TooManyCalls) => return said(MANY_STEPS),
        Failed::Path(Error::UnsetVariable) => return said(NO_VALUE),
        Failed::Path(Error::Elsewhere) => return said(ELSEWHERE),
        Failed::Path(Error::BadAnswer) => return said(NO_SENSE),
        // Every path here begins with `/`, and none has to stay anywhere.
        Failed::Path(Error::NoStart | Error::Escapes) => return said(MISTAKE),
    };
    run.failure(failure)
}

fn no_such_entry() -> errors::Error<'static> {
    errors::Error::NoSuchEntry(errors::detail::NoSuchEntry {
        consumed: 0,
        in_to: false,
        unknown_: Unknown::default(),
    })
}

pub fn not_a_directory() -> errors::Error<'static> {
    errors::Error::NotADirectory(errors::detail::NotADirectory {
        consumed: 0,
        in_to: false,
        unknown_: Unknown::default(),
    })
}

fn invalid_path() -> errors::Error<'static> {
    errors::Error::InvalidPath(errors::detail::InvalidPath {
        unknown_: Unknown::default(),
    })
}

fn is_a_directory() -> errors::Error<'static> {
    errors::Error::IsADirectory(errors::detail::IsADirectory {
        unknown_: Unknown::default(),
    })
}

/// The ending of a command for links that got a directory.
pub fn at_a_directory() -> Failure {
    Failure {
        outcome: Outcome::Refused,
        key: is_a_directory().key(),
    }
}

/// The whole path of one that was typed: it begins at the working directory,
/// unless it begins with `/`.
pub fn whole(directory: &[u8], path: &[u8]) -> Result<Vec<u8>, NoMemory> {
    if path.starts_with(b"/") {
        return copy(path);
    }
    joined(directory, path)
}

/// A name behind the path of its directory.
pub fn joined(directory: &[u8], name: &[u8]) -> Result<Vec<u8>, NoMemory> {
    let mut to = copy(directory)?;
    to.try_reserve_exact(name.len() + 1)?;
    if !directory.ends_with(b"/") {
        to.push(b'/');
    }
    to.extend_from_slice(name);
    Ok(to)
}

/// The directory of a path and the entry's name in it. What a `/` at its end
/// says, that a directory is meant, doesn't matter here.
///
/// The root has neither, and `.` and `..` aren't names: then the path is
/// invalid, as the interface has it.
pub fn split(path: &[u8]) -> Result<(&[u8], &[u8]), Failed> {
    let invalid = Failed::Path(Error::InvalidPath);
    let end = path.iter().rposition(|c| *c != b'/').ok_or(invalid)?;
    let path = path.get(..=end).ok_or(invalid)?;
    let from = path.iter().rposition(|c| *c == b'/').ok_or(invalid)? + 1;
    let (directory, name) = path.split_at_checked(from).ok_or(invalid)?;
    if !is_entry_name(name) {
        return Err(if name.len() > aspis_names::name::MAX_NAME {
            Failed::Path(Error::TooLong)
        } else {
            invalid
        });
    }
    Ok((directory, name))
}

pub fn copy(octets: &[u8]) -> Result<Vec<u8>, NoMemory> {
    let mut to = Vec::new();
    to.try_reserve_exact(octets.len())?;
    to.extend_from_slice(octets);
    Ok(to)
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
