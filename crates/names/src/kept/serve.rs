// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The loop of a program whose directories are in the node's store: [`turn`]
//! after [`turn`], what each has to say, and when the program ends itself.

use aspis_call::{MAX_INLINE, authorize::Authorizer, limits::Timing};
use aspis_session::{Kernel, Stop, Turn};

use super::{Kept, Numbers, Randoms, Storage, Trouble};
use crate::server::{Directories, Names, turn};
use crate::start::{Authority, Start, Told};
use crate::tree::Refused;

/// What the program's log says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// A client has its first answer. Once in a run.
    Used,
    /// What a piece of the start came to. [`Start`] tells a cause of waiting
    /// once.
    Start(Told),
    /// One of the service's objects is no directory. Once in a run.
    Strange,
    /// Each cause once in a run.
    Trouble(Trouble),
    /// `/services` is as it should be, or this is why it isn't. Once in a run.
    Services(Result<(), Refused>),
}

/// Serves until something stops the server, or only another run can go on:
/// None ([`Directories::must_end`]). The client of the change that led to that
/// has its answer by then.
///
/// `tell` gets what is new, and nothing for each message: a client could fill
/// a log otherwise.
pub fn serve<'s, K, A, S, N, R, B>(
    names: &mut Names<'s, K, A>,
    directories: &mut Directories<'_, 's, K, Kept<S, N, R, B>>,
    authority: &mut impl Authority,
    timing: Timing,
    mut tell: impl FnMut(News),
) -> Option<Stop>
where
    K: Kernel,
    A: Authorizer,
    S: Storage,
    N: Numbers,
    R: Randoms,
    B: Kernel,
{
    let mut start = Start::new(timing);
    let mut buf = [0; MAX_INLINE];
    let (mut strange, mut used) = (false, false);
    loop {
        let (came, told) = turn(names, directories, &mut start, authority, &mut buf);
        if directories.is_used() && !used {
            used = true;
            tell(News::Used);
        }
        if told != Told::Nothing {
            tell(News::Start(told));
        }
        if start.strange().is_some() && !strange {
            strange = true;
            tell(News::Strange);
        }
        while let Some(t) = directories.backing_mut().trouble() {
            tell(News::Trouble(t));
        }
        if let Some(filled) = directories.take_filled() {
            tell(News::Services(filled));
        }
        if let Turn::Stop(why) = came {
            return Some(why);
        }
        // The answer to the message has gone out.
        if directories.must_end() {
            return None;
        }
    }
}
