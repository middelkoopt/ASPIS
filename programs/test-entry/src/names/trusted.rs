// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server below the bootstrap line (C39a; ADR 0078, rule 6): its grant on the
//! name service has the role `aspis_names::server::TRUSTED_ROLE`, and it shows
//! no token. It has its names before the policy decision point has a tree, and
//! while that is stopped, and binds again after a restart of the name service.
//!
//! **It measures what everybody else waits** while the name service checks
//! people, its one thread being one: it looks for a name every [`EACH_MS`],
//! changes one now and then, and says how long the longest answer took of each
//! [`LOOKS`].
//!
//! **It changes nothing more once [`OVER`] is there,** which the people's
//! program makes near its end, and says so. The run waits for that line. The
//! machine is cut off then, and a change would leave one of the store's two
//! root records half written, in a boot whose disk is looked at.

use aspis_interfaces::aspis::directory::v1::methods;
use idl_rt::view::Bytes;

use super::kept::{AGAIN_MS, ENDED, LATER, Names};
use super::script::Path;
use super::{change_opts, link, u, unlink, why};
use crate::waits::now_us;
use crate::{Process, sleep_ms, stay};

const EACH_MS: u64 = 50;
const LOOKS: usize = 100;
/// A change at every so many looks.
const CHANGES: usize = 25;
const NAME: &[u8] = b"t-names";
/// The directory that says that the run is nearly over.
pub const OVER: &str = "over";
const OBJECT: [u8; 32] = [0x55; 32];
/// Longer than any run.
const ROUNDS: usize = 10_000;

/// The milliseconds since then.
fn since(began: u64) -> u64 {
    (now_us() - began) / 1_000
}

fn look(names: &mut Names<'_>, path: &'static str) -> Result<(), &'static str> {
    let req = methods::walk::Request {
        path: Bytes::Borrowed(path.as_bytes()),
        unknown_: u(),
    };
    names.root.walk(&change_opts(), req).map(drop).map_err(why)
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut names = Names::new(p);
    say!(p, "has its names without a token");
    p.ready();
    let (mut is_there, mut is_over) = (false, false);
    for _ in 0..ROUNDS {
        // The longest of the looks and of the changes, and the looks' sum.
        let (mut longest, mut changed, mut sum) = (0, 0, 0);
        for n in 1..=LOOKS {
            sleep_ms(EACH_MS);
            if n % CHANGES == 0 && !is_over && look(&mut names, OVER).is_ok() {
                say!(p, "changes no more names");
                is_over = true;
            }
            let began = now_us();
            let answer = if n % CHANGES == 0 && !is_over {
                let done = if is_there {
                    unlink(&mut names.root, NAME, false)
                } else {
                    link(&mut names.root, NAME, OBJECT)
                };
                changed = since(began).max(changed);
                if done.is_ok() {
                    is_there = !is_there;
                }
                done
            } else {
                let found = look(&mut names, "services/names");
                longest = since(began).max(longest);
                sum += since(began);
                found
            };
            match answer {
                Ok(()) => {}
                // It isn't filled yet, or the store has no time.
                Err("no_such_entry" | LATER) => sleep_ms(AGAIN_MS),
                Err(ENDED) => {
                    names = Names::new(p);
                    is_there = Path::new(&[NAME]).is_some_and(|name| names.finds(&name));
                    say!(p, "has its names again after a restart");
                }
                Err(e) => panic!("its names: {e}"),
            }
        }
        say!(
            p,
            "of {LOOKS} calls the longest look took {longest} ms, all of them {sum}, and the longest change {changed}"
        );
    }
    stay()
}
