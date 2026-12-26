// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service that checks people (C39a; ADR 0078, rule 6), with its
//! directories in the node's store ([`crate::kept`]). It is a build of its own,
//! `name-service-people`, since it has a heap. **No production image has it:**
//! only stored directories have IDs that a policy can name, and no node has a
//! policy decision point yet.
//!
//! The check is `aspis-checked-names`', tested on the host. This gives it what
//! it needs of the node:
//!
//! | Capability | What for |
//! |---|---|
//! | [`PDP`] | Grant on the policy decision point: `decide`, `follow`, `place` |
//! | [`TIME`] | Grant on the time service: `read` |
//! | `entropy` | Its grant for the IDs of directories, for the check's words too |
//!
//! The variable [`SERVICES`] has the servers of the node that `/services`
//! names, with commas in between.
//!
//! **It starts without the policy decision point and the time service**
//! (`start_without` in its entry; ADR 0073, rule 3), and calls them only when
//! somebody shows a token or a directory changes. Clients whose grant has the
//! role `aspis_names::server::TRUSTED_ROLE` have their names whatever becomes of
//! the two, and never wait for them longer than one turn may take
//! (`aspis_checked_names::limits`).

use alloc::{vec, vec::Vec};

use aspis_call::limits::Table;
use aspis_checked_names::{
    Checked, Here, Told,
    limits::{BOUNDS, CHANGE_MS},
};
use aspis_driver::{Log, Process, say};
use aspis_enforce::{Node, client};
use aspis_names::services::Services;
use aspis_object_id::well_known;
use aspis_random::DRAW;
use aspis_rt::{
    heap::{Arenas, Counted, Heap},
    kernel::Memory,
    testing::stack_used,
    window::{Copier, Rw},
};
use aspis_session::{Buffer, Kernel as _, Long, LongParts, Rt, shown::BODY_LEN};
use aspis_token::Now;
use idl_rt::kernel::Slot;

use crate::{TREE, authority, kept};

const PDP: &str = "pdp";
const TIME: &str = "time";
const SERVICES: &str = "SERVICES";

/// For the tokens, what each session rests on, and where the directories are.
/// A page of it is taken when it is first touched.
const HEAP_LEN: usize = 1 << 20;
#[global_allocator]
static HEAP: Counted<Heap<HEAP_LEN, 0>> = Counted::new(Heap::new(Arenas::new()));

/// How long the entropy service may take for a word.
const WORD_MS: u64 = 5_000;

const fn pages(octets: usize) -> u64 {
    octets.div_ceil(4_096) as u64
}

/// The session of the policy decision point, with what its long messages need.
fn decides<'p>(p: &mut Process<'p, '_>) -> client::Client<'p, Rt> {
    let at = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages(client::BODY), &at) {
        panic!("no memory for a question: {e:?}");
    }
    let area = p.addresses(pages(client::BODY));
    let window = match Rw::map_in(area, Memory::from(Slot(at.address)), 0) {
        Ok(window) => window,
        Err((_, e)) => panic!("can't map a question's memory: {e:?}"),
    };
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
        Ok(buffer) => buffer,
        Err(e) => panic!("no buffer for a question: {e:?}"),
    };
    let long = Long {
        copier: Copier::new(p.addresses(pages(client::ROOM) + 1)),
        answer: vec![0; client::ROOM].leak(),
        out: Some(out),
    };
    client::Client::placing(p.caller.clone(), p.named(PDP), long)
}

/// The count, the date and the words of the check. It says what the program has
/// of its heap and its stack too, since the check asks it at each bind.
struct Clock<N> {
    clock: N,
    log: Log,
    /// 5 s, in counts.
    pause: u64,
    heap: usize,
    stack: u64,
    next: u64,
}

impl<N: Node> Clock<N> {
    /// Once in 5 s, since it reads all of the stack, and again when it is more
    /// by a page.
    fn look(&mut self) {
        let now = self.now();
        if now < self.next {
            return;
        }
        self.next = now + self.pause;
        let (heap, stack) = (HEAP.most(), stack_used().unwrap_or(0));
        if heap >= self.heap + 4_096 || stack >= self.stack + 4_096 {
            (self.heap, self.stack) = (heap, stack);
            self.log.say(format_args!(
                "at most {heap} octets of heap and {stack} of stack"
            ));
        }
    }
}

impl<N: Node> Node for Clock<N> {
    fn now(&self) -> u64 {
        self.clock.now()
    }

    fn date(&mut self) -> Option<Now> {
        self.look();
        self.clock.date()
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.clock.random()
    }
}

/// Serves until something stops the server, or it has to end itself.
#[inline(never)]
pub fn serve(p: &mut Process<'_, '_>) {
    let Some(tree) = TREE.take() else {
        panic!("the tree was taken before");
    };
    tree.start_waiting(p.caller.kernel.now());
    let node = authority::known(p).and_then(well_known::node_object);
    let Some(node) = node else {
        say!(p, "nobody knows yet which node this is");
        return;
    };
    let eventcounts = kept::eventcounts(p);
    let mut server = kept::Server::new(p);
    let (kernel, timing) = (p.caller.kernel, p.caller.timing);
    let told = Told::new(kernel, timing, decides(p));
    let room = LongParts {
        copier: Copier::new(p.addresses(pages(BODY_LEN) + 1)),
        room: vec![0; BODY_LEN].leak(),
        // No answer of this service is long.
        buffers: &mut [],
        loans: &mut [],
        shares: Table {
            total: 0,
            floor: 0,
            max: 0,
        },
    };
    server.long = Some(room);
    let runs: Vec<&str> = p.text(SERVICES).split(',').collect();
    let services = Services::new(timing, |name| runs.contains(&name));
    let backing = kept::backing(p).changes_within_ms(CHANGE_MS);

    let mut entropy =
        aspis_random::Service::new(p.caller, p.named(kept::ENTROPY), DRAW, "names", ());
    let random = move || {
        let mut word = [0; 16];
        let by = entropy.within(WORD_MS);
        entropy.generate(&mut word, by).ok().map(|()| word)
    };
    let clock = Clock {
        clock: client::Clock::new(p.caller.clone(), p.named(TIME), random),
        log: p.log(),
        pause: timing.counts(5_000_000_000),
        heap: 0,
        stack: 0,
        next: 0,
    };
    let here = Here {
        timing,
        node,
        bounds: BOUNDS,
    };
    let Some(check) = Checked::new(here, clock, &told) else {
        panic!("no word from the entropy service");
    };
    let names = server.start(p, check);
    kept::run(p, (tree, eventcounts), names, backing, |directories| {
        directories.followed_by(&told).with_services(services)
    });
}
