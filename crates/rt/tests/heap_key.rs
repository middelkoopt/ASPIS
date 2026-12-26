// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a composite private key leaves in the heap (`aspis_rt::heap`; ADR
//! 0069, rule 5): nothing under the clearing allocator, and its primes under
//! a plain one. And how much heap a key service's two threads need.
//!
//! The process's allocator is the system's, except on a thread that a test
//! gives one of the heaps below.

#[path = "../../keys/tests/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN, RANDOMNESS_LEN, SEED_LEN,
};
use aspis_keys::job::Found;
use aspis_keys::scheme::Statement;
use aspis_keys::service::{Client, Keys, ROOT_PIECE, STAGED};
use aspis_keys::slot::SlotKey;
use aspis_keys::{Composite, PrivateKey, Purpose, Scheme, Slot};
use aspis_rt::heap::{Arenas, Clearing, ThreadPointer};
use aspis_x509::{RealmDomain, Serial, UnixTime, Validity};
use common::model::{DIGEST, World, settle};

/// The heap of a key service's main thread, which holds the open keys: the
/// program's own.
const MAIN: usize = aspis_keys::SERVER_HEAP;
/// What that thread has in its heap besides: its sessions, the records and what
/// a call takes. In QEMU the most was 1,414,299 octets with it, on 2026-12-26,
/// which is about 116,000 more than the test below finds.
const REST: usize = 120 << 10;
/// The heap of its other thread, which searches for primes.
const SEARCH: usize = aspis_keys::SEARCH_HEAP;

/// A heap of one thread, with what it has had at most.
struct Watched<A> {
    heap: A,
    live: AtomicUsize,
    most: AtomicUsize,
    /// The highest address given out, with the block's length.
    end: AtomicUsize,
}

impl<A> Watched<A> {
    const fn new(heap: A) -> Self {
        Self {
            heap,
            live: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            end: AtomicUsize::new(0),
        }
    }

    /// The most octets that were live at once, and how far from its start
    /// the arena was used.
    fn used(&self, start: usize) -> (usize, usize) {
        let end = self.end.load(Ordering::Relaxed);
        (self.most.load(Ordering::Relaxed), end - start)
    }

    fn made(&self, p: *mut u8, size: usize) {
        if !p.is_null() {
            let live = self.live.fetch_add(size, Ordering::Relaxed) + size;
            self.most.fetch_max(live, Ordering::Relaxed);
            self.end.fetch_max(p.addr() + size, Ordering::Relaxed);
        }
    }
}

// SAFETY: every call goes to `A`, which is a `GlobalAlloc`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Watched<A> {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on, here and below.
        let p = unsafe { self.heap.alloc(l) };
        self.made(p, l.size());
        p
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: as above.
        let p = unsafe { self.heap.alloc_zeroed(l) };
        self.made(p, l.size());
        p
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // SAFETY: as above.
        let q = unsafe { self.heap.realloc(p, l, new) };
        self.made(q, new);
        if !q.is_null() {
            self.live.fetch_sub(l.size(), Ordering::Relaxed);
        }
        q
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        self.live.fetch_sub(l.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { self.heap.dealloc(p, l) }
    }
}

type Arena<const N: usize> = Arenas<ThreadPointer, N, 0>;

static CLEARED: Watched<Clearing<Arena<MAIN>>> = Watched::new(Clearing::new(Arenas::new()));
static PLAIN: Watched<Arena<MAIN>> = Watched::new(Arenas::new());
static FOR_KEYS: Watched<Clearing<Arena<MAIN>>> = Watched::new(Clearing::new(Arenas::new()));
static FOR_ROOT: Watched<Clearing<Arena<MAIN>>> = Watched::new(Clearing::new(Arenas::new()));
static FOR_CHANGES: Watched<Clearing<Arena<MAIN>>> = Watched::new(Clearing::new(Arenas::new()));
static FOR_SLOT: Watched<Clearing<Arena<MAIN>>> = Watched::new(Clearing::new(Arenas::new()));
static FOR_SEARCH: Watched<Clearing<Arena<SEARCH>>> = Watched::new(Clearing::new(Arenas::new()));

/// Which heap a thread uses.
#[derive(Clone, Copy, PartialEq)]
enum Use {
    System,
    Cleared,
    Plain,
    Keys,
    Root,
    Changes,
    Slot,
    Search,
}

thread_local! {
    static USE: Cell<Use> = const { Cell::new(Use::System) };
}

/// Sends each thread's allocations to the heap it uses, and each block back
/// to where it came from.
struct Switch;

impl Switch {
    fn mine() -> &'static dyn GlobalAlloc {
        match USE.get() {
            Use::System => &System,
            Use::Cleared => &CLEARED,
            Use::Plain => &PLAIN,
            Use::Keys => &FOR_KEYS,
            Use::Root => &FOR_ROOT,
            Use::Changes => &FOR_CHANGES,
            Use::Slot => &FOR_SLOT,
            Use::Search => &FOR_SEARCH,
        }
    }

    fn owner(p: *mut u8) -> &'static dyn GlobalAlloc {
        let a = p.addr();
        if CLEARED.heap.inner().addresses()[0].contains(&a) {
            &CLEARED
        } else if PLAIN.heap.addresses()[0].contains(&a) {
            &PLAIN
        } else if FOR_KEYS.heap.inner().addresses()[0].contains(&a) {
            &FOR_KEYS
        } else if FOR_ROOT.heap.inner().addresses()[0].contains(&a) {
            &FOR_ROOT
        } else if FOR_CHANGES.heap.inner().addresses()[0].contains(&a) {
            &FOR_CHANGES
        } else if FOR_SLOT.heap.inner().addresses()[0].contains(&a) {
            &FOR_SLOT
        } else if FOR_SEARCH.heap.inner().addresses()[0].contains(&a) {
            &FOR_SEARCH
        } else {
            &System
        }
    }
}

// SAFETY: each block goes back to the allocator that made it, which its
// address tells.
unsafe impl GlobalAlloc for Switch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on, here and below.
        unsafe { Self::mine().alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { Self::mine().alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // SAFETY: as above.
        unsafe { Self::owner(p).realloc(p, l, new) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as above.
        unsafe { Self::owner(p).dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOCATOR: Switch = Switch;

/// Runs `f` with the calling thread's allocations in `heap`.
fn within<T>(heap: Use, f: impl FnOnce() -> T) -> T {
    USE.set(heap);
    let out = f();
    USE.set(Use::System);
    out
}

/// The committed test keys (`crates/x509/tests/data/keys.json`): each one's
/// private and public octets.
fn keys() -> Vec<(Vec<u8>, CompositeVerifyingKey)> {
    let text = include_str!("../../x509/tests/data/keys.json");
    let field = |name: &str| -> Vec<Vec<u8>> {
        text.split(&format!("\"{name}\": \""))
            .skip(1)
            .map(|rest| hex(rest.split('"').next().unwrap()))
            .collect()
    };
    let (private, public) = (field("private"), field("public"));
    assert_eq!((private.len(), public.len()), (14, 14));
    private
        .into_iter()
        .zip(public)
        .map(|(k, p)| (k, CompositeVerifyingKey::from_bytes(&p).unwrap()))
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Pieces of 16 octets of the seed ξ and of each prime, from its start, its
/// middle and its end, big-endian as the key's octets hold them and
/// little-endian as rsa's integers do.
fn pieces(private: &[u8]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(private.len(), PRIVATE_KEY_LEN);
    let mut out = Vec::new();
    for (name, part) in [
        ("the seed", &private[..32]),
        ("p", &private[32..224]),
        ("q", &private[224..]),
    ] {
        for at in [0, part.len() / 2, part.len() - 16] {
            let piece = part[at..at + 16].to_vec();
            let reversed = piece.iter().rev().copied().collect();
            out.push((format!("{name} at {at}"), piece));
            out.push((format!("{name} at {at}, reversed"), reversed));
        }
    }
    out
}

/// Which of the pieces an arena's memory holds.
fn found(arena: &std::ops::Range<usize>, pieces: &[(String, Vec<u8>)]) -> Vec<String> {
    let base = std::ptr::with_exposed_provenance::<u8>(arena.start);
    // SAFETY: a static's memory, always written, which only this thread's
    // allocations change.
    let octets = unsafe { std::slice::from_raw_parts(base, arena.len()) };
    pieces
        .iter()
        .filter(|(_, p)| octets.windows(16).any(|w| w == &p[..]))
        .map(|(n, _)| n.clone())
        .collect()
}

/// Loads a key, signs with it and drops it, all in `heap`. Gives what the
/// arena held of the key while it was live, and after.
fn sign_and_drop(heap: Use, arena: std::ops::Range<usize>) -> (Vec<String>, Vec<String>) {
    let (private, public) = keys().swap_remove(0);
    let pieces = pieces(&private);
    let key = within(heap, || {
        let key = CompositeSigningKey::from_bytes(&private, &public).unwrap();
        let signature = key.sign(b"message", b"", &[7; RANDOMNESS_LEN]).unwrap();
        public.verify(b"message", b"", &signature).unwrap();
        key
    });
    let live = found(&arena, &pieces);
    within(heap, || drop(black_box(key)));
    (live, found(&arena, &pieces))
}

#[test]
fn a_dropped_keys_primes_are_nowhere_in_the_heap() {
    let arena = CLEARED.heap.inner().addresses()[0].clone();
    let (live, after) = sign_and_drop(Use::Cleared, arena);
    // The search finds them while they are there.
    assert!(live.iter().any(|n| n.starts_with("p ")), "{live:?}");
    assert!(live.iter().any(|n| n.starts_with("q ")), "{live:?}");
    assert_eq!(after, Vec::<String>::new());
    assert_eq!(CLEARED.live.load(Ordering::Relaxed), 0);
}

#[test]
fn a_plain_allocator_keeps_them() {
    // Why the clearing one is needed. If this ever fails, rsa has begun to
    // clear what it frees.
    let (_, after) = sign_and_drop(Use::Plain, PLAIN.heap.addresses()[0].clone());
    assert!(!after.is_empty());
    println!("a plain allocator still held: {after:?}");
}

/// The certificate by which `genesis` vouches for `key`, as the service makes it.
fn certify(genesis: &CompositeSigningKey, key: &CompositeVerifyingKey) -> Vec<u8> {
    let realm = RealmDomain::parse("realm.example").unwrap();
    let at = UnixTime::new(1_798_000_000).unwrap();
    let statement = Statement {
        realm: &realm,
        key: &key.to_bytes(),
        at,
        validity: Validity::issued(at, 7 * 86_400).unwrap(),
        serial: &[5; Serial::LEN],
    };
    Composite::certify(genesis, &statement, &[9; RANDOMNESS_LEN]).unwrap()
}

/// Six live keys, and the genesis key while it certifies one of them. That
/// takes more than a signature by each does: the certificate is checked before
/// it leaves, and so three more public keys are open.
#[test]
fn seven_open_keys_and_a_certificate_fit_the_main_threads_heap() {
    let keys = keys();
    let start = FOR_KEYS.heap.inner().addresses()[0].start;
    let mut open = Vec::with_capacity(7);
    for (n, (private, public)) in keys.iter().take(7).enumerate() {
        within(Use::Keys, || {
            let key = CompositeSigningKey::from_bytes(private, public).unwrap();
            open.push(Box::new(key));
        });
        let live = FOR_KEYS.live.load(Ordering::Relaxed);
        println!(
            "{} keys: {live} octets live, at most and to {:?}",
            n + 1,
            FOR_KEYS.used(start)
        );
    }
    within(Use::Keys, || {
        for key in &open {
            let s = key.sign(b"message", b"", &[9; RANDOMNESS_LEN]).unwrap();
            assert!(key.verifying_key().verify(b"message", b"", &s).is_ok());
        }
    });
    let (most, reach) = FOR_KEYS.used(start);
    println!(
        "of each key, its own size, in a box here: {}",
        size_of::<CompositeSigningKey>()
    );
    println!("with a signature by each: at most {most} live, {reach} octets of the arena");
    let certificate = within(Use::Keys, || certify(&open[6], &keys[0].1).len());
    assert!(certificate > 0);
    let (with_it, reach) = FOR_KEYS.used(start);
    assert!(with_it > most, "the certificate took nothing");
    println!("with a certificate: at most {with_it} live, {reach} octets of the arena");
    within(Use::Keys, || open.drain(..).for_each(drop));
    // An eighth stays free beside the rest, in an arena without gaps.
    assert!(reach + REST < MAIN / 8 * 7, "{reach}");
}

/// The service itself, with six live keys, a root key's session and a spare: no
/// method of the session needs more than the heap has, and an eighth stays
/// free. `make` and `open` take the most. In QEMU, with one stored key beside
/// it, a root key's session had 454,912 octets live at the most, and reached
/// 482,784 into the arena (2026-12-26): 207 KB over what the node had without
/// it while the key is made or opened, and 165 KB while it is there.
#[test]
fn a_root_keys_session_fits_the_main_threads_heap() {
    const US: Client = Client(1);
    let stock = [
        "genesis", "node", "rpc-ca", "https-ca", "tree", "workload", "server", "root", "spare",
        "peer",
    ];
    let world = World::new(3);
    let found = |name: &str| {
        let key = common::key(name);
        Found {
            private: PrivateKey::copied(&key.private).unwrap(),
            public: Box::new(key.public.as_slice().try_into().unwrap()),
        }
    };
    world.sim().stock = stock.map(found).into();
    let start = FOR_ROOT.heap.inner().addresses()[0].start;
    let mut keys: Keys<World, Composite> = within(Use::Root, || world.start_with(true));
    let mut on = |what: &str, f: &mut dyn FnMut(&mut Keys<World, Composite>)| {
        // Only what this call takes, beside what is there.
        let live = FOR_ROOT.live.load(Ordering::Relaxed);
        FOR_ROOT.most.store(live, Ordering::Relaxed);
        within(Use::Root, || f(&mut keys));
        let (most, reach) = FOR_ROOT.used(start);
        println!("{what}: at most {most} live, {reach} octets of the arena so far");
        most
    };
    on("a node's keys", &mut |keys| {
        settle(keys);
        for purpose in Purpose::ALL.into_iter().skip(1) {
            keys.create(purpose).unwrap();
            settle(keys);
        }
        assert_eq!(keys.list().len(), 6);
    });
    let about = common::about_root();
    let mut most = on("make", &mut |keys| {
        keys.make_root(US, about).unwrap();
    });
    // The next search ends while the session is there.
    on("the next spare", &mut |keys| {
        settle(keys);
    });
    let mut all = |what: &str, f: &mut dyn FnMut(&mut Keys<World, Composite>)| {
        most = most.max(on(what, f));
    };
    all("sign", &mut |keys| {
        drop(keys.sign_with_root(US, &DIGEST).unwrap());
    });
    // Each writes the genesis slot, which is there plain and sealed then.
    all("another key of the node's", &mut |keys| {
        let abouts = keys.list().into_iter().filter_map(|k| k.about);
        let mut tree = abouts.filter(|a| a.purpose == Purpose::Tree);
        keys.destroy(&tree.next().unwrap().key).unwrap();
        settle(keys);
        keys.create(Purpose::Tree).unwrap();
        settle(keys);
        assert!(keys.status().root_key && keys.list().len() == 6);
    });
    all("seal", &mut |keys| keys.seal_root(US).unwrap());
    let (mut file, mut recovery) = (Vec::new(), [0; 32]);
    all("sealed", &mut |keys| {
        file = keys.sealed_root(US).unwrap().to_vec();
        recovery = *keys.root_recovery(US).unwrap();
    });
    let len = file.len() as u16;
    assert_eq!(len, 2_879);
    let fill = |keys: &mut Keys<World, Composite>| {
        for (n, piece) in file.chunks(ROOT_PIECE).enumerate() {
            keys.fill_root(US, (n * ROOT_PIECE) as u16, piece).unwrap();
        }
    };
    all("check", &mut |keys| {
        fill(keys);
        keys.check_root(US, len, &recovery).unwrap();
    });
    all("sign beside the file", &mut |keys| {
        drop(keys.sign_with_root(US, &DIGEST).unwrap());
    });
    all("end", &mut |keys| keys.end_root(US).unwrap());
    all("open", &mut |keys| {
        fill(keys);
        keys.open_root(US, len, &recovery).unwrap();
    });
    all("sign after an open", &mut |keys| {
        drop(keys.sign_with_root(US, &DIGEST).unwrap());
    });
    all("the end", &mut |keys| keys.end_root(US).unwrap());
    let (_, reach) = FOR_ROOT.used(start);
    println!("a root key's session: at most {most} live, {reach} octets of the arena");
    // Its records and the model's disk are in it, which are part of the rest.
    assert!(reach + REST < MAIN / 8 * 7, "{reach}");
    within(Use::Root, || drop((file, keys)));
}

/// Changes of keys leave gaps in the arena, so it needs more than what is live.
/// Seven eighths of it are enough for 200 changes, in the order in which
/// `aspis_keys::service` opens and closes keys, with a root key's session after
/// some of them, and with each write of the sealed genesis slot. If they
/// weren't, the test's process would end with "memory allocation of ... bytes failed".
#[test]
fn an_eighth_of_the_main_threads_heap_stays_free_after_many_changes_of_keys() {
    let mut state = 1_u64;
    let mut below = |n: usize| {
        // splitmix64
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    };
    let keys = keys();
    let (slot, slot_key) = longest_slot();
    let slot_key = SlotKey::new(&slot_key).unwrap();
    let start = FOR_CHANGES.heap.inner().addresses()[0].start;
    let key = |n: usize| {
        let (private, public) = &keys[n];
        Box::new(CompositeSigningKey::from_bytes(private, public).unwrap())
    };
    let sign = |key: &CompositeSigningKey| {
        drop(key.sign(b"message", b"", &[9; RANDOMNESS_LEN]).unwrap());
    };
    // What the thread holds besides: its sessions, and each key's row, which
    // changes with the key.
    const ROW: usize = 5 << 10;
    let eighth = within(Use::Changes, || vec![1u8; MAIN / 8]);
    let rest = within(Use::Changes, || vec![1u8; REST - 6 * ROW]);
    let mut open: Vec<_> = within(Use::Changes, || {
        (0..6).map(|n| (vec![1u8; ROW], key(n))).collect()
    });
    let genesis = 13;
    let mut sessions = 0;
    for _ in 0..200 {
        let (at, with) = (below(6), below(13));
        // The genesis slot, plain and sealed, with what was read back.
        let write_slot = || {
            let read_back = black_box(slot.clone());
            let is = Slot::decode(&read_back, slot_key).unwrap();
            assert!(is.encode(slot_key).unwrap().octets() == slot);
        };
        within(Use::Changes, || {
            let mut row = None;
            if below(2) == 0 {
                // `make_next`, `request` and `certify_node` for the next key.
                drop(key(with));
                row = Some(vec![1u8; ROW]);
                let next = key(with);
                assert!(Composite::request(&next, &[9; RANDOMNESS_LEN]).is_some());
                sign(&next);
            }
            certify(&key(genesis), &keys[with].1);
            sign(&open[below(6)].1);
            // `switch_key`, or `destroy` and then `create`.
            write_slot();
            drop(open.swap_remove(at));
            if row.is_some() {
                drop(key(with));
            }
            open.push((row.unwrap_or_else(|| vec![1u8; ROW]), key(with)));
            write_slot();
            certify(&key(genesis), &keys[with].1);
            // A root key, made or opened: its octets, two public keys, what is
            // staged, its file, and the file that `check` or `open` decodes.
            if below(4) == 0 {
                const FILE: usize = 2_879;
                let staged = (below(2) == 0).then(|| vec![1u8; STAGED]);
                let octets = [448, 2_350, 1_216, FILE].map(|len| vec![1u8; len]);
                let root = key(with);
                sign(&root);
                sign(&open[below(6)].1);
                drop(vec![1u8; FILE]);
                write_slot();
                sign(&root);
                drop((staged, octets, root));
                sessions += 1;
            }
        });
    }
    let (most, reach) = FOR_CHANGES.used(start);
    assert!(sessions > 20, "{sessions} sessions of a root key");
    println!("200 changes: at most {most} live, with the eighth, {reach} octets of the arena");
    within(Use::Changes, || drop((open, rest, eighth)));
    assert_eq!(FOR_CHANGES.live.load(Ordering::Relaxed), 0);
}

/// The golden slot with 8 keys, 16 former identities and an emergency key, and
/// the tests' slot key (`crates/keys/tests/common/model.rs`).
fn longest_slot() -> (Vec<u8>, [u8; 32]) {
    let golden = include_str!("../../keys/tests/data/golden.txt");
    let slot = golden.lines().find_map(|l| l.strip_prefix("slot-next "));
    (
        hex(slot.unwrap()),
        std::array::from_fn(|i| 0x21 + 3 * i as u8),
    )
}

/// The genesis slot is sealed, so a write has it plain and sealed at once, and
/// a read too. A write whose answer was lost has besides what it reads back.
/// With 8 keys, 16 former identities and an emergency key that is still a small
/// part of what a certificate takes, and no slot is written during one.
#[test]
fn a_sealed_slot_takes_less_than_a_certificate() {
    let (octets, key) = longest_slot();
    let key = SlotKey::new(&key).unwrap();
    let start = FOR_SLOT.heap.inner().addresses()[0].start;
    within(Use::Slot, || {
        let slot = Slot::decode(&octets, key).unwrap();
        assert!(slot.encode(key).unwrap().octets() == octets);
    });
    let (once, _) = FOR_SLOT.used(start);
    within(Use::Slot, || {
        let slot = Slot::decode(&octets, key).unwrap();
        let read_back = black_box(octets.clone());
        assert!(slot.encode(key).unwrap().octets() == read_back);
    });
    let (most, reach) = FOR_SLOT.used(start);
    println!(
        "a slot of {} octets: at most {once} live, and {most} with one that was read back, {reach} octets of the arena",
        octets.len()
    );
    assert_eq!(FOR_SLOT.live.load(Ordering::Relaxed), 0);
    // One of its keys takes 158,824 octets, and a certificate 290,000.
    assert!(most > 3 * octets.len(), "it had nothing at once");
    assert!(reach < REST / 2, "{reach}");
}

#[test]
fn a_prime_search_fits_the_searching_threads_heap() {
    let start = FOR_SEARCH.heap.inner().addresses()[0].start;
    for n in 1..=4u8 {
        let mut seed = [0; SEED_LEN];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = n.wrapping_mul(31).wrapping_add(i as u8) | 1;
        }
        let private = within(Use::Search, || {
            *CompositeSigningKey::generate(&seed).unwrap().to_bytes()
        });
        let arena = FOR_SEARCH.heap.inner().addresses()[0].clone();
        assert_eq!(found(&arena, &pieces(&private)), Vec::<String>::new());
        println!("search {n}: at most and to {:?}", FOR_SEARCH.used(start));
    }
    let (_, reach) = FOR_SEARCH.used(start);
    assert!(reach < SEARCH / 4 * 3, "{reach}");
}
