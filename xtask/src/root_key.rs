// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the boot test's row `keys-root-memory` looks for (C35; ADR 0086, rules
//! 8 and 16 to 18): the octets of two realms' root keys, and of the recovery
//! keys that open the file of one, in the machine's memory, on both disks and
//! in the log.
//!
//! - **The root keys** are of the committed stock, and the log names each by
//!   its public key's digest. The stock is in the test build's image too, and so
//!   in memory and on the boot disk. A find that is a piece of a whole entry
//!   there, beside public octets, isn't counted.
//! - **The recovery keys** are random. `roots` keeps the complement of each
//!   behind a marker, so that nothing has to say them
//!   (`programs/test-entry/src/keys/roots.rs`). It has one copy in the open
//!   while it needs the key, behind a tag. **Every other copy is somebody's who
//!   didn't clear it:** `roots` clears its stack before the memory is written
//!   down, and the key service has just had the key in a message.
//!
//! **The emergency secret isn't looked for.** Nothing outside the service has
//! it, and nothing can say it: `crates/rt/tests/root_key_stack.rs` looks for
//! what it leaves, on the host.

use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use aspis_crypto::hash::sha3_256;

use crate::X509_TEST_KEYS;
use crate::boot_test::shows;
use crate::ksyms::hex;
use crate::phrase::Secrets;

/// The machine's memory while `roots` holds its root key.
const OPEN: &str = "open.mem";
/// The same after the last session with a root key has ended.
const ENDED: &str = "ended.mem";
/// The boot disk and the second one.
const DISKS: [&str; 2] = ["store.img", "scratch.img"];

/// The client that is stopped, and the one that saves its key: what the log
/// says before the digest, and what a find of theirs is called.
const CLIENTS: [(&str, &str); 2] = [
    ("leaves: its root key is ", LEFT),
    ("roots: its root key is ", SAVED),
];
const LEFT: &str = "the root key of the client that was stopped";
const SAVED: &str = "the root key that was saved";
const FIRST_RECOVERY: &str = "the recovery key of the first seal";
const RECOVERY: &str = "the recovery key";
const HELD: &str = "the recovery key where the client keeps it";
const MARKER: &str = "the marker";

/// The complement of the marker, as the client's program has it.
const NOT_MARKER: &[u8; 16] = b"ASPIS-RECOVERY-K";

/// What is right before the one copy of the recovery key that the client keeps
/// in the open.
const TAG: &[u8; 16] = b"ROOTS KEEPS THIS";

/// How many octets of a key are looked for at a time.
const PIECE: usize = 16;
/// How many public octets beside a find show that it is the stock's.
const BESIDE: usize = 32;

/// How many places of one file are named at the most.
const MOST: usize = 12;

/// What was found, and where.
type Finds = Vec<(&'static str, u64)>;

/// One key of the stock.
struct Key {
    private: Vec<u8>,
    public: Vec<u8>,
}

/// The stock, in its order.
fn stock() -> Vec<Key> {
    let field = |name: &str| -> Vec<Vec<u8>> {
        let before = format!("\"{name}\": \"");
        let each = X509_TEST_KEYS.split(&before).skip(1);
        let digits = each.map(|rest| rest.split('"').next().unwrap_or_default().to_string());
        digits.map(|d| octets(&d)).collect()
    };
    let keys = field("private").into_iter().zip(field("public"));
    keys.map(|(private, public)| Key { private, public })
        .collect()
}

/// The committed stock of keys, from which a test build's key service takes
/// every key. It is in the test image too, so the search has to tell its copy
/// from one that the service made.
pub struct Stock(Vec<Key>);

impl Stock {
    pub fn new() -> Stock {
        Stock(stock())
    }

    /// Which key has a public half with this SHA3-256 digest.
    pub fn by_digest(&self, digest: &str) -> Result<usize, String> {
        let is = |k: &Key| hex(&sha3_256(&k.public)) == digest;
        let at = self.0.iter().position(is);
        at.ok_or(format!("{digest} is no key of the stock"))
    }

    /// Adds the pieces of a private key to what is looked for.
    pub fn look_for(&self, n: usize, what: &'static str, secrets: &mut Secrets) {
        let each = pieces(&self.0[n].private);
        each.into_iter().for_each(|p| secrets.whole(what, p));
    }

    pub fn private(&self, n: usize) -> &[u8] {
        &self.0[n].private
    }

    /// Whether the find at `at` is a piece of the stock itself: the whole
    /// private key is around it, and before it the public octets of the key
    /// before, or behind it its own.
    ///
    /// **One side is enough,** since the image's pages may lie anywhere in the
    /// memory, and an entry may be on two of them.
    pub fn has_there(&self, n: usize, file: &Path, at: u64) -> Result<bool, String> {
        let Key { private, public } = &self.0[n];
        let last = n.checked_sub(1).map(|n| &self.0[n].public);
        let last = last.map(|p| [&p[p.len() - BESIDE..], private].concat());
        let own = [private, &public[..BESIDE]].concat();
        for place in places() {
            // The piece that begins at `place`, with all of the key before it
            // or behind it.
            if let Some(last) = &last
                && let Some(from) = at.checked_sub((BESIDE + place) as u64)
                && around(file, from, BESIDE + place + PIECE)? == last[..BESIDE + place + PIECE]
            {
                return Ok(true);
            }
            if around(file, at, own.len() - place)? == own[place..] {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn octets(digits: &str) -> Vec<u8> {
    let octet = |at| u8::from_str_radix(&digits[at..at + 2], 16).expect("hexadecimal digits");
    (0..digits.len()).step_by(2).map(octet).collect()
}

/// Where the pieces of a private key begin: the start, the middle and the end
/// of the seed and of both primes.
fn places() -> impl Iterator<Item = usize> {
    let parts = [(0, 32), (32, 192), (224, 192)];
    parts
        .into_iter()
        .flat_map(|(from, len)| [0, len / 2, len - PIECE].map(|at| from + at))
}

/// The pieces of a private key, as its octets have them and in the reverse
/// order, in which a number's limbs lie in memory.
fn pieces(private: &[u8]) -> Vec<Vec<u8>> {
    let of = |at: usize| private[at..at + PIECE].to_vec();
    places().flat_map(|at| both_ways(of(at))).collect()
}

fn both_ways(piece: Vec<u8>) -> [Vec<u8>; 2] {
    let reversed = piece.iter().rev().copied().collect();
    [piece, reversed]
}

/// What the run had, by which each find is judged.
struct Wanted {
    stock: Stock,
    /// Which key of the stock each of [`CLIENTS`] had.
    roots: [usize; 2],
    /// The first seal's recovery key and the second one's, once they are known.
    recovery: Option<[Vec<u8>; 2]>,
}

impl Wanted {
    fn new(seen: &str) -> Result<Wanted, String> {
        let stock = Stock::new();
        let of = |(says, _): (&str, &str)| {
            let digest = seen.split(says).nth(1).and_then(|r| r.get(..64));
            stock.by_digest(digest.ok_or(format!("no \"{says}\" with a digest"))?)
        };
        let roots = [of(CLIENTS[0])?, of(CLIENTS[1])?];
        if roots[0] == roots[1] {
            return Err("both clients had one root key".into());
        }
        Ok(Wanted {
            stock,
            roots,
            recovery: None,
        })
    }

    /// Reads the recovery keys behind the marker in a memory. Every copy of
    /// what the client keeps there has to say the same.
    fn learn(&mut self, memory: &Path) -> Result<(), String> {
        let mut marker = Secrets::new();
        marker.whole(MARKER, complement(NOT_MARKER));
        let mut said = BTreeSet::new();
        for (_, at) in find(&marker, memory)? {
            let there = around(memory, at + PIECE as u64, 64)?;
            said.insert(complement(&there));
        }
        let mut said = said.into_iter();
        match (said.next(), said.next()) {
            (Some(keys), None) if keys.len() == 64 => {
                let (first, second) = keys.split_at(32);
                if first == second {
                    return Err("both seals gave one recovery key".into());
                }
                self.recovery = Some([first.to_vec(), second.to_vec()]);
                Ok(())
            }
            (None, _) => Err("no marker, so nobody knows the recovery keys".into()),
            _ => Err("the client's copies of the recovery keys differ".into()),
        }
    }

    /// Each secret of the run, and what it is.
    fn secrets(&self) -> Vec<(&'static str, &[u8])> {
        let roots = CLIENTS.iter().zip(self.roots);
        let roots = roots.map(|((_, what), n)| (*what, self.stock.private(n)));
        let recovery = self
            .recovery
            .iter()
            .flat_map(|[first, second]| [(FIRST_RECOVERY, &first[..]), (RECOVERY, &second[..])]);
        roots.chain(recovery).collect()
    }

    /// What of them is in `file`, and where, and how many finds are the
    /// stock's.
    fn found(&self, file: &Path) -> Result<(Finds, usize), String> {
        let mut all = Secrets::new();
        for (what, octets) in self.secrets() {
            let pieces = match octets.len() {
                32 => {
                    let halves = octets.chunks(PIECE).map(<[u8]>::to_vec);
                    halves.flat_map(both_ways).collect()
                }
                _ => pieces(octets),
            };
            pieces.into_iter().for_each(|p| all.whole(what, p));
        }
        let mut found = find(&all, file)?;
        let before = found.len();
        let mut failed = None;
        found.retain(|(what, at)| match self.is_stock(what, file, *at) {
            Ok(is) => !is,
            Err(e) => {
                failed = Some(e);
                true
            }
        });
        let stock = before - found.len();
        for (what, at) in &mut found {
            if *what == RECOVERY && self.is_held(file, *at)? {
                *what = HELD;
            }
        }
        failed.map_or(Ok((found, stock)), Err)
    }

    /// Whether the half of the recovery key at `at` is of the copy behind the
    /// tag.
    fn is_held(&self, file: &Path, at: u64) -> Result<bool, String> {
        let Some([_, key]) = &self.recovery else {
            return Ok(false);
        };
        let held = [&TAG[..], key].concat();
        for place in [PIECE, 2 * PIECE] {
            if let Some(from) = at.checked_sub(place as u64)
                && around(file, from, held.len())? == held
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the find at `at` is a piece of the stock itself.
    fn is_stock(&self, what: &str, file: &Path, at: u64) -> Result<bool, String> {
        match CLIENTS.iter().position(|(_, w)| *w == what) {
            Some(who) => self.stock.has_there(self.roots[who], file, at),
            None => Ok(false),
        }
    }
}

fn complement(octets: &[u8]) -> Vec<u8> {
    octets.iter().map(|o| !o).collect()
}

pub fn find(what: &Secrets, file: &Path) -> Result<Finds, String> {
    let found = fs::File::open(file).and_then(|f| what.find(f));
    found.map_err(|e| format!("{}: {e}", file.display()))
}

/// So many octets of a file from `at` on, or as many as it has.
fn around(file: &Path, at: u64, len: usize) -> Result<Vec<u8>, String> {
    let read = || {
        let mut f = fs::File::open(file)?;
        f.seek(SeekFrom::Start(at))?;
        let mut octets = Vec::new();
        f.take(len as u64).read_to_end(&mut octets)?;
        Ok(octets)
    };
    read().map_err(|e: std::io::Error| format!("{}: {e}", file.display()))
}

/// What is wrong with what was `found` in a memory outside the stock.
///
/// - **While the key that was saved is open,** it is there, and so is the
///   client's copy of its recovery key. Otherwise the search is no good. No
///   other copy is there, though the service has just had one in a message. The
///   key of the client that was stopped is gone by then.
/// - **After the last session** nothing is there.
fn wrong(found: &[(&str, u64)], open: bool) -> Vec<String> {
    let allowed = |what: &str| open && [SAVED, HELD].contains(&what);
    let bad = found.iter().filter(|(what, _)| !allowed(what));
    let mut bad: Vec<String> = bad.map(|(w, at)| format!("{w} at {at:#x}")).collect();
    let more = bad.len().saturating_sub(MOST);
    if more > 0 {
        bad.truncate(MOST);
        bad.push(format!("and {more} more"));
    }
    for must in [SAVED, HELD] {
        if open && !found.iter().any(|(what, _)| *what == must) {
            bad.push(format!("not {must}, so the search is no good"));
        }
    }
    bad
}

/// Whether the run that showed `seen`, and left its files in `dir`, left
/// nothing of a root key or of a recovery key. `also` looks through the same
/// two memories, by their names, for something else. Then they are removed.
pub fn nowhere(
    seen: &str,
    dir: &Path,
    also: impl FnOnce([&str; 2]) -> Result<(), String>,
) -> Result<(), String> {
    let judged = judge(seen, dir);
    let judged = judged.and(also([OPEN, ENDED]));
    for memory in [OPEN, ENDED] {
        let _ = fs::remove_file(dir.join(memory));
    }
    judged
}

fn judge(seen: &str, dir: &Path) -> Result<(), String> {
    let mut wanted = Wanted::new(seen)?;
    wanted.learn(&dir.join(OPEN))?;
    let mut bad = Vec::new();
    for file in [OPEN, ENDED].into_iter().chain(DISKS) {
        let (found, stock) = wanted.found(&dir.join(file))?;
        let count = |of: &str| found.iter().filter(|(what, _)| *what == of).count();
        eprintln!(
            "xtask: {file}: {} pieces of the root key that was stopped, {} of the one that was \
             saved, {} of the recovery key where the client keeps it, {} of recovery keys \
             elsewhere, and {stock} of the test build's stock",
            count(LEFT),
            count(SAVED),
            count(HELD),
            count(FIRST_RECOVERY) + count(RECOVERY),
        );
        // Every place but the second disk has the image, with the stock in it.
        if stock == 0 && file != DISKS[1] {
            bad.push(format!("{file}: no stock, so the search is no good"));
        }
        let is = wrong(&found, file == OPEN);
        bad.extend(is.into_iter().map(|b| format!("{file}: {b}")));
    }
    for (what, key) in wanted.secrets() {
        if let Some(line) = shows(seen, key) {
            bad.push(format!("the log has {what}: \"{line}\""));
        }
    }
    match bad.is_empty() {
        true => Ok(()),
        false => Err(bad.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const KEYS: [&[u8; 32]; 2] = [
        b"one recovery key of 32 octets, 1",
        b"another one, as long as the 1st.",
    ];

    /// A run's files, in a directory of their own.
    struct Run {
        dir: PathBuf,
        seen: String,
        stock: Vec<Key>,
    }

    /// The keys that the clients have here.
    const ROOTS: [usize; 2] = [2, 3];

    impl Run {
        /// One in which nothing is wrong.
        fn good(name: &str) -> Run {
            let dir = format!("aspis-root-key-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(dir);
            fs::create_dir_all(&dir).unwrap();
            let stock = stock();
            let said = CLIENTS.iter().zip(ROOTS).map(|((says, _), n)| {
                let digest = hex(&sha3_256(&stock[n].public));
                format!("user:8c: {says}{digest}\r\nand more\r\n")
            });
            let seen = said.collect();
            let run = Run { dir, seen, stock };
            let open = [run.kept(), run.private(1)[40..].to_vec(), held()];
            run.put(OPEN, &open.concat());
            run.put(ENDED, &run.kept());
            run.put(DISKS[0], &[]);
            fs::write(run.dir.join(DISKS[1]), [0; 4096]).unwrap();
            run
        }

        /// The octets of the root key that a client had.
        fn private(&self, who: usize) -> &[u8] {
            &self.stock[ROOTS[who]].private
        }

        /// The stock, as the image has it.
        fn image(&self) -> Vec<u8> {
            let each = self.stock.iter();
            each.flat_map(|k| [&k.private[..], &k.public].concat())
                .collect()
        }

        /// What the client keeps.
        fn kept(&self) -> Vec<u8> {
            complement(&[&NOT_MARKER[..], KEYS[0], KEYS[1]].concat())
        }

        /// Writes a file that has the stock, and `more`.
        fn put(&self, file: &str, more: &[u8]) {
            let octets = [&[0x5a; 77], &self.image()[..], &[0; 99], more, &[0; 99]].concat();
            fs::write(self.dir.join(file), octets).unwrap();
        }

        fn judge(&self) -> Result<(), String> {
            judge(&self.seen, &self.dir)
        }
    }

    /// The recovery key as the client keeps it.
    fn held() -> Vec<u8> {
        [&TAG[..], KEYS[1]].concat()
    }

    impl Drop for Run {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_run_that_leaves_nothing_is_good() {
        let run = Run::good("good");
        assert_eq!(run.judge(), Ok(()));
        // An entry of the stock on two pages that are apart.
        let entry = 416 + 2_350;
        for at in [1, 20, 200, 300, 415, 416, 500] {
            let image = run.image();
            let (one, other) = image.split_at(ROOTS[1] * entry + at);
            run.put(ENDED, &[one, &[0x5a; 50], other, &run.kept()[..]].concat());
            assert_eq!(run.judge(), Ok(()), "{at}");
        }
        let there = |memories: [&str; 2]| {
            assert!(memories.iter().all(|m| run.dir.join(m).exists()));
            Ok(())
        };
        assert_eq!(nowhere(&run.seen, &run.dir, there), Ok(()));
        assert!(!run.dir.join(OPEN).exists() && !run.dir.join(ENDED).exists());
        assert!(run.dir.join(DISKS[0]).exists());
    }

    #[test]
    fn every_piece_is_found_in_every_place() {
        let run = Run::good("pieces");
        let mut all: Vec<Vec<u8>> = [0, 1]
            .iter()
            .flat_map(|&who| pieces(run.private(who)))
            .collect();
        assert_eq!(all.len(), 36);
        for key in KEYS {
            all.extend(key.chunks(16).flat_map(|half| both_ways(half.to_vec())));
        }
        for piece in &all {
            run.put(ENDED, &[&run.kept()[..], piece].concat());
            let why = run.judge().unwrap_err();
            assert!(why.starts_with("ended.mem: the "), "{why}");
        }
        run.put(ENDED, &run.kept());
        for piece in [&all[0], &all[35], &all[36], &all[43]] {
            run.put(DISKS[0], piece);
            assert!(run.judge().unwrap_err().starts_with("store.img: the "));
            run.put(DISKS[0], &[]);
            fs::write(run.dir.join(DISKS[1]), [&[0; 512][..], piece].concat()).unwrap();
            assert!(run.judge().unwrap_err().starts_with("scratch.img: the "));
            fs::write(run.dir.join(DISKS[1]), [0; 512]).unwrap();
        }
        assert_eq!(run.judge(), Ok(()));
    }

    /// What the service has of a key is a copy of the private octets, whatever
    /// lies beside it.
    #[test]
    fn a_whole_private_key_away_from_the_stock_is_found() {
        let run = Run::good("whole");
        for who in [0, 1] {
            run.put(ENDED, &[&run.kept(), run.private(who)].concat());
            let why = run.judge().unwrap_err();
            assert_eq!(why.matches("ended.mem: ").count(), 9, "{why}");
            // Of many places the first ones are named.
            run.put(
                ENDED,
                &[&run.kept(), &run.private(who).repeat(2)[..]].concat(),
            );
            let why = run.judge().unwrap_err();
            assert_eq!(why.matches("ended.mem: ").count(), 13, "{why}");
            assert!(why.ends_with("ended.mem: and 6 more"), "{why}");
            // Another key's public octets behind it are no entry of the stock.
            let other = &run.stock[9].public;
            run.put(ENDED, &[&run.kept(), run.private(who), other].concat());
            assert!(run.judge().is_err());
        }
    }

    #[test]
    fn the_memory_with_an_open_key_shows_that_the_search_is_good() {
        let run = Run::good("open");
        let (kept, key) = (run.kept(), run.private(1).to_vec());
        for (what, more) in [
            ("no root key", [&kept, &held()[..]].concat()),
            ("no recovery key", [&kept, &key[..]].concat()),
            ("one that isn't kept", [&kept, &KEYS[1][..], &key].concat()),
            (
                "the first half of another copy",
                [&kept, &held()[..], &key, &KEYS[1][..16]].concat(),
            ),
            (
                "the second half of another copy",
                [&kept, &held()[..], &key, &KEYS[1][16..]].concat(),
            ),
            (
                "the first seal's",
                [&kept, &held()[..], &key, KEYS[0]].concat(),
            ),
            (
                "the first seal's behind the tag",
                [&kept, &held()[..], &key, TAG, KEYS[0]].concat(),
            ),
            (
                "the stopped one's",
                [&kept, &held()[..], &key, &run.private(0)[..40]].concat(),
            ),
            ("no marker", [&held()[..], &key].concat()),
            (
                "another one behind a marker",
                [&kept, &held()[..], &key, &kept[..32], &[7; 60]].concat(),
            ),
        ] {
            run.put(OPEN, &more);
            assert!(run.judge().is_err(), "{what}");
        }
        run.put(OPEN, &[&kept, &held()[..], &key, &kept].concat());
        assert_eq!(run.judge(), Ok(()));
        // After the last session the client keeps none.
        run.put(ENDED, &[kept, held()].concat());
        assert!(run.judge().is_err());
        // A memory without the image is none.
        fs::write(run.dir.join(ENDED), [0; 4096]).unwrap();
        assert!(run.judge().is_err());
    }

    #[test]
    fn a_log_with_a_key_or_without_its_name_is_found() {
        let mut run = Run::good("log");
        let good = run.seen.clone();
        let key = run.private(0)[100..108].to_vec();
        run.seen = format!("{good}x {}\r\n", hex(&key));
        assert!(run.judge().unwrap_err().starts_with("the log has "));
        run.seen = format!("{good}recovery: {:?}\r\n", KEYS[0]);
        assert!(run.judge().unwrap_err().starts_with("the log has "));
        for says in CLIENTS.map(|(says, _)| says) {
            run.seen = good.replace(says, "");
            assert!(run.judge().is_err(), "{says}");
        }
        run.seen = good.replacen("9", "8", 1);
        assert!(run.judge().is_err());
    }

    #[test]
    fn the_marker_is_the_programs() {
        let source = include_str!("../../programs/test-entry/src/keys/roots.rs");
        let not = std::str::from_utf8(NOT_MARKER).unwrap();
        assert!(source.contains(&format!("b\"{not}\"")));
        let tag = std::str::from_utf8(TAG).unwrap();
        assert!(source.contains(&format!("b\"{tag}\"")));
        for (says, _) in CLIENTS {
            let (of, says) = says.split_once(": ").unwrap();
            let source = match of {
                "roots" => source,
                _ => include_str!("../../programs/test-entry/src/keys/leaves.rs"),
            };
            assert!(source.contains(&format!("\"{says}{{}}\"")), "{of}");
        }
        // The stock has what the service's build takes of it: 12 keys.
        assert!(stock().len() >= 12);
        assert!(stock().iter().all(|k| k.private.len() == 416));
    }
}
