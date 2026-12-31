// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether the picture of the screen is what the guest wrote, pixel by pixel:
//! the boot test's rows `pictures*`, which run by their names alone.
//!
//! The guest writes into the framebuffer with no cache, and QEMU reads it
//! through the host's. In emulation both are the same program. On Apple's
//! hypervisor they aren't, so an old pixel could stay in a cache. The test
//! kernel (`kernel/src/testing/pictures.rs`) makes one change after the other,
//! small ones and whole screens, and says when each is written. This side takes
//! the picture at once and compares all of it with what was ever drawn.
//!
//! **A clean result is "none in N", not "never".** A pixel that is wrong is
//! looked at again for [`PATIENCE`], and the report says whether it became right
//! by itself.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::ppm::Ppm;
use crate::qemu::{self, Options, Qemu};

#[path = "../../kernel/src/testing/pictures/change.rs"]
mod change;

/// What a row of the boot test asks for.
#[derive(Clone, Copy, Debug)]
pub struct Pictures {
    pub count: u32,
    /// This many threads of xtask's use the host's caches and cores meanwhile.
    pub load: usize,
}

/// How long the guest may take for one change: a whole screen in emulation on a
/// slow host.
const EACH: Duration = Duration::from_secs(30);
/// How long a wrong pixel may stay before it counts as one that stays.
const PATIENCE: Duration = Duration::from_secs(2);

/// The screen as it must be.
struct Model {
    width: u32,
    pixels: Vec<[u8; 3]>,
}

impl Model {
    fn apply(&mut self, n: u32) -> change::Change {
        let height = self.pixels.len() as u32 / self.width;
        let at = change::change(n, self.width, height);
        for y in at.y..at.y + at.h {
            for x in at.x..at.x + at.w {
                self.pixels[(y * self.width + x) as usize] = change::color(n, x, y);
            }
        }
        at
    }

    /// How many pixels of the picture are others, and the first of them.
    fn differs(&self, p: &Ppm) -> Result<Option<(usize, String)>, String> {
        let width = self.width as usize;
        if (p.width, p.width * p.height) != (width, self.pixels.len()) {
            return Err(format!("a picture of {}x{}", p.width, p.height));
        }
        let rows = self.pixels.chunks(width).enumerate();
        let wrong = rows.flat_map(|(y, want)| {
            let pairs = p.row(y).iter().zip(want).enumerate();
            pairs
                .filter(|(_, (is, want))| is != want)
                .map(move |(x, (is, want))| format!("{x},{y}: {is:02x?}, not {want:02x?}"))
        });
        let mut wrong = wrong.peekable();
        let first = wrong.peek().cloned();
        Ok(first.map(|first| (wrong.count(), first)))
    }
}

/// Reads until a line starts with `text`, and returns the rest of it.
fn after(q: &mut Qemu, seen: &mut String, from: &mut usize, text: &str) -> Result<String, String> {
    let until = Instant::now() + EACH;
    loop {
        q.take_lines(seen);
        while let Some(end) = seen[*from..].find('\n') {
            let line = seen[*from..*from + end].trim_end().to_string();
            *from += end + 1;
            if let Some(rest) = line.strip_prefix(text) {
                return Ok(rest.into());
            }
            if line.starts_with("KERNEL PANIC") {
                return Err(line);
            }
        }
        if let Some(status) = q.exited() {
            return Err(format!(
                "QEMU ended with status {status}, and no \"{text}\""
            ));
        }
        if Instant::now() > until {
            return Err(format!("no \"{text}\" in {} s", EACH.as_secs()));
        }
        thread::sleep(Duration::from_micros(200));
    }
}

/// Reads and writes 32 MiB again and again, which no cache here holds, until
/// `stop`.
fn use_the_caches(stop: &AtomicBool) {
    let mut block = vec![0u64; 4 << 20];
    let mut round = 0;
    while !stop.load(Ordering::Relaxed) {
        round += 1;
        for v in block.iter_mut().step_by(8) {
            *v = v.wrapping_add(round);
        }
        black_box(&block);
    }
}

/// Boots `o` and looks at `p.count` pictures. The log, or why it failed.
pub fn boot(o: &Options, p: Pictures) -> Result<String, String> {
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        for _ in 0..p.load {
            s.spawn(|| use_the_caches(&stop));
        }
        let looked = look(o, p);
        stop.store(true, Ordering::Relaxed);
        looked
    })
}

fn look(o: &Options, p: Pictures) -> Result<String, String> {
    let mut q = qemu::start(o);
    let (mut seen, mut from) = (String::new(), 0);
    let size = after(&mut q, &mut seen, &mut from, "pictures: ready, ")?;
    let sides = size.split_once('x').and_then(|(w, h)| {
        let (w, h): (u32, u32) = (w.parse().ok()?, h.parse().ok()?);
        (w > 0 && h > 0).then_some((w, h))
    });
    let (width, height) = sides.ok_or(format!("a screen of {size}"))?;
    let mut model = Model {
        width,
        pixels: vec![[0; 3]; (width * height) as usize],
    };
    let file = q.work.join("picture.ppm");
    // How long wrong pixels stayed, and how many pictures had some.
    let mut stale: BTreeMap<u32, String> = BTreeMap::new();
    let mut slowest = Duration::ZERO;
    for n in 0..p.count {
        let at = model.apply(n);
        q.send("n");
        let which = after(&mut q, &mut seen, &mut from, "pictures: drew ")?;
        if which != n.to_string() {
            return Err(format!("change {which}, not {n}"));
        }
        let written = Instant::now();
        let mut first = None;
        while let Some((many, one)) = model.differs(&picture(&q, &file)?)? {
            let since = written.elapsed();
            first.get_or_insert_with(|| format!("{many} pixels, the first {one}"));
            if since > PATIENCE {
                let first = first.unwrap_or_default();
                return Err(format!(
                    "change {n} of {at:?} was wrong for {} s: {first}; then {many}, the first \
                     {one}",
                    since.as_secs()
                ));
            }
        }
        if first.is_none() {
            slowest = slowest.max(written.elapsed());
        }
        if let Some(first) = first {
            let ms = written.elapsed().as_millis();
            stale.insert(n, format!("{at:?}: {first}; right after {ms} ms"));
        }
    }
    q.send("q");
    let until = Instant::now() + EACH;
    let status = loop {
        match q.exited() {
            Some(status) => break status,
            None if Instant::now() > until => return Err("the guest didn't end".into()),
            None => thread::sleep(Duration::from_millis(5)),
        }
    };
    q.finish(&mut seen);
    match o.ended(status, &seen)? {
        0 => {}
        status => return Err(format!("status {status}, not 0")),
    }
    for (n, what) in stale.iter().take(20) {
        eprintln!("xtask: picture {n}, {what}");
    }
    eprintln!(
        "xtask: {} of {} pictures of {width}x{height} had an old pixel; each was taken and \
         compared within {} ms",
        stale.len(),
        p.count,
        slowest.as_millis()
    );
    match stale.len() {
        0 => Ok(seen),
        many => Err(format!("{many} pictures had an old pixel")),
    }
}

fn picture(q: &Qemu, file: &Path) -> Result<Ppm, String> {
    let _ = std::fs::remove_file(file);
    qemu::screendump(&q.work.join("qmp.sock"), file, None, "ppm")?;
    let read = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ppm::parse(&read)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(m: &Model) -> Ppm {
        let height = m.pixels.len() / m.width as usize;
        let mut file = format!("P6 {} {height} 255\n", m.width).into_bytes();
        file.extend(m.pixels.iter().flatten());
        Ppm::parse(&file).unwrap()
    }

    /// Each change is on the screen, and there are all kinds of them. A picture
    /// from before one is told from the one after it, though only a pixel
    /// changed.
    #[test]
    fn an_old_picture_is_found() {
        let (width, height) = (64, 48);
        let mut m = Model {
            width,
            pixels: vec![[0; 3]; (width * height) as usize],
        };
        let mut before = picture(&m);
        let mut kinds = [0; 5];
        for n in 0..500 {
            let at = m.apply(n);
            assert!(at.w > 0 && at.h > 0, "{n}: {at:?}");
            assert!(at.x + at.w <= width && at.y + at.h <= height, "{n}: {at:?}");
            kinds[match (at.w, at.h) {
                (1, 1) => 0,
                (64, 48) => 1,
                (64, 1) => 2,
                (1, 48) => 3,
                _ => 4,
            }] += 1;
            let now = picture(&m);
            assert_eq!(m.differs(&now), Ok(None));
            let (many, _) = m.differs(&before).unwrap().expect("an old picture");
            // Almost all of its pixels changed their color.
            let all = (at.w * at.h) as usize;
            assert!(many <= all && many * 10 >= all * 9, "{n}: {many} of {all}");
            before = now;
        }
        assert!(kinds.iter().all(|&k| k >= 30), "{kinds:?}");
        let other = Model {
            width: 48,
            pixels: vec![[0; 3]; (width * height) as usize],
        };
        assert!(m.differs(&picture(&other)).is_err());
    }
}
