// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long letters took from a keyboard to the screen, in the boot test's run
//! `screen-echo` (C45a, step D4). Display SVG's test build says when the driver
//! took each from the device, and `programs/test-screen/src/echo.rs` when it
//! heard of it, had sent the change with it, and saw it on the screen. Both go
//! by the machine's own clock.
//!
//! **The way from QEMU's command to the driver isn't in it,** since nobody in the
//! machine knows when that began.
//!
//! And where the time goes of all that the run `screen-times` does ([`times`]),
//! which nobody judges.

/// What each says of a letter, with a number at each `#`.
const DRIVER: &str =
    "display-svg: measured: a letter came from its device at # us, and was here after # us";
const CLIENT: &str =
    "test-screen: a letter was heard of at # us, sent after # us and shown after # us";

/// The letters of a series, and what happens in each.
const TIMES: usize = 20;
const SERIES: [&str; 3] = [
    "quiet",
    "while another client scrolls",
    "while another client scrolls by its group",
];

/// The parts of a letter's way.
const PARTS: [&str; 5] = [
    "from the device to the display server",
    "to the client",
    "to the client's change",
    "to the screen",
    "all of it",
];

/// The longest that a letter may take. It is no goal: that is 50 ms on the
/// development Mac (ADR 0103, Consequences). There the slowest took 142 ms while
/// another client scrolled. A runner is up to 4 times slower for work of the
/// host's own, and this is nearly twice that.
const BOUND_MS: u64 = 1_000;

/// The numbers of a line that has the text `form`, if it is one.
fn numbers<const N: usize>(line: &str, form: &str) -> Option<[u64; N]> {
    let mut pieces = form.split('#');
    let first = pieces.next()?;
    let mut rest = line.get(line.find(first)? + first.len()..)?;
    let mut all = [0; N];
    for (n, piece) in all.iter_mut().zip(&mut pieces) {
        let digits = rest.find(|c: char| !c.is_ascii_digit());
        let digits = digits.unwrap_or(rest.len());
        *n = rest.get(..digits)?.parse().ok()?;
        rest = rest.get(digits..)?.strip_prefix(piece)?;
    }
    pieces.next().is_none().then_some(all)
}

/// The parts' times of each letter, in microseconds.
fn parts(seen: &str) -> Result<Vec<[u64; PARTS.len()]>, String> {
    let of_driver: Vec<[u64; 2]> = seen.lines().filter_map(|l| numbers(l, DRIVER)).collect();
    let of_client: Vec<[u64; 3]> = seen.lines().filter_map(|l| numbers(l, CLIENT)).collect();
    let want = TIMES * SERIES.len();
    if (of_driver.len(), of_client.len()) != (want, want) {
        return Err(format!(
            "{} letters from the device and {} at the client, of {want}",
            of_driver.len(),
            of_client.len()
        ));
    }
    let all = of_driver.iter().zip(&of_client);
    all.map(|(&[taken, here], &[heard, sent, shown])| {
        let to_client = heard
            .checked_sub(taken + here)
            .ok_or("a letter was heard of before it came")?;
        let to_screen = shown
            .checked_sub(sent)
            .ok_or("a letter was on the screen before it was sent")?;
        let all = here + to_client + sent + to_screen;
        Ok([here, to_client, sent, to_screen, all])
    })
    .collect()
}

/// Says the middle one and the worst of each part, and fails only if a letter
/// took longer than any machine needs.
pub fn took(seen: &str) -> Result<(), String> {
    let all = parts(seen)?;
    for (what, letters) in SERIES.iter().zip(all.chunks(TIMES)) {
        for (n, part) in PARTS.iter().enumerate() {
            let mut us: Vec<u64> = letters.iter().map(|l| l[n]).collect();
            us.sort_unstable();
            let ms = |us: u64| us as f64 / 1_000.0;
            let (middle, worst) = (us[TIMES / 2], us[TIMES - 1]);
            println!(
                "a letter, {what}, {part}: {:.1} ms in the middle, {:.1} at the most",
                ms(middle),
                ms(worst)
            );
            if worst > BOUND_MS * 1_000 {
                return Err(format!("a letter took {} ms, {what}", worst / 1_000));
            }
        }
    }
    Ok(())
}

/// What the stand-in says of a series of [`TIMES`] in `screen-times`, after its
/// name: the middle one, the worst, and all together.
const SERIES_TOOK: &str = ": # us, # us at the most, # us in all";
const SERIES_NAME: &str = "test-screen: time: ";

/// What Display SVG and the driver say of the time since they were asked last.
const FRAMES: &str =
    "display-svg: measured: # frames, # moves of a pointer's layer, # turns with # units";
const KEYS: &str = "display-svg: measured: processor time: keys # us, drawing # us, the log's \
     waker # us; the thread that takes keys had # passes, of # us";
const CLOCK: &str = "display-svg: measured: on the clock, in us: checks #, drawing #, \
     composing #, to the shown pictures #, to the front #, to the buffer #, the driver's \
     calls #, the rest #";
const CORE: &str = "display-svg: measured: on the core, in us: checks #, drawing #, \
     composing #, to the shown pictures #, to the front #, to the buffer #, the driver's \
     calls #, the rest #";
/// The two drivers' lines, each with its name and what its second number is of. A
/// run has one that draws, and only that one answers.
const DRIVERS: [(&str, &str, &str); 2] = [
    (
        "bootfb",
        "its copies",
        "bootfb: measured: processor time: calls # us, copies # us",
    ),
    (
        "virtio-gpu",
        "what is beside its calls",
        "virtio-gpu: measured: processor time: calls # us, beside them # us",
    ),
];
const POINTER: &str = "display-svg: measured: # movements of the pointer, each on the screen \
     after # us in the middle, and # us at the most";

/// The parts of the thread that draws, as the two lines have them.
const STAGES: [&str; 8] = [
    "checks",
    "drawing",
    "composing",
    "to the shown pictures",
    "to the front",
    "to the buffer",
    "the driver's calls",
    "the rest",
];

/// Every line of this form, in their order.
fn all<const N: usize>(seen: &str, form: &str) -> Vec<[u64; N]> {
    seen.lines().filter_map(|l| numbers(l, form)).collect()
}

/// Says where the time went of each series of `screen-times`: for one change, the
/// thread that draws at each of its parts, on the clock and on the core, and what
/// the driver's threads and the thread that takes keys had of theirs. What is
/// left was at the client, at the thread that takes keys, or between the two.
///
/// The servers are asked before each series and after it. So the last answers are
/// those of the last series, whoever writes first.
pub fn times(seen: &str) -> Result<(), String> {
    let series: Vec<(&str, [u64; 3])> = seen
        .lines()
        .filter_map(|l| {
            let (_, rest) = l.split_once(SERIES_NAME)?;
            let (name, _) = rest.split_once(": ")?;
            Some((name, numbers(rest, SERIES_TOOK)?))
        })
        .collect();
    let of = |n: usize| n.checked_sub(2 * series.len());
    let frames: Vec<[u64; 4]> = all(seen, FRAMES);
    let keys: Vec<[u64; 5]> = all(seen, KEYS);
    let clock: Vec<[u64; 8]> = all(seen, CLOCK);
    let core: Vec<[u64; 8]> = all(seen, CORE);
    let answers = DRIVERS.map(|(name, second, form)| (name, second, all::<2>(seen, form)));
    let (name, second, driver) = match answers.iter().max_by_key(|(.., a)| a.len()) {
        Some((name, second, driver)) => (*name, *second, driver),
        None => return Err("no driver".to_owned()),
    };
    let lines = [
        of(frames.len()),
        of(keys.len()),
        of(clock.len()),
        of(core.len()),
        of(driver.len()),
    ];
    let [Some(f), Some(k), Some(cl), Some(co), Some(b)] = lines else {
        return Err(format!("{} series, and too few answers", series.len()));
    };
    if series.is_empty() {
        return Err("no series".to_owned());
    }
    let each = |us: u64| us as f64 / (TIMES as f64 * 1_000.0);
    let ms = |us: u64| us as f64 / 1_000.0;
    for (n, (what, [middle, worst, sum])) in series.iter().enumerate() {
        // The answer after the series.
        let at = 2 * n + 1;
        let ([frames, ..], keys) = (frames[f + at], keys[k + at]);
        let (clock, core, driver) = (clock[cl + at], core[co + at], driver[b + at]);
        println!(
            "{what}: {:.1} ms in the middle, {:.1} at the most",
            ms(*middle),
            ms(*worst)
        );
        let stages = STAGES.iter().zip(clock.iter().zip(core));
        let stages: Vec<String> = stages
            .map(|(what, (clock, core))| format!("{what} {:.2} ({:.2})", each(*clock), each(core)))
            .collect();
        println!(
            "  each, on the clock (on the core): {}; {name} ({:.2}) with {second} ({:.2}); \
             keys {:.2} ({:.2}); elsewhere {:.2}; {frames} frames for {TIMES}",
            stages.join(", "),
            each(driver.iter().sum()),
            each(driver[1]),
            each(keys[4]),
            each(keys[0]),
            each(sum.saturating_sub(clock.iter().sum())),
        );
    }
    for [count, middle, worst] in all::<3>(seen, POINTER) {
        println!(
            "{count} movements of the pointer: {:.1} ms in the middle, {:.1} at the most",
            ms(middle),
            ms(worst)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(letters: usize, shown: u64) -> String {
        let driver = |n: usize| {
            format!(
                "[1.0] display-svg: measured: a letter came from its device at {} us, and was here after 300 us\n",
                n * 1_000_000
            )
        };
        let client = |n: usize| {
            format!(
                "[1.0] test-screen: a letter was heard of at {} us, sent after 900 us and shown after {shown} us\n",
                n * 1_000_000 + 700
            )
        };
        let series = |from: usize| -> String {
            let of = from..from + letters / 3;
            let client: String = of.clone().map(client).collect();
            client + &of.map(driver).collect::<String>()
        };
        series(0) + &series(letters / 3) + &series(2 * letters / 3)
    }

    #[test]
    fn a_letters_way_is_put_together() {
        let seen = log(60, 5_000);
        let all = parts(&seen).unwrap();
        assert_eq!(all.len(), 60);
        assert!(all.iter().all(|l| *l == [300, 400, 900, 4_100, 5_700]));
        assert_eq!(took(&seen), Ok(()));
        // Each series has its own, whoever speaks first.
        assert!(took(&log(57, 5_000)).is_err());
        assert!(took(&log(60, 1_100_000)).is_err());
        assert!(took(&log(60, 100)).is_err(), "shown before it was sent");
        let early = seen.replace("here after 300", "here after 800");
        assert!(took(&early).is_err(), "heard of before it came");
    }

    #[test]
    fn each_series_has_the_answers_after_it() {
        let answer = |driver: &str, us: u64| {
            let eight = |what: &str, us: u64| {
                let form = if what == "clock" { CLOCK } else { CORE };
                form.replace('#', &us.to_string()) + "\n"
            };
            [
                FRAMES.replace('#', "20"),
                KEYS.replace('#', "7"),
                eight("clock", us),
                eight("core", us / 2),
                driver.replace('#', "3"),
            ]
            .join("\n")
                + "\n"
        };
        let series = |name: &str| {
            format!("[1] {SERIES_NAME}{name}: 10 us, 20 us at the most, 300 us in all\n")
        };
        for (name, _, driver) in DRIVERS {
            let answer = |us| answer(driver, us);
            // The driver answers once more at its start.
            let start = driver.replace('#', "9") + "\n";
            let seen = start + &answer(1) + &answer(2) + &series("a, b") + &answer(3) + &answer(4);
            let seen = seen + &series("c");
            assert_eq!(times(&seen), Ok(()), "{name}");
            assert!(times(&(seen.clone() + &series("d"))).is_err(), "{name}");
        }
        assert!(times("nothing").is_err());
    }

    #[test]
    fn a_line_has_its_numbers() {
        assert_eq!(numbers("x a 12 b 3 c", "a # b # c"), Some([12, 3]));
        assert_eq!(numbers::<2>("a 12 b c", "a # b # c"), None);
        assert_eq!(numbers::<1>("a 12 b 3 c", "a # b # c"), None);
        assert_eq!(numbers::<1>("a -1 b", "a # b"), None);
    }
}
