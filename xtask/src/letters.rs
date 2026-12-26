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

/// What each says of a letter, with a number at each `#`.
const DRIVER: &str =
    "display-svg: measured: a letter came from its device at # us, and was here after # us";
const CLIENT: &str =
    "test-screen: a letter was heard of at # us, sent after # us and shown after # us";

/// The letters of a series, and what happens in each.
const TIMES: usize = 20;
const SERIES: [&str; 2] = ["quiet", "while another client scrolls"];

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
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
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
            let of = from..from + letters / 2;
            let client: String = of.clone().map(client).collect();
            client + &of.map(driver).collect::<String>()
        };
        series(0) + &series(letters / 2)
    }

    #[test]
    fn a_letters_way_is_put_together() {
        let seen = log(40, 5_000);
        let all = parts(&seen).unwrap();
        assert_eq!(all.len(), 40);
        assert!(all.iter().all(|l| *l == [300, 400, 900, 4_100, 5_700]));
        assert_eq!(took(&seen), Ok(()));
        // Each series has its own, whoever speaks first.
        assert!(took(&log(38, 5_000)).is_err());
        assert!(took(&log(40, 1_100_000)).is_err());
        assert!(took(&log(40, 100)).is_err(), "shown before it was sent");
        let early = seen.replace("here after 300", "here after 800");
        assert!(took(&early).is_err(), "heard of before it came");
    }

    #[test]
    fn a_line_has_its_numbers() {
        assert_eq!(numbers("x a 12 b 3 c", "a # b # c"), Some([12, 3]));
        assert_eq!(numbers::<2>("a 12 b c", "a # b # c"), None);
        assert_eq!(numbers::<1>("a 12 b 3 c", "a # b # c"), None);
        assert_eq!(numbers::<1>("a -1 b", "a # b"), None);
    }
}
