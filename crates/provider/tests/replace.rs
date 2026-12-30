// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another key for the tokens after the date went back (ADR 0099, rule 6):
//! when there is one, what a crash leaves, and what never happens. The world
//! checks at each signature that the tree has the key, that no mark says it
//! has to go, and that it signed no token from a later date.

mod world;

use aspis_interfaces::aspis::login::v1::types::WaitsFor;
use aspis_provider::{
    issue::Token,
    login::Refused,
    numbers::STEP_BACK_S,
    outside::{Date, NotConfirmed, Note, Trouble},
};
use world::{
    ADAS, Call, DISCOVER, Fault, MINUTE, NEXT_TOKEN_KEY, NOW, PAD, PROGRAM_KEY, Stand, TOKEN_KEY,
    ada, public, token_key,
};

const NO_KEY: Refused = Refused::NotNow(WaitsFor::KEYS);
/// More steps than a replacement has.
const STEPS: u32 = 60;

fn logged_in(stand: &mut Stand) -> u64 {
    stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login
}

fn renew(stand: &mut Stand, login: u64) -> Result<Token, Refused> {
    let key = public(PROGRAM_KEY).to_bytes();
    stand.call(|p| p.renew(&PAD, login, &key[..], DISCOVER))
}

/// Somebody sets the node's clock.
fn date_goes(stand: &mut Stand, seconds: i64) {
    let mut world = stand.world.borrow_mut();
    world.date = world.date.map(|date| date + seconds);
}

fn notes(stand: &Stand, wanted: impl Fn(&Note) -> bool) -> usize {
    let world = stand.world.borrow();
    world.notes.iter().filter(|note| wanted(note)).count()
}

fn went_back(note: &Note) -> bool {
    matches!(note, Note::WentBack(_))
}

/// The realm has this key and no other, no mark is left, and tokens are
/// signed.
fn is_whole(stand: &mut Stand, replaced: u32, at: &str) {
    {
        let world = stand.world.borrow();
        assert!(world.tree_has(world.key), "{at}: the new key isn't there");
        assert!(world.pad().mark.is_none(), "{at}: a mark is left");
        assert_eq!(world.replaced, replaced, "{at}");
        if !replaced.is_multiple_of(5) {
            assert!(!world.tree_has(TOKEN_KEY), "{at}: the old key is there");
        }
    }
    let login = logged_in(stand);
    assert!(renew(stand, login).is_ok(), "{at}");
}

/// Up to two minutes no program notices, in one step or in many. After that
/// the key goes, whoever set the clock.
#[test]
fn a_large_step_back_costs_the_key() {
    let limit = STEP_BACK_S as i64;
    for (steps, replaced) in [
        (vec![-limit + 1], 0),
        (vec![-limit - 2], 1),
        (vec![-86_400], 1),
        (vec![3 * 86_400], 0),
        // A little at a time.
        (vec![-50, -50], 0),
        (vec![-50, -50, -50], 1),
        // Ahead and back again.
        (vec![86_400, -86_400], 1),
        (vec![-50, 50, -50, 50, -50], 0),
    ] {
        let at = format!("{steps:?}");
        let mut stand = Stand::founded(1);
        let login = logged_in(&mut stand);
        renew(&mut stand, login).unwrap();
        for step in steps {
            date_goes(&mut stand, step);
            stand.wait(2 * MINUTE);
            stand.settle();
        }
        assert_eq!(notes(&stand, went_back), replaced, "{at}");
        is_whole(&mut stand, replaced as u32, &at);
    }
}

/// **The date falls behind a count that runs too fast, and nobody put it back.**
/// Nothing corrects the count, so what it is ahead by grows for as long as the
/// node runs. That costs no key, however the date is held right, and a real step
/// is still noticed.
#[test]
fn a_count_that_runs_too_fast_costs_no_key() {
    // How fast, and the seconds by which the date is corrected each week if
    // it follows the count in between.
    for (ppm, weekly) in [(0, 0), (20, 0), (100, 0), (0, -60)] {
        let at = format!("{ppm}, {weekly}");
        let mut stand = Stand::founded(1);
        stand.world.borrow_mut().drift_ppm = ppm;
        for quarter in 0..4 * 100 {
            stand.wait(6 * 60 * MINUTE);
            if quarter % 28 == 27 {
                date_goes(&mut stand, weekly);
            }
            stand.settle();
            if quarter % 40 == 0 {
                let login = logged_in(&mut stand);
                assert!(renew(&mut stand, login).is_ok(), "{at}: {quarter}");
            }
        }
        assert_eq!(notes(&stand, went_back), 0, "{at}");
        is_whole(&mut stand, 0, &at);
        date_goes(&mut stand, -(STEP_BACK_S as i64) - 2);
        stand.settle();
        assert_eq!(notes(&stand, went_back), 1, "{at}");
        is_whole(&mut stand, 1, &at);
    }
}

/// The provider's own work may not have come yet. Whoever asks for a token
/// gets none, and the mark is stored at once.
#[test]
fn nothing_is_signed_before_there_is_another_key() {
    let mut stand = Stand::founded(1);
    let login = logged_in(&mut stand);
    renew(&mut stand, login).unwrap();
    date_goes(&mut stand, -3_600);
    let (done, calls) = {
        stand.world.borrow_mut().calls.clear();
        let done = renew(&mut stand, login);
        (done, stand.world.borrow().calls.clone())
    };
    assert_eq!(done, Err(NO_KEY));
    assert!(!calls.contains(&Call::Sign) && !calls.contains(&Call::TokenKey));
    assert!(stand.world.borrow().pad().mark.is_some());
    // Also the program's own. The login itself is as good as before.
    let key = public(PROGRAM_KEY).to_bytes();
    let done = stand.call(|p| p.renew_program(&PAD, login, &key[..]));
    assert_eq!(done, Err(NO_KEY));
    stand.settle();
    assert!(renew(&mut stand, login).is_ok());
    is_whole(&mut stand, 1, "after its work");
    // The next date begins with the new key.
    stand.restart();
    stand.settle();
    is_whole(&mut stand, 1, "after a start");
}

/// The clock was put back while the provider wasn't running. It knows the date
/// of the last good login.
#[test]
fn a_step_back_before_a_start_is_noticed() {
    for (back, replaced) in [(100, 0), (3_600, 1)] {
        let mut stand = Stand::founded(1);
        let login = logged_in(&mut stand);
        renew(&mut stand, login).unwrap();
        let last = stand.world.borrow().pad().last_login.unwrap().seconds;
        assert!((NOW..NOW + 1_000).contains(&last));
        date_goes(&mut stand, -back);
        stand.restart();
        stand.settle();
        is_whole(&mut stand, replaced, &format!("{back}"));
    }
}

/// The same, and the store says nothing for a while after the start. That time
/// has passed since the login too.
#[test]
fn a_slow_start_hides_no_step_back() {
    for (minutes, back, replaced) in [(10, 0, 0), (10, 600, 1), (60, 3_000, 1)] {
        let mut stand = Stand::founded(1);
        let login = logged_in(&mut stand);
        renew(&mut stand, login).unwrap();
        stand.restart();
        for _ in 0..minutes {
            stand.world.borrow_mut().fault_in = Some((0, Fault::Refused));
            stand.call(|p| p.work());
            stand.wait(MINUTE);
        }
        date_goes(&mut stand, -back);
        stand.settle();
        assert_eq!(notes(&stand, went_back), replaced, "{minutes}, {back}");
        is_whole(&mut stand, replaced as u32, &format!("{minutes}, {back}"));
    }
}

/// The key service has none ready. The mark stays, the log says it once, and
/// everything else goes on.
#[test]
fn without_a_spare_the_provider_waits() {
    let mut stand = Stand::founded(1);
    let login = logged_in(&mut stand);
    stand.world.borrow_mut().has_spare = false;
    date_goes(&mut stand, -3_600);
    let is = |note: &Note| *note == Note::Trouble(Trouble::NoNewKey);
    for _ in 0..10 {
        stand.settle();
        assert_eq!(renew(&mut stand, login), Err(NO_KEY));
        stand.wait(MINUTE);
    }
    assert_eq!((notes(&stand, is), notes(&stand, went_back)), (1, 1));
    logged_in(&mut stand);
    stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    // A start doesn't help, and loses nothing.
    stand.restart();
    stand.settle();
    let login = logged_in(&mut stand);
    assert_eq!(renew(&mut stand, login), Err(NO_KEY));
    stand.world.borrow_mut().has_spare = true;
    stand.wait(MINUTE);
    stand.settle();
    is_whole(&mut stand, 1, "a spare came");
    assert_eq!(notes(&stand, |note| *note == Note::NewKey), 1);
}

/// **No key gets into the tree without a mark, and none if the tree has
/// none.** Then a person has to look.
#[test]
fn a_foreign_key_never_gets_into_the_tree() {
    let mut stand = Stand::founded(1);
    let mut login = logged_in(&mut stand);
    stand.world.borrow_mut().key = NEXT_TOKEN_KEY;
    for _ in 0..3 {
        assert_eq!(renew(&mut stand, login), Err(NO_KEY));
        assert_eq!(stand.last_note(), Note::Trouble(Trouble::OtherKey));
        stand.restart();
        stand.wait(MINUTE);
        stand.settle();
        login = logged_in(&mut stand);
    }
    assert!(!stand.world.borrow().tree_has(NEXT_TOKEN_KEY));
    assert!(stand.world.borrow().tree_has(TOKEN_KEY));

    // With a mark, and no key in the tree at all.
    let mut stand = Stand::founded(1);
    stand.tree(|flat| {
        let (path, _) = token_key(1, TOKEN_KEY);
        flat.records.remove(&path).unwrap();
    });
    date_goes(&mut stand, -3_600);
    for _ in 0..3 {
        stand.settle();
        stand.wait(MINUTE);
    }
    let world = stand.world.borrow();
    assert_eq!(world.replaced, 0, "the key service wasn't asked");
    assert!(!world.tree_has(TOKEN_KEY));
    assert!(world.pad().mark.is_some());
    let is = |note: &&Note| **note == Note::Trouble(Trouble::OtherKey);
    assert_eq!(world.notes.iter().filter(is).count(), 1);
}

/// Every key that the tree had goes, wherever it is.
#[test]
fn no_old_key_is_left_in_another_slot() {
    let mut stand = Stand::founded(1);
    stand.tree(|flat| {
        flat.put(token_key(3, "rpc-ca"));
    });
    date_goes(&mut stand, -3_600);
    stand.settle();
    is_whole(&mut stand, 1, "two slots");
    assert!(!stand.world.borrow().tree_has("rpc-ca"));
}

fn confirm(stand: &mut Stand, login: u64, seconds: i64, back: bool) -> Result<(), Refused> {
    let time = Date { seconds, nanos: 0 };
    stand.call(|p| p.confirm_time(&PAD, login, time, 1, back))
}

/// An administrator puts the time back. The mark is stored before the time
/// service hears of it.
#[test]
fn whoever_puts_the_time_back_has_the_mark_first() {
    let mut stand = Stand::founded(1);
    let login = logged_in(&mut stand);
    stand.world.borrow_mut().calls.clear();
    assert_eq!(confirm(&mut stand, login, NOW - 86_400, true), Ok(()));
    let calls = stand.world.borrow().calls.clone();
    let at = |wanted: fn(&Call) -> bool| calls.iter().position(wanted).unwrap();
    assert!(at(|c| matches!(c, Call::Commit(_))) < at(|c| *c == Call::Confirm(true)));
    assert_eq!(renew(&mut stand, login), Err(NO_KEY));
    stand.settle();
    is_whole(&mut stand, 1, "the time was put back");
    // It said so already.
    assert_eq!(notes(&stand, went_back), 0);

    // Nothing went back: the mark goes again, and the key stays.
    for why in [
        NotConfirmed::BeforeBuild(Date {
            seconds: 7,
            nanos: 0,
        }),
        NotConfirmed::Moved,
        NotConfirmed::NotNow,
    ] {
        let mut stand = Stand::founded(1);
        let login = logged_in(&mut stand);
        stand.world.borrow_mut().confirm = Err(why);
        confirm(&mut stand, login, NOW, true).unwrap_err();
        assert!(renew(&mut stand, login).is_ok());
        is_whole(&mut stand, 0, &format!("{why:?}"));
    }
    // Nobody knows.
    let mut stand = Stand::founded(1);
    let login = logged_in(&mut stand);
    stand.world.borrow_mut().confirm = Err(NotConfirmed::Unknown);
    let done = confirm(&mut stand, login, NOW, true);
    assert_eq!(done, Err(Refused::Unfinished));
    assert_eq!(renew(&mut stand, login), Err(NO_KEY));
    // And without the mark nobody puts it back.
    let mut stand = Stand::founded(1);
    let login = logged_in(&mut stand);
    stand.world.borrow_mut().blind_at = Some((1, Fault::Refused));
    let done = confirm(&mut stand, login, NOW - 86_400, true);
    assert!(done.is_err());
    assert_eq!(stand.world.borrow().confirms, []);
}

/// A crash at every step of it, and at each step of what follows the crash.
/// The mark is never lost, and in the end the realm has a new key and no old
/// one.
#[test]
fn a_crash_at_every_step() {
    let mut crashes = 0;
    for by_somebody in [true, false] {
        for first in 0..STEPS {
            for second in [None, Some(3), Some(9), Some(14), Some(20)] {
                let at = format!("{by_somebody}, {first}, {second:?}");
                let mut stand = Stand::founded(1);
                let login = logged_in(&mut stand);
                renew(&mut stand, login).unwrap();
                stand.settle();
                stand.world.borrow_mut().crash_in = Some(first);
                if by_somebody {
                    date_goes(&mut stand, -86_400);
                } else {
                    let time = Date {
                        seconds: NOW - 86_400,
                        nanos: 0,
                    };
                    let _ = stand.run(|p| p.confirm_time(&PAD, login, time, 1, true));
                }
                let mut is_over = false;
                for n in 0..30 {
                    if stand.run(|p| p.work()).is_err() {
                        crashes += 1;
                        if n < 25 && !is_over {
                            stand.world.borrow_mut().crash_in = second;
                            is_over = true;
                        }
                    }
                }
                stand.world.borrow_mut().crash_in = None;
                stand.wait(2 * MINUTE);
                stand.calm();
                let world = stand.world.borrow();
                let (replaced, went) = (world.replaced, world.date != Some(NOW));
                drop(world);
                // A crash before the time service heard of it changes nothing.
                assert!((1..=3).contains(&replaced) || !went, "{at}: {replaced}");
                is_whole(&mut stand, replaced, &at);
            }
        }
    }
    assert!(crashes > 200, "{crashes}");
}

/// Each call of it fails in each way. Whatever was done without an answer is
/// found out.
#[test]
fn trouble_at_every_call() {
    let mut hit = 0;
    for nth in 0..30 {
        for fault in [Fault::Refused, Fault::Lost, Fault::Late, Fault::Others] {
            let at = format!("{nth}, {fault:?}");
            let mut stand = Stand::founded(1);
            stand.settle();
            date_goes(&mut stand, -86_400);
            stand.world.borrow_mut().fault_in = Some((nth, fault));
            for _ in 0..3 {
                stand.settle();
                stand.wait(MINUTE);
            }
            let mut world = stand.world.borrow_mut();
            hit += u32::from(world.fault_in.take().is_none());
            // An answer that was lost costs no second key.
            assert_eq!(world.replaced, 1, "{at}");
            assert!(world.tree_has(world.key), "{at}");
            assert!(world.pad().mark.is_none(), "{at}");
        }
    }
    assert!(hit >= 40, "{hit}");
}
