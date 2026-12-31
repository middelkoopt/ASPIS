// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A device that is late, silent, or answers what makes no sense, at every
//! step of a session.

mod common;

use aspis_display::Refusal;
use aspis_virtio_gpu::Fail;
use aspis_virtio_gpu::link::LONGEST_MS;
use aspis_virtio_gpu::modes::FALLBACK;
use aspis_virtio_gpu::screen::Ended;
use common::driver::each;
use common::{Bench, Did, Lie, Picture, SMALL, owner, play, rect};

/// All that a client does, each step once. The names of those that the device
/// failed at.
fn session(b: &mut Bench) -> Result<Vec<&'static str>, Ended> {
    let by = owner(1, 1);
    let mut failed = Vec::new();
    let mut step = |b: &mut Bench, name, r: Result<(), Fail>| {
        match r {
            Ok(()) => {}
            Err(Fail::No(Refusal::OutputGone)) => {
                failed.push(name);
                // The client has nothing, and the device nothing of it.
                assert_eq!(b.gpu.owner(), None, "{name}");
                assert!(b.world.borrow().mappings.iter().all(Option::is_none));
                b.gpu.claim(by, 0).unwrap();
            }
            Err(Fail::Over(why)) => return Err(why),
            Err(Fail::No(why)) => panic!("{name}: {why:?}"),
        }
        Ok(())
    };
    let r = b.gpu.claim(by, 0).map(|_| ());
    step(b, "claim", r)?;
    let mode = b.mode();
    // A client that lost its buffers makes new ones, and tries again.
    for n in 1..=3 {
        for _ in 0..3 {
            let m = b.memory(mode.octets());
            b.write(m, &Picture::of(mode, n));
            let r = b.import(by, m);
            step(b, "import", r.map(|_| ()))?;
            let Ok(id) = r else { continue };
            let r = b
                .gpu
                .present(by.badge, 0, id, [rect(0, 0, mode.width, mode.height)]);
            step(b, "present", r.map(|_| ()))?;
            if r.is_err() {
                continue;
            }
            assert_eq!(b.screen().unwrap(), Picture::of(mode, n));
            assert_eq!(b.world.borrow().presented, r.unwrap());
            let r = b.gpu.drop_buffer(by.badge, id);
            step(b, "drop", r)?;
            break;
        }
    }
    let r = b
        .gpu
        .set_pointer(by.badge, 0, Some(&[1; 16]), (2, 2), (0, 0));
    step(b, "set_pointer", r)?;
    let r = b.gpu.move_pointer(by.badge, 0, (5, 5), true);
    step(b, "move_pointer", r)?;
    let r = b.gpu.set_mode(by.badge, 0, 1280, 800);
    step(b, "set_mode", r)?;
    b.gpu.settle(|_| false)?;
    b.gpu.darken()?;
    b.rest()?;
    assert!(!b.back(|d| d.on));
    Ok(failed)
}

/// How many commands an honest session has.
fn steps() -> u32 {
    let mut b = Bench::start(Some(SMALL), |_| {}).unwrap();
    assert_eq!(session(&mut b), Ok(vec![]));
    b.did().len() as u32
}

/// The kinds, each with whether the driver must notice at a command that has
/// an answer.
const LIES: [(Lie, bool); 14] = [
    (Lie::Never, true),
    (Lie::Late(6_000), true),
    (Lie::Late(4_000), false),
    (Lie::Twice, false),
    (Lie::Other, true),
    (Lie::Length(0), true),
    (Lie::Length(23), true),
    (Lie::Length(u32::MAX), true),
    (Lie::Type(0), true),
    (Lie::Type(0x1200), true),
    (Lie::Type(0x1101), true),
    (Lie::Fence(1), true),
    (Lie::Fence(1 << 63), true),
    (Lie::NoFence, true),
];

/// One at each step: the client hears of it at most once, everything is as new
/// after it, and no call takes too long.
#[test]
fn one_at_each_step() {
    let steps = steps();
    assert!(steps > 35, "{steps}");
    for (lie, must) in LIES {
        let mut heard = 0;
        for at in 1..=steps {
            let mut b = match Bench::start(Some(SMALL), |d| d.lies.push((at, lie))) {
                Ok(b) => b,
                Err(why) => panic!("{lie:?} at {at}: {why}"),
            };
            let failed = session(&mut b);
            let failed = failed.unwrap_or_else(|e| panic!("{lie:?} at {at}: {e}"));
            assert!(failed.len() <= 1, "{lie:?} at {at}: {failed:?}");
            heard += failed.len();
            let now = b.gpu.device().now();
            assert!(now < 20_000 + 2 * LONGEST_MS, "{lie:?} at {at}: {now} ms");
        }
        assert!(!must || heard >= 15, "{lie:?}: heard of {heard}");
        if lie == Lie::Twice || lie == Lie::Late(4_000) {
            println!("{lie:?}: heard of {heard}");
        }
    }
}

/// One while the kernel's console is shown, at each step. It is there again at the
/// next look, and the claim and the first frame go well after it.
#[test]
fn one_while_the_console_is_shown() {
    let console = Picture::new(80, 31, 0x55);
    let mut again = 0;
    for (lie, must) in LIES {
        for at in 1..=14 {
            let mut b = Bench::start(Some(SMALL), |_| {}).unwrap();
            b.kernels(&console);
            b.did();
            b.back(|d| d.lies.push((at, lie)));
            for _ in 0..4 {
                assert_eq!(b.gpu.mirror(), Ok(true), "{lie:?} at {at}");
            }
            // The five of the first picture, two for each later one.
            let resets = b.did().iter().filter(|d| **d == Did::Reset).count();
            let expected = match must {
                true => usize::from(at <= 11)..=usize::from(at <= 11),
                false => 0..=1,
            };
            assert!(expected.contains(&resets), "{lie:?} at {at}: {resets}");
            again += resets;
            b.back(|d| d.lies.clear());
            assert_eq!(b.gpu.mirror(), Ok(true), "{lie:?} at {at}");
            assert!(b.screen().as_ref() == Some(&console), "{lie:?} at {at}");
            let by = owner(1, 1);
            let (_, id) = b.client(by, 7);
            let all = rect(0, 0, SMALL.width, SMALL.height);
            assert_eq!(b.gpu.present(by.badge, 0, id, [all]), Ok(1));
            assert_eq!(b.screen(), Some(Picture::of(SMALL, 7)));
        }
    }
    assert!(again > 100, "{again}");
}

/// One that is slow with everything, but just in time for each command. No call
/// takes the sum of it all.
#[test]
fn slow_with_everything() {
    type Call = fn(&mut Bench) -> Result<(), Fail>;
    let by = owner(1, 1);
    let calls: [(&str, Call); 5] = [
        ("claim", |b| b.gpu.claim(owner(2, 1), 0).map(|_| ())),
        ("present", |b| {
            let all = rect(0, 0, 1024, 768);
            let id = b.gpu.owner().map(|_| 1).unwrap();
            b.gpu.present(owner(1, 1).badge, 0, id, [all]).map(|_| ())
        }),
        ("set_mode", |b| {
            b.gpu.set_mode(owner(1, 1).badge, 0, 1280, 800)
        }),
        ("set_pointer", |b| {
            b.gpu
                .set_pointer(owner(1, 1).badge, 0, Some(&[1; 4]), (1, 1), (0, 0))
        }),
        ("drop", |b| b.gpu.drop_buffer(owner(1, 1).badge, 1)),
    ];
    for ms in [300, 4_900] {
        for (what, call) in calls {
            let mut b = Bench::start(None, |_| {}).unwrap();
            let (_, id) = b.client(by, 1);
            assert_eq!(id, 1);
            b.gpu
                .present(by.badge, 0, id, [rect(0, 0, 1024, 768)])
                .unwrap();
            b.gpu
                .set_pointer(by.badge, 0, Some(&[1; 4]), (1, 1), (0, 0))
                .unwrap();
            b.gpu.move_pointer(by.badge, 0, (5, 5), true).unwrap();
            b.back(|d| (d.slow, d.slow_all) = (ms, ms));
            b.gpu.move_pointer(by.badge, 0, (6, 6), true).unwrap();
            let start = b.gpu.device().now();
            let r = call(&mut b);
            let took = b.gpu.device().now() - start;
            assert!(took <= LONGEST_MS, "{what}: {took} ms");
            assert!(ms > 1_000 || r.is_ok(), "{what}: {r:?}");
            // Nobody waits for the rest: a session's end, and the dark.
            let start = b.gpu.device().now();
            let _ = b.gpu.settle(|_| false).and_then(|()| b.gpu.darken());
            let took = b.gpu.device().now() - start;
            assert!(took <= 2 * LONGEST_MS, "{what}: {took} ms");
        }
    }
}

/// A second one soon after the first, at each step: the run is over, and then
/// nothing is done any more.
#[test]
fn two_end_the_run() {
    let mut over = 0;
    for at in 1..=steps() {
        let started = Bench::start(Some(SMALL), |d| {
            d.lies = vec![(at, Lie::Never), (at + 6, Lie::Type(0x1200))];
        });
        let Ok(mut b) = started else {
            over += 1;
            continue;
        };
        if let Err(why) = session(&mut b) {
            over += 1;
            assert_eq!(why, Ended::Again);
            b.did();
            let r = b.gpu.claim(owner(9, 1), 0);
            assert_eq!(r, Err(Fail::Over(why)));
            assert_eq!(b.gpu.darken(), Err(why));
            assert_eq!(b.gpu.look(), Err(why));
            assert_eq!(b.did(), []);
        }
    }
    assert!(over >= 15, "{over}");
}

/// After a minute without one it is started anew again.
#[test]
fn a_minute_later() {
    let mut b = Bench::start(None, |_| {}).unwrap();
    for n in 1..5 {
        b.gpu.claim(owner(n, 1), 0).unwrap();
        b.back(|d| d.lies.push((1, Lie::Type(0x1202))));
        let m = b.memory(FALLBACK.octets());
        let r = b.import(owner(n, 1), m);
        assert_eq!(r, Err(Fail::No(Refusal::OutputGone)));
        assert!(b.did().contains(&Did::Reset));
        b.gpu.device().pass(60_000);
    }
}

/// It can't be reset. The memory that it may still read stays mapped.
#[test]
fn a_device_that_stays_down() {
    let mut b = Bench::start(None, |_| {}).unwrap();
    let (_, buffer) = b.client(owner(1, 1), 1);
    let all = rect(0, 0, 1024, 768);
    b.gpu.present(owner(1, 1).badge, 0, buffer, [all]).unwrap();
    b.gpu.device().ring(|d| d.reset_looks = u32::MAX);
    b.back(|d| d.lies.push((1, Lie::Never)));
    let r = b.gpu.drop_buffer(owner(1, 1).badge, buffer);
    assert!(matches!(r, Err(Fail::Over(Ended::Fault(_)))), "{r:?}");
    assert_eq!(b.world.borrow().mappings.iter().flatten().count(), 1);
}

/// The device keeps a command of the pointer's, and is started anew while no call of
/// the client's is under way. So the client has heard nothing, and all that it does
/// from time to time is to ask whether the output is still its own, by a claim. That
/// one says it, and the next one is a new claim.
#[test]
fn a_claim_says_what_no_call_did() {
    let by = owner(1, 1);
    let all = || [rect(0, 0, SMALL.width, SMALL.height)];
    let mut b = Bench::small();
    let (_, id) = b.client(by, 7);
    b.gpu.present(by.badge, 0, id, all()).unwrap();
    b.gpu
        .set_pointer(by.badge, 0, Some(&[1; 4]), (1, 1), (0, 0))
        .unwrap();
    b.gpu.move_pointer(by.badge, 0, (5, 5), true).unwrap();
    b.rest().unwrap();
    assert_eq!(b.gpu.claim(by, 0), Ok(None));
    b.back(|d| d.lies.push((1, Lie::Never)));
    b.gpu.move_pointer(by.badge, 0, (6, 6), true).unwrap();
    b.gpu.device().pass(6_000);
    b.did();
    assert_eq!(b.gpu.look(), Ok(()));
    assert!(b.did().contains(&Did::Reset));
    assert_eq!(b.gpu.owner(), None);

    let gone = Err(Fail::No(Refusal::OutputGone));
    assert_eq!(b.gpu.claim(by, 0), gone);
    assert_eq!(b.gpu.owner(), None);
    let (_, id) = b.client(by, 8);
    assert_eq!(b.gpu.present(by.badge, 0, id, all()), Ok(2));
    assert_eq!(b.screen(), Some(Picture::of(SMALL, 8)));
    assert_eq!(b.gpu.claim(by, 0), Ok(None));
}

/// Another client has had the output since. The one that lost it hears that all the
/// same, and doesn't get the output silently.
#[test]
fn another_client_in_between() {
    let (by, other) = (owner(1, 1), owner(2, 2));
    let mut b = Bench::small();
    let (_, id) = b.client(by, 7);
    let all = rect(0, 0, SMALL.width, SMALL.height);
    b.gpu.present(by.badge, 0, id, [all]).unwrap();
    // A buffer is dropped whatever the device does, so this says nothing.
    b.back(|d| d.lies.push((1, Lie::Never)));
    assert_eq!(b.gpu.drop_buffer(by.badge, id), Ok(()));
    assert_eq!(b.gpu.owner(), None);
    b.gpu.claim(other, 0).unwrap();
    b.gpu.settle(|badge| badge != other.badge).unwrap();
    let gone = Err(Fail::No(Refusal::OutputGone));
    assert_eq!(b.gpu.claim(by, 0), gone);
    // Whoever has heard it from another call may claim at once.
    assert_eq!(b.gpu.claim(by, 0), Ok(None));
    b.gpu.device().pass(60_000);
    let m = b.memory(SMALL.octets());
    b.back(|d| d.lies.push((1, Lie::Never)));
    let id = b.import(by, m);
    assert_eq!(id.map(|_| ()), Err(Fail::No(Refusal::OutputGone)));
    assert_eq!(b.gpu.claim(by, 0), Ok(None));
}

/// Any lies, in any session. `play` judges.
#[test]
fn seeded_lies() {
    let seen = std::sync::Mutex::new([0u32; 4]);
    each(2_000, |r| {
        let mut script = vec![0; 80 + r.below(300) as usize];
        for o in &mut script {
            *o = r.next() as u8;
        }
        script[0] |= 1;
        let s = play(&script);
        let mut all = seen.lock().unwrap();
        for (to, from) in all.iter_mut().zip([s.frames, s.gone, s.silent, s.ended]) {
            *to = to.saturating_add(from);
        }
    });
    let [frames, gone, silent, ended] = *seen.lock().unwrap();
    assert!(
        frames > 1_000 && gone > 500 && silent > 3 && ended > 200,
        "{frames} {gone} {silent} {ended}"
    );
}
