// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The modes, and the reader of a screen's EDID, which believes nothing.

mod common;

use aspis_virtio_gpu::modes::{FALLBACK, MODES, Mode, Modes, Set, TABLE, read};
use common::EDID;
use common::driver::each;

fn names(set: Set) -> Vec<String> {
    set.iter().map(|m| m.to_string()).collect()
}

/// The octet that makes a block's sum right.
fn sum(block: &mut [u8]) {
    let (last, rest) = block.split_last_mut().unwrap();
    *last = rest.iter().fold(0u8, |s, o| s.wrapping_sub(*o));
}

/// QEMU's, in which only the second block names 1920x1080. The first one does
/// too, as a standard timing.
fn only_second() -> [u8; 256] {
    let mut edid = EDID;
    assert_eq!(edid[40..42], [0xd1, 0xc0]);
    edid[40..42].fill(1);
    sum(&mut edid[..128]);
    assert!(read(&edid).unwrap().has(Mode::of(1920, 1080).unwrap()));
    edid
}

/// A first block that names nothing.
fn empty() -> [u8; 128] {
    let mut b = [0; 128];
    b[1..7].fill(0xff);
    b[38..54].fill(1);
    sum(&mut b);
    b
}

#[test]
fn qemus_own() {
    // The preferred one is the window's, 1280x800. There is no 1600x900.
    let all = [
        "1920x1200",
        "1920x1080",
        "1680x1050",
        "1440x900",
        "1280x1024",
        "1280x800",
        "1024x768",
    ];
    assert_eq!(names(read(&EDID).unwrap()), all);
}

#[test]
fn each_place_where_a_size_may_be() {
    let named = |change: &dyn Fn(&mut [u8; 128])| {
        let mut b = empty();
        change(&mut b);
        sum(&mut b);
        names(read(&b).unwrap())
    };
    assert_eq!(named(&|_| {}), [""; 0]);
    assert_eq!(named(&|b| b[36] = 0b1000), ["1024x768"]);
    assert_eq!(named(&|b| b[36] = 0b0001), ["1280x1024"]);
    // Bits that stand for sizes that no table has.
    assert_eq!(named(&|b| b[35] = 0xff), [""; 0]);
    assert_eq!(named(&|b| b[36] = 0b1111_0000), [""; 0]);
    // The standard timings: the four ratios.
    let width = |w: u32| (w / 8 - 31) as u8;
    for (w, ratio, name) in [
        (1920, 0, "1920x1200"),
        (1024, 1, "1024x768"),
        (1280, 2, "1280x1024"),
        (1600, 3, "1600x900"),
    ] {
        let set = |b: &mut [u8; 128]| (b[52], b[53]) = (width(w), ratio << 6 | 60);
        assert_eq!(named(&set), [name]);
        // The same in a descriptor.
        let more = |b: &mut [u8; 128]| {
            b[108 + 3] = 0xfa;
            (b[108 + 5 + 10], b[108 + 5 + 11]) = (width(w), ratio << 6);
        };
        assert_eq!(named(&more), [name]);
    }
    // A timing in full.
    let full = |b: &mut [u8; 128]| {
        b[72..80].copy_from_slice(&[1, 0, 0x90, 0, 0x60, 0x1a, 0, 0x40]);
    };
    assert_eq!(named(&full), ["1680x1050"]);
    // The third list of established ones.
    for (at, bit, name) in [
        (6, 1, "1024x768"),
        (7, 1, "1280x1024"),
        (8, 5, "1440x900"),
        (9, 5, "1680x1050"),
        (10, 0, "1920x1200"),
    ] {
        let set = |b: &mut [u8; 128]| {
            b[54 + 3] = 0xf7;
            b[54 + at] = 1 << bit;
        };
        assert_eq!(named(&set), [name]);
    }
    // Video format 16, in the block that follows.
    let mut both = empty().to_vec();
    both[126] = 1;
    sum(&mut both);
    let mut more = [0; 128];
    more[..7].copy_from_slice(&[2, 3, 7, 0, 0x42, 1, 16 | 0x80]);
    sum(&mut more);
    both.extend(more);
    assert_eq!(names(read(&both).unwrap()), ["1920x1080"]);
    // It counts only if the first block says that it follows.
    both[126] = 0;
    sum(&mut both[..128]);
    assert_eq!(names(read(&both).unwrap()), [""; 0]);
}

#[test]
fn cut_short_at_every_length() {
    let edid = only_second();
    for n in 0..edid.len() {
        let set = read(&edid[..n]);
        assert_eq!(set.is_some(), n >= 128, "{n} octets");
        // The second block has 1920x1080, and is read whole or not at all.
        if let Some(set) = set {
            assert!(!set.has(Mode::of(1920, 1080).unwrap()));
        }
    }
}

#[test]
fn every_octet_changed() {
    let whole = only_second();
    for at in 0..whole.len() {
        for change in 1..=255 {
            let mut edid = whole;
            edid[at] ^= change;
            let set = read(&edid);
            if at < 128 {
                assert_eq!(set, None, "the sum is wrong");
            } else {
                assert!(!set.unwrap().has(Mode::of(1920, 1080).unwrap()));
            }
            // And with the right sum, which only must not go wrong.
            sum(&mut edid[at / 128 * 128..][..128]);
            let _ = read(&edid);
        }
    }
}

#[test]
fn anything_at_all() {
    each(3_000, |r| {
        let mut all = vec![0; 128 * r.below(9) as usize];
        for o in &mut all {
            *o = r.next() as u8;
        }
        if let Some(first) = all.first_chunk_mut::<8>() {
            *first = [0, 255, 255, 255, 255, 255, 255, 0];
        }
        for b in all.as_chunks_mut::<128>().0 {
            if r.once_in(2) {
                b[0] = if r.once_in(2) { 2 } else { b[0] };
            }
            sum(b);
        }
        let _ = read(&all);
    });
}

#[test]
fn a_name_is_one_of_the_tables() {
    for m in TABLE {
        assert_eq!(Mode::named(&m.to_string()), Some(m));
    }
    for bad in [
        "",
        "x",
        "1024",
        "1024x",
        "x768",
        "1024X768",
        " 1024x768",
        "+1024x768",
        "01024x768x",
        "1024x768 ",
        "800x600",
        "99999999999x768",
        "1024x-768",
    ] {
        assert_eq!(Mode::named(bad), None, "{bad:?}");
    }
    assert!(TABLE.contains(&FALLBACK));
}

#[test]
fn what_an_output_offers() {
    let mut set = Set::NONE;
    set.add(1920, 1080);
    set.add(800, 600);
    let wide = Mode::of(1920, 1080).unwrap();
    // The first one is there, though the screen doesn't name it.
    let modes = Modes::new(Some(set), FALLBACK);
    assert_eq!(modes.all().collect::<Vec<_>>(), [FALLBACK, wide]);
    assert_eq!(modes.find(1920, 1080), Some(wide));
    assert_eq!(modes.find(1280, 800), None);
    assert_eq!(modes.find(800, 600), None);
    // Nobody knows what the screen can do.
    let modes = Modes::new(None, wide);
    assert_eq!(modes.all().count(), MODES);
    assert_eq!(modes.all().next(), Some(wide));
}
