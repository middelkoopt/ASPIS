// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands' octets, written by hand from VIRTIO 1.4, section 5.7.6, and
//! what an answer must be.

use aspis_virtio_gpu::damage::Rect;
use aspis_virtio_gpu::wire::{Command, Cursor, EDID_ANSWER, Format, HEADER, Wrong, entry, read};

const FENCE: u64 = 0x1122_3344_5566_7788;

/// The octets of hexadecimal digits, with spaces between them.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| char::from(b).to_digit(16).unwrap() as u8)
        .collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[a, b]| a << 4 | b)
        .collect()
}

/// The header: the type, the flag for a fence, the fence, no context, no ring.
fn header(kind: &str) -> String {
    format!("{kind} 01000000 8877665544332211 00000000 00 000000")
}

const RECT: Rect = Rect {
    x: 1,
    y: 0x203,
    width: 0x300,
    height: 5,
};
const RECT_TEXT: &str = "01000000 03020000 00030000 05000000";

#[test]
fn each_command_in_octets() {
    let resource = 7;
    let rect = RECT;
    let cases = [
        (Command::Edid, "0a010000", "00000000 00000000".to_string()),
        (
            Command::Create {
                resource,
                format: Format::Bgrx,
                width: 0x400,
                height: 0x300,
            },
            "01010000",
            "07000000 02000000 00040000 00030000".into(),
        ),
        (Command::Unref(7), "02010000", "07000000 00000000".into()),
        (
            Command::SetScanout { resource, rect },
            "03010000",
            format!("{RECT_TEXT} 00000000 07000000"),
        ),
        (
            Command::Flush { resource, rect },
            "04010000",
            format!("{RECT_TEXT} 07000000 00000000"),
        ),
        (
            Command::Transfer {
                resource,
                rect,
                offset: 0x1_0203_0405,
            },
            "05010000",
            format!("{RECT_TEXT} 0504030201000000 07000000 00000000"),
        ),
        (
            Command::Attach {
                resource,
                entries: 0x102,
            },
            "06010000",
            "07000000 02010000".into(),
        ),
        (Command::Detach(7), "07010000", "07000000 00000000".into()),
    ];
    for (command, kind, rest) in cases {
        let wanted = hex(&(header(kind) + &rest));
        assert_eq!(command.octets(FENCE).as_slice(), wanted, "{command:?}");
    }
}

#[test]
fn the_pointers_commands_in_octets() {
    let cursor = Cursor {
        image: true,
        x: 5,
        // Three rows above the screen.
        y: 0u32.wrapping_sub(3),
        resource: 9,
        hot: (1, 3),
    };
    let none = "00000000 0000000000000000 00000000 00 000000";
    let rest = "00000000 05000000 fdffffff 00000000 09000000 01000000 03000000 00000000";
    for (image, kind) in [(true, "00030000"), (false, "01030000")] {
        let octets = Cursor { image, ..cursor }.octets();
        assert_eq!(octets.as_slice(), hex(&format!("{kind} {none} {rest}")));
        assert_eq!(octets.as_slice().len(), 56);
    }
    let hidden = Cursor::NONE.octets();
    assert_eq!(hidden.as_slice()[40..44], [0; 4]);
}

#[test]
fn an_entry_of_a_list() {
    let wanted = hex("0807060504030201 00100000 00000000");
    assert_eq!(entry(0x0102_0304_0506_0708, 4096).as_slice(), wanted);
}

/// An answer's header.
fn answer(kind: u32, flags: u32, fence: u64) -> [u8; HEADER] {
    let mut all = [0; HEADER];
    all[..4].copy_from_slice(&kind.to_le_bytes());
    all[4..8].copy_from_slice(&flags.to_le_bytes());
    all[8..16].copy_from_slice(&fence.to_le_bytes());
    all
}

#[test]
fn only_the_right_answer_is_one() {
    let (plain, edid) = (Command::Unref(1), Command::Edid);
    let ok = answer(0x1100, 1, FENCE);
    let with_edid = answer(0x1104, 1, FENCE);
    assert_eq!(read(&ok, HEADER, &plain, FENCE), Ok(()));
    assert_eq!(read(&with_edid, EDID_ANSWER, &edid, FENCE), Ok(()));

    let nonsense = Err(Wrong::Nonsense);
    // Each length but the right one.
    for octets in 0..=EDID_ANSWER {
        if octets != HEADER {
            assert_eq!(read(&ok, octets, &plain, FENCE), nonsense, "{octets}");
        }
        if octets != EDID_ANSWER {
            assert_eq!(read(&with_edid, octets, &edid, FENCE), nonsense, "{octets}");
        }
    }
    // The answer to another command.
    assert_eq!(read(&ok, EDID_ANSWER, &edid, FENCE), nonsense);
    assert_eq!(read(&with_edid, HEADER, &plain, FENCE), nonsense);
    // An older fence, in each octet, and none.
    for bit in 0..64 {
        let other = answer(0x1100, 1, FENCE ^ 1 << bit);
        assert_eq!(read(&other, HEADER, &plain, FENCE), nonsense, "bit {bit}");
    }
    assert_eq!(
        read(&answer(0x1100, 0, FENCE), HEADER, &plain, FENCE),
        nonsense
    );
    // Each type but the right one.
    for kind in (0..0x2000).chain([u32::MAX, 0x8000_1100]) {
        let got = read(&answer(kind, 1, FENCE), HEADER, &plain, FENCE);
        let wanted = match kind {
            0x1100 => Ok(()),
            0x1201 => Err(Wrong::OutOfMemory),
            0x1200..0x1300 => Err(Wrong::Error(kind)),
            _ => nonsense,
        };
        assert_eq!(got, wanted, "{kind:#x}");
    }
}
