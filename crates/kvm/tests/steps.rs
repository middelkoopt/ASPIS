// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The register steps for a panic: what is refused when they are given, and what a
//! run does.

use kvm::steps::{Action, Late, List, MAX_PAGES, MAX_STEPS, Registers, STEP_WORDS, Step, WORDS};
use kvm::{PAGE_SIZE, Status};

const BASE: u64 = 0x1000_8000;

/// A step as the caller writes it.
type Given = (u64, u64, u64);

fn read(steps: &[Given], octets: u64) -> Result<List, Status> {
    let words: Vec<u64> = steps.iter().flat_map(|s| [s.0, s.1, s.2]).collect();
    List::read(steps.len() as u64, |i| words[i as usize], BASE, octets)
}

/// What a run did, and how many reads an octet takes before it is there.
#[derive(Default)]
struct Device {
    writes: Vec<(u64, u8, u32)>,
    reads: Vec<u64>,
    after: usize,
    looks: usize,
}

impl Registers for Device {
    fn write8(&mut self, at: u64, value: u8) {
        self.writes.push((at, 1, value.into()));
    }
    fn write16(&mut self, at: u64, value: u16) {
        self.writes.push((at, 2, value.into()));
    }
    fn write32(&mut self, at: u64, value: u32) {
        self.writes.push((at, 4, value));
    }
    fn read8(&mut self, at: u64) -> u8 {
        self.reads.push(at);
        if self.reads.len() > self.after { 7 } else { 0 }
    }
    fn late(&mut self) -> bool {
        self.looks += 1;
        self.looks >= 5
    }
}

#[test]
fn a_list_is_kept_and_run_in_its_order() {
    let given = [
        (0x3000, 0xffff_ffff, 3),
        (0x14, 0, 1),
        (0x14, 7, 4),
        (0x3ffe, 0xffff, 2),
        (0xfff, 0xff, 1),
    ];
    let l = read(&given, 0x4000).unwrap();
    // The pages in the order in which the steps name them.
    let pages: Vec<u64> = l.pages().collect();
    assert_eq!(pages, [BASE + 0x3000, BASE]);
    let kept = List::from_words(*l.words());
    let steps: Vec<Step> = kept.steps().collect();
    let first = Step {
        at: 0,
        value: 0xffff_ffff,
        action: Action::Write32,
    };
    assert_eq!((steps.len(), steps[0]), (5, first));
    let mut d = Device {
        after: 3,
        ..Device::default()
    };
    assert_eq!(kept.run(&mut d), Ok(()));
    let writes = [
        (0, 4, 0xffff_ffff),
        (0x1014, 1, 0),
        (0xffe, 2, 0xffff),
        (0x1fff, 1, 0xff),
    ];
    assert_eq!(d.writes, writes);
    assert_eq!(d.reads, [0x1014; 4]);
}

/// All reads of a list wait for one time, and nothing comes after a wait that
/// ended.
#[test]
fn a_wait_ends_and_nothing_comes_after_it() {
    let l = read(&[(0, 1, 1), (4, 7, 4), (8, 1, 1)], PAGE_SIZE).unwrap();
    let mut d = Device {
        after: usize::MAX,
        ..Device::default()
    };
    assert_eq!(l.run(&mut d), Err(Late { step: 1 }));
    assert_eq!((d.writes.len(), d.reads.len()), (1, 5));
}

#[test]
fn what_is_no_list_is_refused() {
    let one = |s: Given| read(&[s], 0x2000).map(drop);
    let no = Err(Status::InvalidArgument);
    // The last places that are taken, and the first that aren't.
    for (len, action) in [(1, 1), (2, 2), (4, 3), (1, 4)] {
        assert_eq!(one((0x2000 - len, 0, action)), Ok(()));
        assert_eq!(one((0x2000, 0, action)), no);
        assert_eq!(one((0u64.wrapping_sub(len), 0, action)), no);
        let most = (1 << (8 * len)) - 1;
        assert_eq!(one((0, most, action)), Ok(()));
        assert_eq!(one((0, most + 1, action)), no);
        if len > 1 {
            assert_eq!(one((0x2000 - len + 1, 0, action)), no);
            assert_eq!(one((len / 2, 0, action)), no);
        }
    }
    for action in [0, 5, 1 << 8 | 1, 1 << 32 | 1, u64::MAX] {
        assert_eq!(one((0, 0, action)), no);
    }
}

#[test]
fn the_most_steps_and_pages() {
    let steps = |n: usize| vec![(4, 1, 3); n];
    assert_eq!(read(&steps(MAX_STEPS), 0x1000).unwrap().steps().count(), 38);
    assert_eq!(
        read(&steps(MAX_STEPS + 1), 0x1000),
        Err(Status::InvalidArgument)
    );
    // A count that no word was written for.
    for count in [MAX_STEPS as u64 + 1, 1 << 32, u64::MAX] {
        let r = List::read(count, |_| panic!("it reads"), BASE, 0x1000);
        assert_eq!(r, Err(Status::InvalidArgument));
    }
    let pages = |n: u64| (0..n).map(|p| (p * PAGE_SIZE, 1, 1)).collect::<Vec<_>>();
    let most = MAX_PAGES as u64;
    let l = read(&pages(most), 1 << 20).unwrap();
    assert_eq!(l.pages().count(), MAX_PAGES);
    assert_eq!(
        read(&pages(most + 1), 1 << 20),
        Err(Status::InvalidArgument)
    );
    // The pages may lie anywhere in the memory, and be named again.
    let far = [(0xf_f000, 1, 1), (0, 1, 1), (0xf_f004, 1, 1)];
    assert_eq!(read(&far, 1 << 20).unwrap().pages().count(), 2);
}

/// No step: nothing to map, and nothing to do.
#[test]
fn an_empty_list() {
    let l = read(&[], 0x1000).unwrap();
    assert_eq!((l.pages().count(), l.steps().count()), (0, 0));
    assert_eq!(l.words(), &[0; WORDS]);
    assert_eq!(l.run(&mut Device::default()), Ok(()));
}

/// A caller's IPC buffer has room for the most steps (`kipc::msg::buffer`).
#[test]
fn the_ipc_buffer_has_room() {
    let room = (kipc::msg::buffer::USER_DATA - kipc::msg::buffer::BUFFER_WORDS) / 8;
    assert_eq!(room, 116);
    assert_eq!((room - 1) / STEP_WORDS, MAX_STEPS as u64);
}
