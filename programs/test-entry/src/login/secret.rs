// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What people type in the boot test `login`. **All of it is public.** But the
//! program has it hidden, since the test looks for it in the machine's memory
//! (`login-memory`), and that has the whole initial image. So it is only in the
//! open while it is typed, and afterwards the client clears what it left, as a
//! real program does.

use aspis_crypto::{Zeroizing, stack};

const HIDES: u8 = 0xa5;
/// More than a call with it takes of the client's stack.
const WIPED: usize = 96 << 10;

pub struct Typed<const N: usize>([u8; N]);

impl<const N: usize> Typed<N> {
    /// `text` has `N` octets of ASCII.
    const fn hide(text: &str) -> Self {
        let text = text.as_bytes();
        assert!(text.len() == N && text.is_ascii());
        let mut hidden = [0; N];
        let mut i = 0;
        while i < N {
            hidden[i] = text[i] ^ HIDES;
            i += 1;
        }
        Self(hidden)
    }

    /// Does something with the text in the open. Nothing of it is left on the
    /// stack afterwards.
    pub fn with<T>(&self, act: impl FnOnce(&str) -> T) -> T {
        stack::wiped::<WIPED, _>(|| {
            let mut open = Zeroizing::new([0; N]);
            for (to, octet) in open.iter_mut().zip(core::hint::black_box(&self.0)) {
                *to = octet ^ HIDES;
            }
            match core::str::from_utf8(&open[..]) {
                Ok(text) => act(text),
                Err(_) => panic!("no text"),
            }
        })
    }
}

macro_rules! typed {
    ($(#[$about:meta])* $name:ident: $text:literal) => {
        $(#[$about])*
        pub static $name: Typed<{ $text.len() }> = const { Typed::hide($text) };
    };
}

typed!(
    /// The first administrator's code, in the form in which people get one.
    CODE: "c0de-0f7e-57c0-de0f-7e57-c0de-0f7e-0001"
);
typed!(
    /// What they choose for a passphrase.
    PASSPHRASE: "seven quiet otters read by candlelight"
);
typed!(
    /// What somebody else tries.
    WRONG: "seven quiet otters read by moonlight"
);
typed!(
    /// What is too short for anybody's passphrase.
    TOO_SHORT: "otter"
);
