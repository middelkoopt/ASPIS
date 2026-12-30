// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The person who founds a realm, and what they are asked.
//!
//! **Everything is asked before anything is written,** and in words: nobody is
//! asked for what they can't know. What the node asks is `aspis_ceremony::
//! questions`', and this is what it takes to answer that ([`super::talk`]).
//! Each name is checked here too, so that a wrong one is typed again at once
//! and not after a boot. The node decides.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aspis_ceremony::code::Code;
use aspis_ceremony::hand_over::RecoveryKey;
use aspis_names::name::is_node_name;
use aspis_seal::Phrase;
use aspis_seal::phrase::{LEAST, MOST, Weak};
use zeroize::Zeroizing;

use super::Names;
use crate::qemu;

/// The person stopped, or is gone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stopped;

impl From<Stopped> for String {
    fn from(_: Stopped) -> String {
        "Stopped.".into()
    }
}

/// A person at a terminal, or a test's.
pub trait Person {
    /// Says something.
    fn tell(&mut self, text: &str) -> Result<(), Stopped>;
    /// Asks for a line.
    fn ask(&mut self, question: &str) -> Result<String, Stopped>;
    /// Asks for a line that isn't shown while it is typed.
    fn hidden(&mut self, question: &str) -> Result<Phrase, Stopped>;
    /// Shows a text with secrets while `then` runs, and takes it back after
    /// that, however it ended.
    fn shows(
        &mut self,
        text: &Zeroizing<String>,
        then: &mut dyn FnMut(&mut dyn Person) -> Result<(), String>,
    ) -> Result<(), String>;
    /// Whether they want to stop. It doesn't wait.
    fn stops(&mut self) -> bool;
    /// The time by the clock that they vouched for, in seconds since 1970.
    fn clock(&self) -> i64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
    }
}

/// What they answered.
pub struct Given {
    pub domain: String,
    pub administrator: String,
    pub passphrase: Phrase,
}

/// How often a question is asked again.
const TRIES: u32 = 5;
/// What somebody types to have a realm founded.
const WORD: &str = "found";

/// Asks for all that a founding needs. Nothing is written.
pub fn ask(p: &mut dyn Person, names: &Names) -> Result<Given, String> {
    p.tell(
        "This founds a realm on a new node in QEMU.\n\n\
         It will be a test realm, for good. Its certificates have a number that is kept for\n\
         examples, and it can never become a real one. The build is a test build, whose disk\n\
         isn't well protected against guessing, and which isn't made to keep secrets.\n",
    )?;
    let domain = again(p, |p| {
        let domain = p.ask(
            "The realm's name. It is a domain name, such as realm.example, and stands in every\n\
             certificate. It can't be changed later:",
        )?;
        is_domain(&domain)?;
        match p.ask("The same name once more:")? == domain {
            true => Ok(domain),
            false => Err(Again("The two aren't the same.".into())),
        }
    })?;
    let administrator = again(p, |p| {
        let name =
            p.ask("The name that the first administrator will type to log in, such as alice:")?;
        match is_node_name(name.as_bytes()) {
            true => Ok(name),
            false => Err(Again(
                "A name has 1 to 63 lowercase letters, digits and hyphens, and no hyphen first \
                 or last."
                    .into(),
            )),
        }
    })?;
    let time = qemu::rtc_base(p.clock()).replace('T', " ");
    again(p, |p| {
        let answer = p.ask(&format!(
            "This computer's clock says {time} UTC. The realm's first certificates get their\n\
             dates from it. Is it right? [yes]"
        ))?;
        match answer.trim() {
            "" | "y" | "yes" => Ok(()),
            "n" | "no" => Err(Again::or_stop(
                "Set this computer's clock first, then run this again.",
            )),
            _ => Err(Again("Type yes or no.".into())),
        }
    })?;
    let passphrase = again(p, |p| {
        let phrase = p.hidden(
            "A passphrase for the node's disk. The node asks for it at each start, and nobody can\n\
             reset it. Five random words are good. Don't use one that you use elsewhere:",
        )?;
        if let Err(weak) = phrase.check_new() {
            return Err(Again(format!(
                "That can't be the passphrase: {}.",
                why(weak)
            )));
        }
        let more = p.hidden("The passphrase once more:")?;
        match more.as_bytes() == phrase.as_bytes() {
            true => Ok(phrase),
            false => Err(Again("The two aren't the same.".into())),
        }
    })?;
    let disk = |path: &Path| path.display().to_string();
    let word = p.ask(&format!(
        "\nThe realm {domain}, with {administrator} as its first administrator, in these files:\n\n  \
           {}\n  {}\n\n\
         It takes some minutes. At the end you need paper and a pen.\n\
         Type \"{WORD}\" to do it, or anything else to stop:",
        disk(&names.disk),
        disk(&names.root_key),
    ))?;
    match word.trim() {
        WORD => Ok(Given {
            domain,
            administrator,
            passphrase,
        }),
        _ => Err("Not founded, and nothing was written.".into()),
    }
}

/// Why a question is asked again.
struct Again(String);

impl Again {
    /// An answer after which there is nothing to ask.
    fn or_stop(why: &str) -> Self {
        Self(format!("{STOP}{why}"))
    }
}

/// What a reason begins with after which nothing is asked again.
const STOP: &str = "\0";

impl From<Stopped> for Again {
    fn from(_: Stopped) -> Self {
        Self::or_stop(&String::from(Stopped))
    }
}

fn again<T>(
    p: &mut dyn Person,
    mut ask: impl FnMut(&mut dyn Person) -> Result<T, Again>,
) -> Result<T, String> {
    for _ in 0..TRIES {
        match ask(p) {
            Ok(given) => return Ok(given),
            Err(Again(why)) => match why.strip_prefix(STOP) {
                Some(why) => return Err(why.into()),
                None => p.tell(&why)?,
            },
        }
    }
    Err("That is enough tries. Nothing was written.".into())
}

fn why(weak: Weak) -> String {
    match weak {
        Weak::TooShort => format!("it needs {} characters at least", LEAST),
        Weak::TooLong => format!("it can have {} characters at most", MOST),
        Weak::FewDifferent => "it has too few different characters".into(),
        Weak::Listed => "it is one of those that everybody tries first".into(),
    }
}

/// Whether a realm can have this name, by the rules of `aspis_x509::
/// RealmDomain`, which the node applies. A test holds this to them.
fn is_domain(name: &str) -> Result<(), Again> {
    let of = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let label = |l: &str| {
        (1..=63).contains(&l.len()) && l.chars().all(of) && !l.starts_with('-') && !l.ends_with('-')
    };
    let labels: Vec<&str> = name.split('.').collect();
    let starts = |l: &&str| l.starts_with(|c: char| c.is_ascii_lowercase());
    let why = match () {
        () if name.len() > 249 => "it is too long",
        () if labels.len() < 2 => "it needs a dot, as in realm.example",
        () if labels.len() > 8 => "it has more than 8 parts",
        () if !labels.iter().all(|l| label(l)) => {
            "each part between two dots has 1 to 63 lowercase letters, digits and hyphens, and no \
             hyphen first or last"
        }
        () if !labels.last().is_some_and(starts) => "its last part must begin with a letter",
        () if name == "none.invalid" => "that name means that there is none",
        () => return Ok(()),
    };
    Err(Again(format!("A realm can't have this name: {why}.")))
}

/// The recovery key as it is shown: 64 digits in 8 groups.
pub fn recovery_text(key: &RecoveryKey) -> Zeroizing<String> {
    const GROUP: usize = 4;
    // It never grows, since that would leave a copy.
    let mut text = Zeroizing::new(String::with_capacity(72));
    for (n, octet) in key.octets().iter().enumerate() {
        if n > 0 && n % GROUP == 0 {
            text.push(' ');
        }
        for digit in [octet >> 4, octet & 0xf] {
            text.push(char::from_digit(digit.into(), 16).unwrap_or('?'));
        }
    }
    text
}

/// Whether this is the recovery key, typed with spaces and hyphens wherever
/// they are, in either case. `tools/crash-copies` reads the same form.
pub fn recovery_is(typed: &Phrase, key: &RecoveryKey) -> bool {
    let Some(typed) = typed.as_bytes() else {
        return false;
    };
    let digits = typed.iter().filter(|c| !matches!(c, b' ' | b'-'));
    let mut digits = digits.map(|c| char::from(*c).to_digit(16));
    let mut same = true;
    for octet in key.octets() {
        for want in [octet >> 4, octet & 0xf] {
            same &= digits.next().flatten() == Some(want.into());
        }
    }
    same && digits.next().is_none()
}

/// Whether this is the first administrator's code, as the node will read it.
pub fn code_is(typed: &Phrase, code: &Code) -> bool {
    let typed = typed.as_bytes().and_then(Code::read);
    typed.is_some_and(|typed| {
        let both = typed.octets().iter().zip(code.octets());
        both.fold(0, |all, (a, b)| all | (a ^ b)) == 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The node's rule and this one agree.
    #[test]
    fn a_realms_name() {
        let long = |n: usize| format!("{}.example", "a".repeat(n));
        let parts = |n: usize| vec!["a"; n].join(".");
        let total = |n: usize| format!("{}{}", "a.".repeat(3), "b".repeat(n - 6));
        let mut good = 0;
        for name in [
            "realm.example".into(),
            "a.b".into(),
            "my-realm.example".into(),
            "1a.example".into(),
            "xn--bcher-kva.example".into(),
            long(63),
            long(64),
            parts(2),
            parts(8),
            parts(9),
            total(60),
            vec!["a".repeat(60); 4].join(".") + ".abcde",
            vec!["a".repeat(60); 4].join(".") + ".abcdef",
            "realm".into(),
            String::new(),
            ".".into(),
            "a..b".into(),
            ".a.b".into(),
            "a.b.".into(),
            "-a.b".into(),
            "a-.b".into(),
            "Realm.example".into(),
            "realm.example ".into(),
            "re alm.example".into(),
            "r\u{e9}alm.example".into(),
            "a.1b".into(),
            "a.b1".into(),
            "10.0.0.1".into(),
            "a_b.example".into(),
            "none.invalid".into(),
            "one.invalid".into(),
        ] {
            let node = aspis_x509::RealmDomain::parse(&name).is_ok();
            assert_eq!(is_domain(&name).is_ok(), node, "{name}");
            good += u32::from(node);
        }
        assert!(good > 8);
    }

    #[test]
    fn the_recovery_key_typed_back() {
        let octets: [u8; 32] = core::array::from_fn(|i| (i * 7 + 0x1b) as u8);
        let key = RecoveryKey::copied(&octets).unwrap();
        let text = recovery_text(&key);
        assert_eq!(text.len(), 71);
        assert_eq!(text.split(' ').count(), 8);
        let is = |text: &str| {
            let mut typed = Phrase::new();
            assert!(text.chars().all(|c| typed.push(c)));
            recovery_is(&typed, &key)
        };
        let plain = text.replace(' ', "");
        for good in [
            &text[..],
            &plain,
            &text.to_uppercase(),
            &text.replace(' ', "-"),
            &format!(" {plain} "),
        ] {
            assert!(is(good), "{good}");
        }
        for bad in [
            "",
            &plain[1..],
            &format!("{plain}0"),
            &format!("0{plain}"),
            &plain.replacen('1', "2", 1),
            &plain.replacen('1', "g", 1),
            &"0".repeat(64),
        ] {
            assert!(!is(bad), "{bad}");
        }
    }

    #[test]
    fn the_code_typed_back() {
        let code = Code::copied(&core::array::from_fn(|i| (i * 11 + 0x1c) as u8)).unwrap();
        let text = code.text().as_str().to_string();
        let is = |text: &str| {
            let mut typed = Phrase::new();
            assert!(text.chars().all(|c| typed.push(c)));
            code_is(&typed, &code)
        };
        for good in [
            &text[..],
            &text.replace('-', ""),
            &text.replace('-', " "),
            &text.to_uppercase(),
        ] {
            assert!(is(good), "{good}");
        }
        for bad in [
            "",
            &text[1..],
            &format!("{text}0"),
            &text.replacen('1', "2", 1),
            &text.replacen('1', "l", 1),
            &"0".repeat(32),
        ] {
            assert!(!is(bad), "{bad}");
        }
    }
}
