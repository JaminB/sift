//! Every word here is invented, and every key is made when the test runs.

use super::*;
use crate::{
    files::tests::Dir,
    testkit::{Signer, rule_set},
};
use sift_core::pipe::Part;
use sift_filter::{
    normalise,
    rules::{Draft, Then},
};
use std::{fs, time::UNIX_EPOCH};

const NOW: SystemTime = UNIX_EPOCH;

fn keys(signers: &[&Signer]) -> Keys {
    let lines: Vec<_> = signers.iter().map(|s| s.public()).collect();
    Keys::read(&lines.join("\n"))
}

/// A rule set for a Sift of this version and newer ones.
fn for_sift(oldest: [u16; 3]) -> Vec<u8> {
    let mut draft = Draft::new([7; 32], 5, oldest);
    draft.whole("quokkel", Then::Refuse, false).unwrap();
    draft.finish().unwrap()
}

/// With its digest made anew, so that only the bytes changed are what is wrong with it.
fn with(rules: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut body = rules[..rules.len() - 32].to_vec();
    body[at..at + bytes.len()].copy_from_slice(bytes);
    let digest = ring::digest::digest(&ring::digest::SHA256, &body);
    body.extend_from_slice(digest.as_ref());
    body
}

#[test]
fn a_key_is_64_hex_digits() {
    let one = "ab".repeat(32);
    let text = format!(
        "# a comment\n\n  {one}  \n{one}0\n{}\nxy{}\n",
        &one[2..],
        &one[2..]
    );
    assert_eq!(Keys::read(&text).0, [[0xab; 32]]);
    let two = format!("{one}\r\n{}\r\n", "0F".repeat(32));
    assert_eq!(Keys::read(&two).0, [[0xab; 32], [0x0f; 32]]);
    // As many bytes as digits, but not as many letters
    assert!(Keys::read(&"é".repeat(32)).0.is_empty());
    assert!(Keys::read("").0.is_empty());
}

/// Each of them would believe a signature that nobody made: here one is, out of nothing. That shows too that the list has
/// the right points, since `ring` does the sums.
#[test]
fn a_key_that_believes_anybody_is_none() {
    // The point that adds nothing, and the number 0
    let mut made_up = [0; SIGNATURE];
    made_up[0] = 1;
    let believes = |key: &[u8]| {
        let key = UnparsedPublicKey::new(&ED25519, key);
        (0..200u8).any(|n| key.verify(&[n], &made_up).is_ok())
    };
    // All there are: eight points, and six more ways to write four of them that `ring` reads as well
    let mut seen = Vec::new();
    for y in SMALL {
        for sign in [0, 0x80] {
            let mut bytes = y;
            bytes[31] |= sign;
            let line: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            assert!(believes(&bytes), "{line}");
            assert!(Keys::read(&line).0.is_empty(), "{line}");
            assert!(!seen.contains(&bytes), "{line}");
            seen.push(bytes);
        }
    }
    assert_eq!(seen.len(), 14);
    let line = Signer::new().public();
    let known = Keys::read(&line);
    assert!(known.0.len() == 1 && !believes(&known.0[0]));
}

/// A line that is meant as a key and is none would be passed over without a word.
#[test]
fn every_line_of_the_file_is_a_key_or_a_comment() {
    let text = include_str!("../../../../rules-keys.txt");
    let meant = text.lines().map(str::trim);
    let meant = meant.filter(|l| !l.is_empty() && !l.starts_with('#'));
    assert_eq!(meant.count(), Keys::built_in().0.len());
}

/// What the program has, whatever it is, does not hold for a key of a test.
#[test]
fn the_built_in_keys_take_no_test_key() {
    let file = Signer::new().sign(rule_set(5));
    let why = check(file, &Keys::built_in()).unwrap_err();
    assert!(matches!(why, Refused::NoKey | Refused::Signature), "{why}");
}

#[test]
fn only_a_known_key_over_exactly_these_bytes_counts() {
    let (ours, second, other) = (Signer::new(), Signer::new(), Signer::new());
    let known = keys(&[&ours, &second]);
    let file = ours.sign(rule_set(5));
    let signed = check(file.clone(), &known).unwrap();
    assert_eq!(signed.rules().version(), 5);
    let mut start = Start::default();
    signed.hand_to(&mut start);
    assert_eq!(start.part(Part::Rules), Some(&rule_set(5)[..]));
    assert!(check(second.sign(rule_set(5)), &known).is_ok());

    let refused = |file: Vec<u8>| check(file, &known).unwrap_err();
    assert_eq!(refused(other.sign(rule_set(5))), Refused::Signature);
    // Not signed at all, and a signature of something else
    assert_eq!(refused(rule_set(5)), Refused::Signature);
    let mixed = [rule_set(6), file[file.len() - SIGNATURE..].to_vec()].concat();
    assert_eq!(refused(mixed), Refused::Signature);
    // Cut anywhere, longer, or one bit changed anywhere
    for cut in 0..file.len() {
        assert_eq!(refused(file[..cut].to_vec()), Refused::Signature, "{cut}");
    }
    assert_eq!(refused([&file[..], b"\0"].concat()), Refused::Signature);
    for at in 0..file.len() {
        let mut damaged = file.clone();
        damaged[at] ^= 1 << (at % 8);
        assert_eq!(refused(damaged), Refused::Signature, "{at}");
    }
    let nobody = check(file, &Keys::read("# none")).unwrap_err();
    assert_eq!(nobody, Refused::NoKey);
}

/// Nothing of a file is told apart before its signature is good.
#[test]
fn a_bad_signature_is_all_that_is_said_of_a_bad_file() {
    let known = keys(&[&Signer::new()]);
    for bytes in [for_sift([u16::MAX; 3]), b"SIFTRULE".repeat(20), vec![0; 64]] {
        let why = check(Signer::new().sign(bytes), &known).unwrap_err();
        assert_eq!(why, Refused::Signature);
    }
}

#[test]
fn a_signed_file_must_still_be_for_this_sift() {
    let signer = Signer::new();
    let known = keys(&[&signer]);
    let look = |bytes: Vec<u8>| check(signer.sign(bytes), &known).map(|s| s.rules().version());
    let no = |why| Err(Refused::Unusable(why));
    // This very version, and the next
    assert_eq!(look(for_sift(sift_core::VERSION)), Ok(5));
    let [a, b, c] = sift_core::VERSION;
    assert_eq!(look(for_sift([a, b, c + 1])), no(Unusable::TooNew));

    let good = rule_set(5);
    let version = normalise::VERSION.to_le_bytes();
    assert_eq!(look(with(&good, 10, &version)), Ok(5));
    let next = (normalise::VERSION + 1).to_le_bytes();
    let before = (normalise::VERSION - 1).to_le_bytes();
    for other in [next, before] {
        assert_eq!(look(with(&good, 10, &other)), no(Unusable::Normaliser));
    }
    assert_eq!(look(with(&good, 8, &[9])), no(Unusable::Format));
    assert_eq!(look(Vec::new()), no(Unusable::NotRules));
    let mut damaged = good.clone();
    damaged[30] ^= 1;
    assert_eq!(look(damaged), no(Unusable::Damaged));
    assert_eq!(look(good[..good.len() - 1].to_vec()), no(Unusable::Damaged));
    // It has all that belongs to a rule set, and no rule in it: that would be an off switch
    let mut empty = good[..60].to_vec();
    empty.extend([0; 2 + 32 + 12 + 2 + 8 + 32]);
    assert_eq!(look(with(&empty, 0, &good[..8])), no(Unusable::Empty));
}

#[test]
fn the_largest_file_is_read_and_one_byte_more_is_not() {
    let dir = Dir::new("rules-size");
    let data = Data::open(&dir.0).unwrap();
    let signer = Signer::new();
    let known = keys(&[&signer]);
    let told = |size: usize| {
        let file = signer.sign(vec![0; size]);
        data.save(Kept::Rules, |f| f.write_all(&file)).unwrap();
        load_with(&data, &known, NOW, None)
            .unwrap()
            .0
            .unwrap_err()
            .file
    };
    let read = Refused::Unusable(Unusable::NotRules);
    assert_eq!(told(MAX_FILE - SIGNATURE), read);
    assert_eq!(told(MAX_FILE - SIGNATURE + 1), Refused::Unreadable);
}

/// A signed set of this version.
fn set(version: u64) -> Result<Signed, Refused> {
    let signer = Signer::new();
    check(signer.sign(rule_set(version)), &keys(&[&signer]))
}

/// Every pair of the two, and what was in use before.
#[test]
fn the_newer_is_used_and_never_an_older_one_than_before() {
    use Refused::{Missing, Older, Overtaken, Signature, Unknown};
    let choose = |file: Result<u64, Refused>, built_in: Result<u64, Refused>, seen| {
        let chosen = choose(file.and_then(set), built_in.and_then(set), seen);
        chosen
            .map(|(signed, instead_of)| (signed.rules.version(), instead_of))
            .map_err(|none| (none.file, none.built_in))
    };
    for (file, built_in, seen, want) in [
        // A first start
        (Err(Missing), Err(Missing), None, Err((Missing, Missing))),
        (Err(Missing), Ok(3), None, Ok((3, Some(Missing)))),
        (Ok(4), Err(Missing), None, Ok((4, None))),
        (Ok(4), Ok(3), None, Ok((4, None))),
        (Ok(3), Ok(3), None, Ok((3, None))),
        // A newer program brought a newer one
        (Ok(4), Ok(5), None, Ok((5, Some(Overtaken)))),
        (Ok(4), Ok(5), Some(4), Ok((5, Some(Overtaken)))),
        // The same again
        (Ok(4), Ok(3), Some(4), Ok((4, None))),
        // The file was deleted
        (Err(Missing), Ok(3), Some(3), Ok((3, Some(Missing)))),
        (Err(Missing), Ok(3), Some(4), Err((Missing, Older))),
        // An older one was put back
        (Ok(3), Ok(2), Some(4), Err((Older, Older))),
        (Ok(3), Ok(4), Some(4), Ok((4, Some(Older)))),
        // It is damaged
        (Err(Signature), Ok(3), Some(3), Ok((3, Some(Signature)))),
        (Err(Signature), Ok(3), Some(4), Err((Signature, Older))),
        (Err(Signature), Ok(3), None, Err((Signature, Unknown))),
        (
            Err(Signature),
            Err(Missing),
            Some(3),
            Err((Signature, Missing)),
        ),
        // Not the built-in one, which would be a mistake of ours
        (Ok(4), Err(Signature), Some(4), Ok((4, None))),
        (
            Err(Missing),
            Err(Signature),
            None,
            Err((Missing, Signature)),
        ),
        // Version 0 is one like any other
        (Ok(0), Err(Missing), None, Ok((0, None))),
        (Ok(0), Err(Missing), Some(0), Ok((0, None))),
        (Ok(0), Err(Missing), Some(1), Err((Older, Missing))),
    ] {
        assert_eq!(
            choose(file, built_in, seen),
            want,
            "{file:?} {built_in:?} {seen:?}"
        );
    }
}

/// The file with the last version, over restarts, deleted files and old copies.
#[test]
fn what_was_in_use_is_remembered() {
    let dir = Dir::new("rules-seen");
    let signer = Signer::new();
    let known = keys(&[&signer]);
    let built_in = signer.sign(rule_set(2));
    let path = dir.0.join("rules/rules.bin");
    let seen_at = dir.0.join("rules/seen");
    // Each is a new start
    let start = || {
        let data = Data::open(&dir.0).unwrap();
        let (chosen, events) = load_with(&data, &known, NOW, Some(&built_in)).unwrap();
        (chosen.map(|s| s.rules.version()).ok(), events)
    };
    let put = |version| {
        let data = Data::open(&dir.0).unwrap();
        let file = signer.sign(rule_set(version));
        data.save(Kept::Rules, |f| f.write_all(&file)).unwrap();
    };
    let says = |why| Event::RulesRefused(Source::File, why);
    let built_in_is = |why| Event::RulesRefused(Source::BuiltIn, why);

    assert_eq!(start(), (Some(2), vec![Event::RulesInUse(2)]));
    put(7);
    assert_eq!(start(), (Some(7), vec![Event::RulesInUse(7)]));
    assert_eq!(start(), (Some(7), vec![Event::RulesInUse(7)]));
    // An older one is put back, then none, then a damaged one
    put(6);
    let none = vec![
        says(Refused::Older),
        built_in_is(Refused::Older),
        Event::NoRules,
    ];
    assert_eq!(start(), (None, none));
    fs::remove_file(&path).unwrap();
    let none = vec![built_in_is(Refused::Older), Event::NoRules];
    assert_eq!(start(), (None, none));
    fs::write(&path, "plum").unwrap();
    let none = vec![
        says(Refused::Signature),
        built_in_is(Refused::Older),
        Event::NoRules,
    ];
    assert_eq!(start(), (None, none));
    // The refused file stays as it is, and refusing it changes nothing
    assert_eq!(fs::read(&path).unwrap(), b"plum");
    put(7);
    assert_eq!(start().0, Some(7));

    // With the word of what was used gone too, a damaged file is still no first start
    fs::write(&path, "plum").unwrap();
    fs::remove_file(&seen_at).unwrap();
    let none = vec![
        says(Refused::Signature),
        built_in_is(Refused::Unknown),
        Event::NoRules,
    ];
    assert_eq!(start(), (None, none));
    assert!(!seen_at.exists());
}

#[test]
fn a_damaged_word_of_what_was_used_ends_the_start() {
    let dir = Dir::new("rules-seen-damaged");
    let data = Data::open(&dir.0).unwrap();
    let signer = Signer::new();
    let known = keys(&[&signer]);
    let file = signer.sign(rule_set(7));
    data.save(Kept::Rules, |f| f.write_all(&file)).unwrap();
    let good = load_with(&data, &known, NOW, None).unwrap().0.unwrap();
    let path = dir.0.join("rules/seen");
    let bytes = fs::read(&path).unwrap();
    assert_eq!((good.rules.version(), seen(&bytes)), (7, Some(7)));
    for at in 0..bytes.len() * 8 {
        let mut damaged = bytes.clone();
        damaged[at / 8] ^= 1 << (at % 8);
        assert_eq!(seen(&damaged), None, "{at}");
    }
    for damaged in [
        &bytes[..15],
        &bytes[..8],
        b"",
        &[&bytes[..], b"\0"].concat(),
    ] {
        fs::write(&path, damaged).unwrap();
        let why = load_with(&data, &known, NOW, None).unwrap_err();
        assert_eq!(why, files::Error::Unreadable("rules/seen"));
        assert_eq!(fs::read(&path).unwrap(), damaged);
    }
    for version in [0, 1, u64::MAX] {
        assert_eq!(seen(&seen_as_bytes(version)), Some(version));
    }
}

/// What cannot be remembered is not used.
#[test]
fn a_version_that_cannot_be_written_down_is_not_used() {
    let dir = Dir::new("rules-seen-held");
    let data = Data::open(&dir.0).unwrap();
    let signer = Signer::new();
    let known = keys(&[&signer]);
    let file = signer.sign(rule_set(7));
    data.save(Kept::Rules, |f| f.write_all(&file)).unwrap();
    // A folder with something in it, where the new file is written first
    fs::create_dir_all(dir.0.join("rules/seen.tmp/plum")).unwrap();
    let why = load_with(&data, &known, NOW, None).unwrap_err();
    assert!(matches!(why, files::Error::Io("rules/seen", _)), "{why}");
}

#[test]
fn what_is_said_names_a_reason_and_no_rule() {
    let none = NoRules {
        file: Refused::Unusable(Unusable::TooNew),
        built_in: Refused::Missing,
    };
    assert_eq!(
        none.to_string(),
        "no rule set can be used, and without one nothing is crawled. rules/rules.bin: the rule set needs a newer Sift. \
         the built-in rule set: there is none"
    );
    assert_eq!((NoRules::STATUS, NoRules::CODE), (503, "rules"));
    let signer = Signer::new();
    let signed = check(signer.sign(rule_set(5)), &keys(&[&signer])).unwrap();
    assert_eq!(format!("{signed:?}"), "rule set 5");
    let all = [
        Refused::Missing,
        Refused::Unreadable,
        Refused::NoKey,
        Refused::Signature,
        Refused::Unusable(Unusable::Empty),
        Refused::Older,
        Refused::Overtaken,
        Refused::Unknown,
    ];
    let mut said: Vec<_> = all.iter().map(Refused::to_string).collect();
    said.dedup();
    assert_eq!(said.len(), all.len());
}

/// What came by HTTPS is held to the same as the file: who signed it.
#[test]
fn a_fetched_rule_set_counts_only_with_a_good_signature() {
    let signer = Signer::new();
    let rules = for_sift([0, 0, 1]);
    let whole = signer.sign(rules.clone());
    let come = |bytes: &[u8], by: &Signer| {
        let file = Unchecked::new(bytes.to_vec());
        fetched_with(file, &keys(&[by])).map(|s| s.rules().version())
    };
    assert_eq!(come(&whole, &signer), Ok(5));
    let mut other = whole.clone();
    other[9] ^= 1;
    for bytes in [&other[..], &rules, &whole[1..], b"", b"<html>"] {
        assert_eq!(come(bytes, &signer), Err(Refused::Signature));
    }
    assert_eq!(come(&whole, &Signer::new()), Err(Refused::Signature));
    // Under the keys of the program, or without any
    assert!(fetched(Unchecked::new(whole)).is_err());
}
