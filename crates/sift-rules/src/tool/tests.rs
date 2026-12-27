//! Every word here is invented, and every key is made by the test that uses it.

use super::*;
use ring::signature::{ED25519, UnparsedPublicKey};
use sift_filter::{
    compile::Why,
    rules::{Draft, Then},
};

/// A folder of the test's own, gone afterwards.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = format!("sift-rules-{}-{name}", std::process::id());
        let dir = std::env::temp_dir().join(dir);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, text: &str) -> OsString {
        fs::write(self.0.join(name), text).unwrap();
        self.path(name)
    }

    fn path(&self, name: &str) -> OsString {
        self.0.join(name).into()
    }

    fn holds(&self) -> Vec<String> {
        let all = fs::read_dir(&self.0).unwrap();
        let names = all.map(|e| e.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn asked(args: &[OsString]) -> Result<String, Error> {
    let mut said = Vec::new();
    run(args.iter().cloned(), &mut said)?;
    Ok(String::from_utf8(said).unwrap())
}

fn args(words: &str) -> Vec<OsString> {
    words.split_whitespace().map(OsString::from).collect()
}

fn build(key: OsString, words: OsString, rules: OsString, out: OsString) -> Vec<OsString> {
    let mut all = args("build --first --version 7 --oldest 0.0.1 --key");
    all.extend([key, "--words".into(), words, "--out".into(), out, rules]);
    all
}

const RULES: &str = "a-1\tmarble\tword\tquokkel\n\
                     a-2\tmarble\tglob\tzorb*\n\
                     a-3\tmarble\tphrase\tze blick\n\
                     a-4\tmarble\tword\tze\n\
                     a-5\tmarble\tword\t7531\n\
                     a-6\tmarble\tword\tvéldro\n";

/// From nothing to a file the keeper takes: the rule set, and behind it 64 bytes signed with the key.
#[test]
fn a_key_is_made_and_a_set_is_signed_with_it() {
    let dir = Dir::new("build");
    let (key, out) = (dir.path("key"), dir.path("rules.bin"));
    let said = asked(&["key".into(), key.clone()]).unwrap();
    let half = said.lines().last().unwrap().to_owned();
    assert_eq!(half.len(), 64);
    let public: Vec<u8> = (0..32)
        .map(|n| u8::from_str_radix(&half[2 * n..2 * n + 2], 16).unwrap())
        .collect();
    assert!(owner_only::is(&File::open(&key).unwrap()).unwrap());

    let words = dir.write("words", "quok\nkel\n");
    let rules = dir.write("rules.tsv", RULES);
    let ask = build(key.clone(), words.clone(), rules.clone(), out.clone());
    let said = asked(&ask).unwrap();
    let file = fs::read(&out).unwrap();
    let end = format!(
        "{} bytes were written, version 7, for version {} of the normaliser, signed with the key {half}\n\
         SIFT DOES NOT KNOW THIS KEY: no Sift uses the rule set until it is built with the key\n\
         There was no rule set before.\n",
        file.len(),
        normalise::VERSION
    );
    let report = "6 entries make 6 rules. 2 ordinary words were given.\n\
                  1 consist of two ordinary words, so they are missed when written apart: a-1\n\
                  1 have a '*', so they are missed when written apart: a-2\n\
                  1 have a text whose words have one or two characters, which many names hold by accident: a-4\n\
                  1 have a text of digits only, which many names hold by accident: a-5\n\
                  1 are written with letters outside ASCII and mean the same as in plain ASCII: a-6\n";
    assert_eq!(said, format!("{report}{end}"));

    let (body, signature) = file.split_at(file.len() - 64);
    let public = UnparsedPublicKey::new(&ED25519, public);
    assert!(public.verify(body, signature).is_ok());
    assert!(public.verify(&body[1..], signature).is_err());
    let set = RuleSet::load(body, [0, 0, 1]).unwrap();
    assert_eq!(set.version(), 7);
    assert!(RuleSet::load(body, [0, 0, 0]).is_err());

    // Nothing else is left, and no text of a rule in what is
    assert_eq!(dir.holds(), ["key", "rules.bin", "rules.tsv", "words"]);
    for word in ["quokkel", "zorb", "blick", "marble", "a-1"] {
        let held = file.windows(word.len()).any(|w| w == word.as_bytes());
        assert!(!held, "{word}");
        assert!(word == "a-1" || !said.contains(word), "{word}");
    }

    // Another time, another salt
    let other = dir.path("other.bin");
    asked(&build(key, words, rules, other.clone())).unwrap();
    assert_ne!(fs::read(other).unwrap()[30..62], file[30..62]);
}

#[test]
fn check_says_the_same_and_writes_nothing() {
    let dir = Dir::new("check");
    let (words, rules) = (dir.write("words", ""), dir.write("rules.tsv", RULES));
    let ask = ["check".into(), "--words".into(), words, rules];
    let said = asked(&ask).unwrap();
    assert!(said.starts_with("6 entries make 6 rules. 0 ordinary words"));
    assert!(said.contains("\nWITHOUT ORDINARY WORDS a rule for one word"));
    assert!(
        said.contains("\n0 consist of two ordinary words, so they are missed when written apart\n")
    );
    assert_eq!(dir.holds(), ["rules.tsv", "words"]);
}

/// A folder with all that is needed to build.
fn ready(name: &str) -> (Dir, impl Fn(&str, &str) -> Result<String, Error> + use<>) {
    let dir = Dir::new(name);
    let key = dir.path("key");
    asked(&["key".into(), key.clone()]).unwrap();
    dir.write("words", "quok\n");
    dir.write("rules", RULES);
    let at = dir.0.clone();
    let ask = move |options: &str, out: &str| {
        let mut all = args("build --oldest 0.0.1");
        for (option, name) in [("--key", "key"), ("--words", "words"), ("--out", out)] {
            all.extend([option.into(), at.join(name).into()]);
        }
        for word in options.split_whitespace() {
            // Files are those of the folder
            let file = word.strip_prefix('@').map(|name| at.join(name).into());
            all.push(file.unwrap_or_else(|| word.into()));
        }
        all.push(at.join("rules").into());
        asked(&all)
    };
    (dir, ask)
}

/// No Sift takes an older set than it has seen, so a version that is too high can never be taken back.
#[test]
fn a_version_follows_the_last_one_and_not_from_far() {
    let (dir, ask) = ready("version");
    assert_eq!(ask("--first --version 1001", "one"), Err(Error::Version(0)));
    let most = u64::MAX.to_string();
    assert_eq!(
        ask(&format!("--first --version {most}"), "one"),
        Err(Error::Version(0))
    );
    assert!(ask("--first --version 1000", "one").is_ok());
    for bad in ["1", "999", "1000", "2001", &most] {
        let options = format!("--after @one --version {bad}");
        assert_eq!(ask(&options, "two"), Err(Error::Version(1_000)), "{bad}");
    }
    assert!(!dir.holds().contains(&"two".to_owned()));
    for (version, out) in [("1001", "two"), ("2000", "three")] {
        assert!(ask(&format!("--after @one --version {version}"), out).is_ok());
    }
    let last = ask("--after @three --version 2000", "four");
    assert_eq!(
        last.unwrap_err().to_string(),
        "the last version was 2000, so this one must be from 2001 to 3000"
    );
    assert!(!follows(u64::MAX, u64::MAX) && !follows(u64::MAX, 1));
    assert!(follows(u64::MAX - 1, u64::MAX));
    // Not what a rule set is
    let missing = Error::Read(What::After, io::ErrorKind::NotFound);
    assert_eq!(ask("--after @none --version 7", "four"), Err(missing));
    let file = fs::read(dir.path("one")).unwrap();
    let mut damaged = file.clone();
    damaged[20] ^= 1;
    for bad in [
        &b""[..],
        b"zorb",
        &damaged,
        &file[..file.len() - 64],
        &file[1..],
    ] {
        fs::write(dir.path("bad"), bad).unwrap();
        assert_eq!(
            ask("--after @bad --version 1001", "four"),
            Err(Error::NoRuleSet)
        );
    }
    File::create(dir.path("large"))
        .unwrap()
        .set_len((rules::MAX_FILE + 65) as u64)
        .unwrap();
    let large = Error::TooLarge(What::After);
    assert_eq!(ask("--after @large --version 7", "four"), Err(large));
}

#[test]
fn whose_the_rule_set_before_is_is_said() {
    let (dir, ask) = ready("signer");
    ask("--first --version 7", "one").unwrap();
    let said = ask("--after @one --version 8", "two").unwrap();
    let own = "\nThe rule set before has version 7, signed with the key given now, which Sift does not know.\n";
    assert!(said.ends_with(own), "{said}");
    // Changed, or by a key that nobody has any more
    let mut file = fs::read(dir.path("one")).unwrap();
    *file.last_mut().unwrap() ^= 1;
    fs::write(dir.path("odd"), &file).unwrap();
    let said = ask("--after @odd --version 8", "three").unwrap();
    assert!(
        said.contains("has version 7, BUT NOT SIGNED with the key given now"),
        "{said}"
    );

    let own = public(&read_key(Path::new(&dir.path("key"))).unwrap());
    let other = "0a".repeat(32);
    let old = before(Path::new(&dir.path("one"))).unwrap();
    let list = format!("# a key\n\n {} \n", own.to_uppercase());
    for (now, keys, wanted) in [
        (
            &own,
            &list,
            "signed with the key given now, which Sift knows",
        ),
        (&other, &list, "signed with another key that Sift knows"),
        (
            &own,
            &other,
            "signed with the key given now, which Sift does not know",
        ),
    ] {
        assert_eq!(old.signer(now, keys), wanted);
    }
    assert!(old.signer(&other, &other).starts_with("BUT NOT SIGNED"));
    assert!(
        before(Path::new(&dir.path("odd")))
            .unwrap()
            .signer(&own, &list)
            .starts_with("BUT NOT")
    );
    assert_eq!(bytes_of("0aF1"), Some(vec![0x0a, 0xf1]));
    for bad in ["0a1", "zo", "# a"] {
        assert_eq!(bytes_of(bad), None);
    }
}

/// The finished file goes through what the keeper asks of it.
#[test]
fn a_set_no_sift_would_use_is_not_made() {
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
    let set = |oldest: [u16; 3]| {
        let mut draft = Draft::new([7; 32], 1, oldest);
        draft.whole("quokkel", Then::Refuse, false).unwrap();
        draft.finish().unwrap()
    };
    let signed = |body: &[u8]| [body, pair.sign(body).as_ref()].concat();
    let public = pair.public_key().as_ref();
    let good = signed(&set(sift_core::VERSION));
    assert_eq!(check(&good, public), Ok(()));
    let [x, y, z] = sift_core::VERSION;
    let newer = signed(&set([x, y, z + 1]));
    assert_eq!(check(&newer, public), Err(Error::Useless(Unusable::TooNew)));
    assert_eq!(
        check(&signed(b"zorb"), public),
        Err(Error::Useless(Unusable::NotRules))
    );
    assert_eq!(check(&good, &[7; 32]), Err(Error::BadSignature));
    for bad in [&good[1..], &good[..good.len() - 1], &good[..63], b""] {
        assert_eq!(check(bad, public), Err(Error::BadSignature));
    }
}

#[test]
fn a_key_is_known_when_it_stands_in_the_list() {
    let (one, two) = ("0a".repeat(32), "0b".repeat(32));
    let list = format!("# {two}\n\n  {}\n", one.to_uppercase());
    assert!(is_known(&one, &list));
    assert!(!is_known(&two, &list) && !is_known(&one, "") && !is_known(&one, &one[1..]));
    assert!(KNOWN.starts_with("# The keys that sign rule sets"));
}

#[test]
fn a_bad_entry_leaves_no_file_and_its_text_is_not_said() {
    let dir = Dir::new("bad");
    let (key, out) = (dir.path("key"), dir.path("out"));
    asked(&["key".into(), key.clone()]).unwrap();
    let words = dir.write("words", "");
    let rules = dir.write("rules", &format!("{RULES}a-7\tmarble\tglob\tquokkel+\n"));
    let why = asked(&build(key, words, rules, out)).unwrap_err();
    let Error::Rules(faults) = &why else {
        panic!("{why:?}");
    };
    assert_eq!(faults[0].why, Why::Repeated);
    let said = why.to_string();
    assert!(said.starts_with("file 1, line 7, id a-7: '+'"), "{said}");
    assert!(said.ends_with("\nNo rule set was made."));
    assert!(!format!("{said}{why:?}").contains("quokk"));
    assert_eq!(
        (dir.holds(), why.code()),
        (vec!["key".into(), "rules".into(), "words".into()], 1)
    );
}

#[test]
fn nothing_is_written_over() {
    let dir = Dir::new("over");
    let (key, words) = (dir.path("key"), dir.write("words", ""));
    asked(&["key".into(), key.clone()]).unwrap();
    let before = fs::read(&key).unwrap();
    let there = io::ErrorKind::AlreadyExists;
    let again = asked(&["key".into(), key.clone()]);
    assert_eq!(again, Err(Error::Write(What::Key, there)));
    assert!(fs::read(&key).unwrap() == before);
    let rules = dir.write("rules", RULES);
    let over = asked(&build(key, words, rules.clone(), rules.clone()));
    assert_eq!(over, Err(Error::Write(What::Out, there)));
    assert_eq!(fs::read_to_string(rules).unwrap(), RULES);
}

#[test]
fn only_a_key_that_nobody_else_can_open_signs() {
    let dir = Dir::new("keys");
    let (words, rules) = (dir.write("words", ""), dir.write("rules", RULES));
    let ask = |key: OsString| asked(&build(key, words.clone(), rules.clone(), dir.path("out")));
    let missing = Error::Read(What::Key, io::ErrorKind::NotFound);
    assert_eq!(ask(dir.path("none")), Err(missing));
    for (name, bytes) in [
        ("empty", &b""[..]),
        ("text", b"zorb"),
        ("long", &[7; 5_000]),
    ] {
        let path = dir.path(name);
        let mut file = owner_only::create(Path::new(&path)).unwrap();
        file.write_all(bytes).unwrap();
        drop(file);
        assert_eq!(ask(path), Err(Error::NotAKey), "{name}");
    }
    let key = dir.path("key");
    asked(&["key".into(), key.clone()]).unwrap();
    open_to_all(Path::new(&key));
    assert_eq!(ask(key), Err(Error::LooseKey));
    assert!(!dir.holds().contains(&"out".to_owned()));
}

#[cfg(unix)]
fn open_to_all(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// Its bytes in a file that takes the access list of its folder. With the name of the ordinary users of this machine on
/// it, whatever that folder says.
#[cfg(windows)]
fn open_to_all(path: &Path) {
    let done = std::process::Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-5-32-545:R"])
        .output()
        .unwrap();
    assert!(done.status.success());
}

#[test]
fn files_that_cannot_be_read_are_named_by_what_they_are() {
    let dir = Dir::new("files");
    let (words, rules) = (dir.write("words", ""), dir.write("rules", RULES));
    let ask = |words: &OsString, more: &OsString| {
        let own = [
            args("check --words"),
            vec![words.clone(), rules.clone(), more.clone()],
        ];
        asked(&own.concat())
    };
    let none = dir.path("none");
    let missing = io::ErrorKind::NotFound;
    assert_eq!(ask(&none, &rules), Err(Error::Read(What::Words, missing)));
    let second = Error::Read(What::Rules(2), missing);
    assert_eq!(
        second.to_string(),
        format!("rules file 2 cannot be read: {missing}")
    );
    assert_eq!(ask(&words, &none), Err(second));
    let large = dir.path("large");
    let size = |n| File::create(&large).unwrap().set_len(n).unwrap();
    size(MAX_SOURCE + 1);
    assert_eq!(ask(&words, &large), Err(Error::TooLarge(What::Rules(2))));
    // One byte less is read, and is no rules file
    size(MAX_SOURCE);
    assert!(matches!(ask(&words, &large), Err(Error::Rules(_))));
}

#[test]
fn a_file_that_cannot_be_filled_is_taken_away() {
    let dir = Dir::new("fill");
    let path = dir.0.join("out");
    fs::write(&path, "").unwrap();
    // Open for reading only
    let done = fill(File::open(&path), &path, What::Out, b"zorb");
    assert!(matches!(done, Err(Error::Write(What::Out, _))));
    assert!(dir.holds().is_empty());
}

#[test]
fn the_arguments_are_understood_or_refused() {
    let sources = |rules: &[&str]| Sources {
        words: "w".into(),
        rules: rules.iter().map(PathBuf::from).collect(),
    };
    let [x, y, z] = sift_core::VERSION;
    let own = format!("{x}.{y}.{z}");
    let fine = format!("build --words w --key k --version 7 --after a --oldest {own} --out o r s");
    let wanted = Action::Build {
        sources: sources(&["r", "s"]),
        key: "k".into(),
        version: 7,
        oldest: [x, y, z],
        after: Some("a".into()),
        out: "o".into(),
    };
    assert_eq!(parse(args(&fine)), Ok(wanted));
    let first = parse(args(&fine.replace("--after a", "--first")));
    assert!(matches!(first, Ok(Action::Build { after: None, .. })));
    assert_eq!(
        parse(args("check r --words w")),
        Ok(Action::Check(sources(&["r"])))
    );
    assert_eq!(parse(args("key k")), Ok(Action::Key("k".into())));
    assert_eq!(parse(args("--help")), Ok(Action::Help));
    for bad in [
        "",
        "zorb",
        "key",
        "key a b",
        "key -k",
        "check r",
        "check --words w",
        "check --words",
        "check --words --words r",
        "check --words w --words w r",
        "check --words w --key k r",
        "check --words w --quok r",
        "check --words w --first r",
    ] {
        assert!(parse(args(bad)).is_err(), "{bad}");
    }
    for (from, to) in [
        ("--words w", ""),
        ("--key k", ""),
        ("--version 7", ""),
        ("--oldest", "--first --oldest"),
        ("--after a", ""),
        ("--after a", "--after"),
        ("--after a", "--first --first"),
        ("--out o", ""),
        (" r s", ""),
        ("n 7", "n 0"),
        ("n 7", "n +7"),
        ("n 7", "n 99999999999999999999"),
        (&format!("--oldest {own}"), ""),
        // Newer than the program that is to check it
        (&own, &format!("{x}.{y}.{}", z + 1)),
        (&own, &format!("{x}.{}.0", y + 1)),
        (&own, "0.0"),
        (&own, "0.0.1.0"),
        (&own, "0.0.+1"),
        (&own, "0.0.65536"),
        (&own, "0..0"),
    ] {
        assert!(fine.contains(from));
        assert!(parse(args(&fine.replace(from, to))).is_err(), "{from} {to}");
    }
    let why = asked(&args("quokkel")).unwrap_err();
    assert_eq!(why.code(), 2);
    assert!(why.to_string().contains(HELP) && !why.to_string().contains("quokkel"));
    assert_eq!(asked(&args("-h")).unwrap(), HELP);
}

#[test]
fn a_closed_output_is_an_error() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let why = run(args("--help"), &mut Closed).unwrap_err();
    assert_eq!(why, Error::Said(io::ErrorKind::BrokenPipe));
    for why in [
        why,
        Error::Random,
        Error::NotAKey,
        Error::LooseKey,
        Error::TooLarge(What::Words),
        Error::NoRuleSet,
        Error::Version(7),
        Error::Useless(Unusable::TooNew),
        Error::BadSignature,
    ] {
        assert_eq!(why.code(), 1);
        assert!(!why.to_string().is_empty());
    }
}
