//! Every word here is invented, and every key is made by the test that uses it.

use super::*;
use ring::signature::{ED25519, UnparsedPublicKey};
use sift_filter::{compile::Why, rules::RuleSet};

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
    let mut all = args("build --version 7 --oldest 0.0.1 --key");
    all.extend([key, "--words".into(), words, "--out".into(), out, rules]);
    all
}

const RULES: &str = "a-1\tmarble\tword\tquokkel\n\
                     a-2\tmarble\tglob\tzorb*\n\
                     a-3\tmarble\tphrase\tze blick\n\
                     a-4\tmarble\tword\tze\n";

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
        "{} bytes were written, version 7, signed with the key {half}\n",
        file.len()
    );
    let report = "4 entries make 4 rules. 2 ordinary words were given.\n\
                  1 consist of two ordinary words, so they are missed when written apart: a-1\n\
                  1 have a '*', so they are missed when written apart: a-2\n\
                  1 have a word of one or two characters, which many names hold by accident: a-4\n";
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
    assert!(said.starts_with("4 entries make 4 rules. 0 ordinary words"));
    assert!(
        said.contains("\n0 consist of two ordinary words, so they are missed when written apart\n")
    );
    assert_eq!(dir.holds(), ["rules.tsv", "words"]);
}

#[test]
fn a_bad_entry_leaves_no_file_and_its_text_is_not_said() {
    let dir = Dir::new("bad");
    let (key, out) = (dir.path("key"), dir.path("out"));
    asked(&["key".into(), key.clone()]).unwrap();
    let words = dir.write("words", "");
    let rules = dir.write("rules", &format!("{RULES}a-5\tmarble\tglob\tquokkel+\n"));
    let why = asked(&build(key, words, rules, out)).unwrap_err();
    let Error::Rules(faults) = &why else {
        panic!("{why:?}");
    };
    assert_eq!(faults[0].why, Why::Repeated);
    let said = why.to_string();
    assert!(said.starts_with("file 1, line 5, id a-5: '+'"), "{said}");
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
    let fine = "build --words w --key k --version 7 --oldest 0.1.20 --out o r s";
    let wanted = Action::Build {
        sources: sources(&["r", "s"]),
        key: "k".into(),
        version: 7,
        oldest: [0, 1, 20],
        out: "o".into(),
    };
    assert_eq!(parse(args(fine)), Ok(wanted));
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
    ] {
        assert!(parse(args(bad)).is_err(), "{bad}");
    }
    for (from, to) in [
        ("--words w", ""),
        ("--key k", ""),
        ("--version 7", ""),
        ("--oldest 0.1.20", ""),
        ("--out o", ""),
        (" r s", ""),
        ("n 7", "n 0"),
        ("n 7", "n +7"),
        ("n 7", "n 99999999999999999999"),
        ("0.1.20", "0.1"),
        ("0.1.20", "0.1.2.3"),
        ("0.1.20", "0.1.+2"),
        ("0.1.20", "0.1.65536"),
        ("0.1.20", "0..1"),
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
    ] {
        assert_eq!(why.code(), 1);
        assert!(!why.to_string().is_empty());
    }
}
