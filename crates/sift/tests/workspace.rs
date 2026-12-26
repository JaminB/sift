//! Rules about the source itself, checked over the whole workspace.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Crates whose decisions must stay testable without a network, a disk, a clock or a runtime.
const PURE: [&str; 3] = ["sift-wire", "sift-core", "sift-filter"];
/// Never behind a pure crate, however many steps away.
const IMPURE: [&str; 10] = [
    "tokio",
    "mio",
    "socket2",
    "hyper",
    "axum",
    "sift-net",
    "sift-sys",
    "sift-store",
    "sift-crawler",
    "sift-keeper",
];
/// Never named in the source of a pure crate. Plain data such as `Ipv4Addr` and `Duration` is fine.
const OUTSIDE: [&str; 9] = [
    "std::fs",
    "std::process",
    "std::env",
    "Instant",
    "SystemTime",
    "UdpSocket",
    "TcpStream",
    "TcpListener",
    "ToSocketAddrs",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Each crate's name and folder. Anything else lying in `crates/` is passed over, as cargo does.
fn crates() -> BTreeMap<String, PathBuf> {
    let all: BTreeMap<_, _> = fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .map(|p| (p.file_name().unwrap().to_str().unwrap().to_owned(), p))
        .collect();
    assert!(all.len() >= 9, "found {} crates", all.len());
    all
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for p in fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Whether `text` holds `line` directly under the table `table`.
fn has(text: &str, table: &str, line: &str) -> bool {
    let mut inside = false;
    text.lines().map(str::trim).any(|l| {
        if l.starts_with('[') {
            inside = l == table;
        }
        inside && l == line
    })
}

/// Everything `from` needs, taken from Cargo.lock: real names, every platform, any number of steps. Development
/// dependencies count too, since the lock file does not tell them apart.
fn needs(lock: &str, from: &str) -> BTreeSet<String> {
    let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for package in lock.split("[[package]]").skip(1) {
        let name = package
            .lines()
            .find_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'));
        let deps = package.lines().filter_map(|l| {
            let dep = l.strip_prefix(" \"")?.split(['"', ' ']).next()?;
            Some(dep)
        });
        graph
            .entry(name.expect("a package has a name"))
            .or_default()
            .extend(deps);
    }
    assert!(graph.contains_key(from), "{from} is not in the lock file");
    let (mut seen, mut next) = (BTreeSet::new(), vec![from]);
    while let Some(name) = next.pop() {
        for dep in graph.get(name).into_iter().flatten() {
            if seen.insert((*dep).to_owned()) {
                next.push(dep);
            }
        }
    }
    seen
}

fn outside(source: &str) -> Option<&'static str> {
    names(source, &OUTSIDE)
}

/// The first of `words` that stands in `source` as a word of its own.
fn names(source: &str, words: &[&'static str]) -> Option<&'static str> {
    words.iter().copied().find(|w| {
        source.match_indices(w).any(|(at, _)| {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            !source[..at].ends_with(word) && !source[at + w.len()..].starts_with(word)
        })
    })
}

#[test]
fn only_sift_sys_may_hold_unsafe_code() {
    let manifest = read(&root().join("Cargo.toml"));
    assert!(has(
        &manifest,
        "[workspace.lints.rust]",
        "unsafe_code = \"forbid\""
    ));
    for (name, dir) in crates() {
        // The lint reaches every target of a crate; the attribute says it where people read
        let lint = has(
            &read(&dir.join("Cargo.toml")),
            "[lints]",
            "workspace = true",
        );
        assert_eq!(lint, name != "sift-sys", "{name}");
        for file in ["src/lib.rs", "src/main.rs"].map(|f| dir.join(f)) {
            if file.is_file() {
                let said = read(&file)
                    .lines()
                    .any(|l| l.trim() == "#![forbid(unsafe_code)]");
                assert_eq!(said, name != "sift-sys", "{}", file.display());
            }
        }
    }
}

#[test]
fn pure_crates_need_nothing_impure() {
    let lock = read(&root().join("Cargo.lock"));
    for name in PURE {
        let needs = needs(&lock, name);
        for bad in IMPURE {
            assert!(!needs.contains(bad), "{name} must not need {bad}");
        }
    }
}

#[test]
fn pure_crates_touch_nothing_outside() {
    let all = crates();
    for name in PURE {
        let mut files = Vec::new();
        sources(&all[name].join("src"), &mut files);
        files.retain(|f| !f.ends_with("tests.rs"));
        assert!(!files.is_empty());
        for f in files {
            assert_eq!(outside(&read(&f)), None, "{}", f.display());
        }
    }
}

/// Names that open a socket or ask the system resolver.
const SOCKETS: [&str; 9] = [
    "UdpSocket",
    "TcpStream",
    "TcpListener",
    "TcpSocket",
    "UnixStream",
    "UnixDatagram",
    "ToSocketAddrs",
    "lookup_host",
    "socket2",
];
/// The files that may, each with its reason.
const MAY_OPEN_SOCKETS: [&str; 0] = [];

/// All traffic goes through `Transport`, so that there is one place to hold it back (SPEC 3).
#[test]
fn sockets_are_opened_nowhere_else() {
    for (name, dir) in crates() {
        let mut files = Vec::new();
        sources(&dir.join("src"), &mut files);
        for f in files {
            let path = f.strip_prefix(dir.parent().unwrap()).unwrap();
            let path = path.to_str().unwrap().replace('\\', "/");
            if !MAY_OPEN_SOCKETS.contains(&&*path) {
                assert_eq!(names(&read(&f), &SOCKETS), None, "{name}: {path}");
            }
        }
    }
}

/// A second way to make a `Contact` would be a way around the address filter.
#[test]
fn a_contact_is_made_only_by_the_filter() {
    let mut files = Vec::new();
    sources(&crates()["sift-wire"].join("src"), &mut files);
    files.retain(|f| !f.ends_with("tests.rs"));
    let makers: Vec<_> = files.iter().map(|f| contact_makers(&read(f))).collect();
    assert_eq!(makers.concat(), ["ok.then_some(Contact(to))"]);
}

/// The lines that make a `Contact`, or promise to.
fn contact_makers(source: &str) -> Vec<String> {
    let mut derive = "";
    let mut out = Vec::new();
    for l in source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
    {
        let built = l.contains("Contact(") && !l.starts_with("pub struct Contact(");
        let promised = l.contains("for Contact") && !l.contains("fmt::Debug for");
        let derived = l.starts_with("pub struct Contact(")
            && ["Default", "Deserialize", "From"]
                .iter()
                .any(|d| derive.contains(d));
        if built || promised || derived {
            out.push(l.to_owned());
        }
        if l.starts_with("#[derive") {
            derive = l;
        }
    }
    out
}

/// Sift asks and never answers: only the encoder of its three queries writes a message to a node.
#[test]
fn only_a_query_is_ever_written() {
    let krpc = read(&crates()["sift-wire"].join("src/krpc.rs"));
    assert_eq!(outside_encode(&krpc), 0);
    for (name, dir) in crates() {
        assert!(
            !testkit_in_the_program(&read(&dir.join("Cargo.toml"))),
            "{name}"
        );
    }
}

/// How often something is written outside `Query::encode`.
fn outside_encode(source: &str) -> usize {
    let (before, rest) = source
        .split_once("pub fn encode(&self, own: &NodeId, tx: Tx)")
        .expect("the encoder");
    let (_, after) = rest.split_once("\n    }\n}\n").expect("its end");
    (before.to_owned() + after).matches("Out::").count()
}

/// The features that hold the simulator and let it answer may be asked for by tests, or passed on by another such feature.
fn testkit_in_the_program(manifest: &str) -> bool {
    ["testkit", "\"sim\""]
        .iter()
        .any(|w| in_the_program(manifest, w))
}

fn in_the_program(manifest: &str, word: &str) -> bool {
    let mut table = "";
    manifest
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|l| {
            if l.starts_with('[') {
                table = l;
            }
            l.contains(word) && !table.starts_with("[dev-dependencies") && table != "[features]"
        })
}

/// Coverage leaves files named `tests.rs` out but counts test code inside a source file as covered code, which would
/// let a PR pass the gate by adding test lines instead of covering anything.
#[test]
fn unit_tests_live_in_files_of_their_own() {
    for (name, dir) in crates() {
        let mut files = Vec::new();
        sources(&dir.join("src"), &mut files);
        for f in files.iter().filter(|f| !f.ends_with("tests.rs")) {
            assert!(!inline_tests(&read(f)), "{name}: {}", f.display());
        }
    }
}

fn inline_tests(source: &str) -> bool {
    source
        .lines()
        .map(str::trim)
        .any(|l| l == "#[test]" || (l.starts_with("mod tests") && l.ends_with('{')))
}

#[test]
fn no_crate_can_be_published_by_accident() {
    let manifest = read(&root().join("Cargo.toml"));
    assert!(has(&manifest, "[workspace.package]", "publish = false"));
    for (name, dir) in crates() {
        let own = read(&dir.join("Cargo.toml"));
        assert!(has(&own, "[package]", "publish.workspace = true"), "{name}");
    }
}

#[test]
fn the_scans_see_what_they_look_for() {
    let m = "[package]\npublish = false\n[lints]\nworkspace = true\n";
    assert!(has(m, "[lints]", "workspace = true"));
    assert!(!has(m, "[package]", "workspace = true"));
    assert!(!has(
        "[lints]\n# workspace = true\n",
        "[lints]",
        "workspace = true"
    ));

    let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\n \"b\",\n]\n\n\
                [[package]]\nname = \"b\"\ndependencies = [\n \"tokio 1.0.0\",\n]\n\n\
                [[package]]\nname = \"tokio\"\ndependencies = [\n \"b\",\n]\n\n[[package]]\nname = \"c\"\n";
    let deep = |from| needs(lock, from).into_iter().collect::<Vec<_>>();
    assert_eq!(deep("a"), ["b", "tokio"]);
    assert!(deep("c").is_empty());

    assert!(inline_tests("#[cfg(test)]\nmod tests {\n"));
    assert!(!inline_tests("#[cfg(test)]\nmod tests;\n"));

    let encoder = "pub fn encode(&self, own: &NodeId, tx: Tx) {\nOut::Int(1)\n    }\n}\n";
    assert_eq!(outside_encode(encoder), 0);
    assert_eq!(
        outside_encode(&format!("{encoder}fn pong() {{ Out::Int(1) }}")),
        1
    );
    let on = "sift-wire = { path = \"x\", features = [\"testkit\"] }";
    assert!(testkit_in_the_program(&format!("[dependencies]\n{on}")));
    assert!(!testkit_in_the_program(&format!(
        "[dev-dependencies]\n{on}"
    )));

    let contact = |s| contact_makers(s).len();
    assert_eq!(
        contact("#[derive(Clone)]\npub struct Contact(SocketAddrV4);"),
        0
    );
    assert_eq!(
        contact("#[derive(Default)]\npub struct Contact(SocketAddrV4);"),
        1
    );
    assert_eq!(contact("impl From<SocketAddrV4> for Contact {"), 1);
    assert_eq!(contact("let c = Contact(addr);"), 1);

    let socket = |s| names(s, &SOCKETS);
    assert_eq!(socket("tokio::net::UdpSocket::bind(a)"), Some("UdpSocket"));
    assert_eq!(socket("std::net::TcpStream::connect"), Some("TcpStream"));
    assert_eq!(socket("SocketAddrV4, SimStream"), None);

    assert_eq!(outside("use std::fs;"), Some("std::fs"));
    assert_eq!(outside("std::time::Instant::now()"), Some("Instant"));
    assert_eq!(outside("std::net::Ipv4Addr, Duration, Instantly"), None);
}
