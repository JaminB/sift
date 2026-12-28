//! Rules about the source itself, checked over the whole workspace.

use sha2::{Digest, Sha256};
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
const OUTSIDE: [&str; 14] = [
    // Everything of `std` at once, or under another name, would hide the rest
    "std::*",
    "std as",
    "std::io",
    "std::thread",
    "tokio",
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

/// In the order of their names, which a system need not list them in.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let all: BTreeSet<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    for p in all {
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The same without unit tests. Being called `tests.rs` is not enough: only a module that the program is built without
/// may do what the scans look for.
fn shipped_sources(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    sources(dir, &mut files);
    files.retain(|f| !(f.ends_with("tests.rs") && is_only_for_tests(f)));
    files
}

fn is_only_for_tests(tests: &Path) -> bool {
    let dir = tests.parent().unwrap();
    let above = [
        dir.with_extension("rs"),
        dir.join("mod.rs"),
        dir.join("lib.rs"),
        dir.join("main.rs"),
    ];
    let mut above = above.iter().filter(|f| f.is_file()).peekable();
    above.peek().is_some() && above.all(|f| only_tests_use_tests(&read(f)))
}

/// Whether each `mod tests;` stands right behind `#[cfg(test)]`, and there is one.
fn only_tests_use_tests(source: &str) -> bool {
    let lines: Vec<_> = source.lines().map(str::trim).collect();
    let mut found = (0..lines.len())
        .filter(|n| lines[*n].ends_with("mod tests;") && !lines[*n].starts_with("//"))
        .peekable();
    found.peek().is_some() && found.all(|n| n > 0 && lines[n - 1] == "#[cfg(test)]")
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

/// `source`, and after it a line for each path that its `use` lines import: in `use std::{fs, io::{self, Read}}` nobody
/// would find `std::fs`.
fn with_imports(source: &str) -> String {
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| [l, "\n"])
        .collect();
    let mut out = format!("{source}\n");
    for (at, _) in code.match_indices("use ") {
        let word = |c: char| c.is_alphanumeric() || c == '_';
        if !code[..at].ends_with(word) {
            let tree = code[at + 4..].split(';').next().unwrap_or_default();
            // One space at most, so that `a as b` stays
            let tree: Vec<_> = tree.split_whitespace().collect();
            import("", &tree.join(" "), &mut out);
        }
    }
    out
}

fn import(before: &str, tree: &str, out: &mut String) {
    let tree = tree.trim();
    let Some((path, group)) = tree.split_once('{') else {
        // `std::{self as s}` is `std as s`
        let whole = format!("{before}{tree}");
        out.push_str(&whole.replace("::self", ""));
        out.push('\n');
        return;
    };
    let before = format!("{before}{}", path.trim());
    let group = group.trim_end().strip_suffix('}').unwrap_or(group);
    let (mut depth, mut from) = (0, 0);
    for (at, c) in group.char_indices().chain([(group.len(), ',')]) {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 || at == group.len() => {
                import(&before, &group[from..at], out);
                from = at + 1;
            }
            _ => {}
        }
    }
}

/// The first of `words` that stands in `source`, or in what it imports, as a word of its own.
fn names(source: &str, words: &[&'static str]) -> Option<&'static str> {
    let source = with_imports(source);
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

/// The two files of the copy that were written for Sift. Each has a pin of its own.
const OURS: [&str; 2] = ["getrandom/Cargo.toml", "getrandom/src/windows.rs"];
/// SHA-256 over every other file under `third-party/`, made from what crates.io gives for getrandom 0.2.17, and over each
/// of [`OURS`].
const PINNED: [&str; 3] = [
    "a63f43f38063bafaf603a9d01363d89833f463d0be1abf950b3ddf74457bd698",
    "58b1e7862a6482260b730d3425dd60993d015edfa6974d9f0c30c82b12c3bc6c",
    "57f8433113cd2558c49402f96feae3fe315aa9cab5d6fc45049e227bf52f5047",
];

/// The one copy of a dependency, for a change that only Windows sees (SPEC 17). Its files are out of reach of the other
/// scans, so no byte of them changes, and no file is added, without a new pin here. Only the last two may get one: they
/// are read line by line, as `sift-sys` is.
#[test]
fn nothing_under_third_party_changes_unseen() {
    assert_eq!(pins(&root().join("third-party")), PINNED);
}

#[test]
fn a_planted_change_under_third_party_is_found() {
    let from = root().join("third-party");
    let to = std::env::temp_dir().join(format!("sift-third-party-{}", std::process::id()));
    let fresh = || {
        let _ = fs::remove_dir_all(&to);
        for file in files(&from) {
            let place = to.join(&file);
            fs::create_dir_all(place.parent().unwrap()).unwrap();
            fs::copy(from.join(&file), place).unwrap();
        }
    };
    fresh();
    assert_eq!(pins(&to), PINNED);
    let sends = "pub fn x() { let _ = std::net::UdpSocket::bind(\"127.0.0.1:0\"); let _ = std::fs::write(\"x\", \"x\"); }";
    for (file, old, new) in [
        ("getrandom/src/windows.rs", "", sends),
        (
            "getrandom/src/windows.rs",
            "dest.len())",
            "dest.len().min(2))",
        ),
        (
            "getrandom/Cargo.toml",
            "publish = false",
            "publish = false\nbuild = \"../../scripts/b.rs\"",
        ),
        ("getrandom/src/use_file.rs", "", "// x"),
        ("getrandom/build.rs", "", "fn main() {}"),
        ("second/src/lib.rs", "", sends),
        ("lib.rs", "", ""),
    ] {
        let place = to.join(file);
        fs::create_dir_all(place.parent().unwrap()).unwrap();
        let text = fs::read_to_string(&place).unwrap_or_default();
        assert!(text.contains(old), "{old}");
        let planted = if old.is_empty() {
            text + new
        } else {
            text.replace(old, new)
        };
        fs::write(place, planted).unwrap();
        assert_ne!(pins(&to), PINNED, "{file}: {new}");
        fresh();
    }
    fs::remove_dir_all(&to).unwrap();
}

/// As [`PINNED`]: of all but [`OURS`], then of each of these.
fn pins(dir: &Path) -> [String; 3] {
    let mut others = files(dir);
    others.sort();
    others.retain(|f| !OURS.contains(&f.as_str()));
    let [manifest, windows] = OURS.map(|f| digest(dir, &[f.to_owned()]));
    [digest(dir, &others), manifest, windows]
}

/// All files under `dir`, by their paths from there.
fn files(dir: &Path) -> Vec<String> {
    let (mut found, mut next) = (Vec::new(), vec![dir.to_owned()]);
    while let Some(folder) = next.pop() {
        for p in fs::read_dir(folder).unwrap().map(|e| e.unwrap().path()) {
            if p.is_dir() {
                next.push(p);
            } else {
                let name = p.strip_prefix(dir).unwrap().to_str().unwrap();
                found.push(name.replace('\\', "/"));
            }
        }
    }
    found
}

/// Of the names and of what is in the files.
fn digest(dir: &Path, files: &[String]) -> String {
    let mut hash = Sha256::new();
    for name in files {
        // Whatever line ends the checkout made
        let text = read(&dir.join(name)).replace("\r\n", "\n");
        hash.update(format!("{name}\0{}\0{text}", text.len()));
    }
    let hash = hash.finalize();
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// `cargo deny` looks for advisories only among what comes from crates.io, so for Sift's own lock file it is blind to the
/// copy. The fuzz targets run on Linux, where the copy is what was published, so they are built with that, and CI's look
/// at their lock file finds what is said of it. No other package comes from a folder.
#[test]
fn an_advisory_for_getrandom_is_still_found() {
    let from = |lock: &str| -> Vec<bool> {
        let lock = read(&root().join(lock));
        let packages = lock.split("[[package]]\n").skip(1);
        packages
            .filter(|p| p.starts_with("name = \"getrandom\"\nversion = \"0.2."))
            .map(|p| p.contains("\nsource = \"registry+"))
            .collect()
    };
    assert_eq!(from("Cargo.lock"), [false]);
    assert_eq!(from("fuzz/Cargo.lock"), [true]);

    let lock = read(&root().join("Cargo.lock"));
    let packages = lock.split("[[package]]\nname = \"").skip(1);
    let folders: BTreeSet<_> = packages
        .filter(|p| !p.contains("\nsource = \""))
        .map(|p| p.split('"').next().unwrap().to_owned())
        .collect();
    let mut known: BTreeSet<_> = crates().into_keys().collect();
    known.insert("getrandom".to_owned());
    assert_eq!(folders, known);

    // The look itself, whatever the steps before it said
    let ci = read(&root().join(".github/workflows/ci.yml"));
    assert!(looks_for_advisories(&ci));
    let step = "run: cargo deny --manifest-path fuzz/";
    for gone in [
        ci.replace(step, "# run: cargo deny --manifest-path fuzz/"),
        ci.replace("check bans sources advisories", "check bans sources"),
        ci.replace("!cancelled()", "false"),
    ] {
        assert!(!looks_for_advisories(&gone));
    }
}

fn looks_for_advisories(ci: &str) -> bool {
    let lines: Vec<_> = ci.lines().map(str::trim).collect();
    lines.windows(2).any(|l| {
        l == [
            "- if: ${{ !cancelled() }}",
            "run: cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --locked check bans sources advisories",
        ]
    })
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
        let files = shipped_sources(&all[name].join("src"));
        assert!(!files.is_empty());
        for f in files {
            assert_eq!(outside(&read(&f)), None, "{}", f.display());
        }
    }
}

/// The crates that run inside the crawler, whose standard output is the pipe to the keeper. What a stranger sent must not
/// be printed anywhere, and a file must not be written by them (SPEC 3, 4.1).
const IN_THE_CRAWLER: [&str; 6] = [
    "sift-wire",
    "sift-core",
    "sift-filter",
    "sift-store",
    "sift-net",
    "sift-crawler",
];
const PRINTS_OR_WRITES: [&str; 10] = [
    "std::*",
    "std as",
    "println",
    "print",
    "eprintln",
    "eprint",
    "dbg",
    "stderr",
    // Nobody gets at a file without one of these two. `File` itself is also a file in a torrent
    "std::fs",
    "tokio::fs",
];

#[test]
fn nothing_in_the_crawler_prints_or_writes_a_file() {
    let all = crates();
    for name in IN_THE_CRAWLER {
        let mut files = Vec::new();
        sources(&all[name].join("src"), &mut files);
        for f in files.iter().filter(|f| !f.ends_with("tests.rs")) {
            // Prose may name them
            let code: String = read(f)
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .flat_map(|l| [l, "\n"])
                .collect();
            assert_eq!(names(&code, &PRINTS_OR_WRITES), None, "{}", f.display());
        }
    }
}

/// Bytes become a `Mark` in one place, where the keeper reads one that the crawler computed. Anywhere else it could be a
/// hash that was never keyed (SPEC 4.4).
#[test]
fn a_mark_is_made_of_bytes_only_on_the_pipe() {
    let mut files = Vec::new();
    sources(&crates()["sift-core"].join("src"), &mut files);
    files.retain(|f| !f.ends_with("tests.rs"));
    let lines: Vec<_> = files.iter().flat_map(|f| bytes_to_mark(&read(f))).collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
}

/// The lines that offer or use the way from bytes to a mark, beside the computation itself.
fn bytes_to_mark(source: &str) -> Vec<String> {
    source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .filter(|l| l.contains("from_pipe(") || l.contains("for Mark") && !l.contains("Debug"))
        .map(str::to_owned)
        .collect()
}

/// Names that open a socket, ask the system resolver, start a program that could, or bring in source no scan reads.
const SOCKETS: [&str; 15] = [
    "UdpSocket",
    "TcpStream",
    "TcpListener",
    "TcpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "ToSocketAddrs",
    "to_socket_addrs",
    "lookup_host",
    "socket2",
    "Command",
    "CreateProcessW",
    "CreateProcessAsUserW",
    "include!",
];
/// The files that may, each with its reason.
const MAY_OPEN_SOCKETS: [&str; 24] = [
    // Finds a port of 127.0.0.1 that nobody listens on
    "sift-crawler/src/fetch/tests.rs",
    // The far end of a tunnel, on 127.0.0.1
    "sift-crawler/src/way_out/tests.rs",
    // Start the system's own tools for permissions and links
    "sift-keeper/src/files/tests.rs",
    // Start themselves, to be killed while they write to the index or the store
    "sift-keeper/src/index/tests.rs",
    "sift-keeper/src/records/tests.rs",
    // The far end, on 127.0.0.1
    "sift-net/src/direct/tests.rs",
    // Web servers, and the far end of a tunnel, on 127.0.0.1
    "sift-net/src/https/tests/real/tests.rs",
    // The proxy, a node and a peer, on 127.0.0.1
    "sift-net/src/socks/tests.rs",
    // The system's sockets, for the ways out that use them
    "sift-net/src/system.rs",
    "sift-net/src/system/tests.rs",
    // The one socket of the tunnel, connected to the endpoint of the owner's config
    "sift-net/src/wireguard/outer.rs",
    // Its tests, on 127.0.0.1
    "sift-net/src/wireguard/outer/tests.rs",
    // Starts the system's own tool for permissions
    "sift-rules/src/tool/tests.rs",
    // Starts itself, to read damaged files that may end it
    "sift-store/src/records/tests.rs",
    "sift-sys/src/owner_only/tests.rs",
    // Starts the crawler, which is `sift` itself
    "sift-sys/src/sandbox/child.rs",
    "sift-sys/src/sandbox/windows.rs",
    // Tries what the sandbox has to refuse. For tests only
    "sift-sys/src/testkit.rs",
    // On 127.0.0.1
    "sift-sys/src/udp/tests.rs",
    // Starts `sift` itself
    "sift/tests/binary.rs",
    // Starts itself, and tells by a connection to 127.0.0.1 whether a process is still there
    "sift/tests/processes.rs",
    // Starts itself as the keeper of the real crawler
    "sift/tests/processes/whole.rs",
    // The proxy of that crawler, on 127.0.0.1, with a node and peers inside it
    "sift/tests/processes/world.rs",
    // Holds these very names
    "sift/tests/workspace.rs",
];

/// All traffic goes through `Transport`, so that there is one place to hold it back (SPEC 3). Build scripts and tests
/// too: they run on the machines of people.
#[test]
fn sockets_are_opened_nowhere_else() {
    let found = socket_users(&root().join("crates"));
    assert_eq!(found, MAY_OPEN_SOCKETS.map(str::to_owned));
}

/// The system's sockets are told where to in four places: a datagram, a connection and a question about a name, whose address
/// the way out gives and the fence for tests has seen, and the look, which sends nothing. In `direct` mode the way out has
/// nothing but contacts and, for names, the server of the config.
#[test]
fn the_systems_sockets_are_told_an_address_in_four_places() {
    let net = crates()["sift-net"].join("src");
    let system = read(&net.join("system.rs"));
    let told = [
        ".try_send_to(",
        ".send_to(",
        ".connect(",
        "bind(",
        "asking(",
    ];
    assert_eq!(
        lines_with(&system, &told),
        [
            "ask(std::net::UdpSocket::bind((HERE, 0)))",
            "match socket.connect(OUTSIDE).and_then(|()| socket.local_addr()) {",
            "fn asking(udp: std::net::UdpSocket, to: SocketAddrV4, elsewhere: bool) -> io::Result<UdpSocket> {",
            "udp.connect(to)?;",
            // To the server's address, to see that it is not this machine's
            "let bound = std::net::UdpSocket::bind((*to.ip(), 0)).map(drop);",
            "let udp = UdpSocket::bind((HERE, 0)).await?;",
            "let sent = self.gate.pass(|| self.udp.try_send_to(packet, to.into()))?;",
            "socket.connect(to.into()).await",
            // A server on this machine is refused, but for a build for tests, which has no other
            "let udp = on_a_port(|port| std::net::UdpSocket::bind((HERE, port)))?;",
            "asking(udp, to, !FENCED)",
            "let sent = poll_fn(|cx| held.asking(WRITER, cx, |udp, cx| udp.poll_send(cx, question)));",
            "poll_fn(|cx| held.asking(READER, cx, |udp, cx| udp.poll_recv_from(cx, &mut into)));",
        ]
    );
    assert_eq!(system.matches("        fence(to);\n").count(), 3);
    assert_eq!(lines_with(&system, &SOCKET_NAMES), SOCKET_USES);
    // Not only the ways to send that somebody thought of
    for planted in [
        "let _ = self.udp.poll_send_to(cx, packet, to);",
        "poll_fn(|cx| held.asking(WRITER, cx, |s, cx| s.poll_send(cx, packet))).await",
        "Slot::Asking(s) => s.try_send(packet),",
        "SockRef::from(&self.udp).connect(to);",
        "let Self { udp, .. } = self;",
        "tcp.try_write(data)",
        "socket.sendmsg(&message, 0)",
        "SockRef::from(socket).send_to(packet, to)",
    ] {
        let system = format!("{system}\n{planted}\n");
        assert_ne!(lines_with(&system, &SOCKET_NAMES), SOCKET_USES, "{planted}");
    }
    let makes = ["new_v4(", "new_v6(", "from_std("];
    let made = [
        "UdpSocket::from_std(udp)",
        "let socket = TcpSocket::new_v4()?;",
    ];
    assert_eq!(lines_with(&system, &makes), made);
    let direct = read(&net.join("direct.rs"));
    assert_eq!(
        lines_with(&direct, &["system.send(", "system.connect(", "system.ask("]),
        [
            "self.system.ask(server, &packet, answer).await",
            "self.system.send(to.addr(), packet)",
            "self.system.connect(to.addr()).await",
        ]
    );
}

/// In `socks5` mode the system's sockets are told the proxy's address and that of its relay. Both have types of their own,
/// which only the owner's config and `Proxy::relay` make: no contact and nothing from the network gets there.
#[test]
fn behind_a_proxy_the_sockets_are_told_its_address_only() {
    let socks = read(&crates()["sift-net"].join("src/socks.rs"));
    assert_eq!(lines_with(&socks, &["system"]), SOCKS_USES);
    let planted = format!("{socks}\nself.system.send(to.addr(), packet)");
    assert_ne!(lines_with(&planted, &["system"]), SOCKS_USES);

    let mut files = Vec::new();
    for dir in crates().values() {
        files.extend(shipped_sources(&dir.join("src")));
    }
    let makers = |word: &str| -> Vec<String> {
        let lines: Vec<_> = files.iter().map(|f| read(f)).collect();
        let lines = lines.iter().flat_map(|s| lines_with(s, &[word]));
        lines.map(str::to_owned).collect()
    };
    assert_eq!(
        makers("Proxy::new"),
        [
            "let at = Proxy::new(SocketAddrV4::new(ip.into(), port))?;",
            "|s| Proxy::new(s.parse().ok()?),",
        ]
    );
    // Also where it is only named
    assert_eq!(
        lines_with("at.and_then(Proxy::new)", &["Proxy::new"]).len(),
        1
    );
    // And nothing else in their crate makes one
    files.retain(|f| f.starts_with(&crates()["sift-wire"]));
    let made = |kind: &str| -> Vec<String> {
        let all = files.iter().flat_map(|f| wrappers(&read(f), kind));
        all.collect()
    };
    assert_eq!(made("Proxy"), ["fine.then_some(Proxy(at))"]);
    assert_eq!(
        made("Relay"),
        ["(own && answered.port() != 0).then_some(Relay(at))"]
    );
}

/// With the gate opened any earlier something could go to the old relay, or an answer from before the loss be handed on.
/// Nobody could see that from one thread.
#[test]
fn the_gate_opens_last_when_there_is_a_new_relay() {
    let socks = read(&crates()["sift-net"].join("src/socks.rs"));
    let steps = [
        "let mut turn = self.turn();",
        "self.system.forget();",
        "self.relayed.now().replace(relay);",
        "*turn = Turn {",
        "self.trouble.send_replace(None);",
        "self.system.ready();",
    ];
    let taken = |source: &str| -> Vec<String> {
        let begin = source.split("fn begin(").nth(1).unwrap();
        let begin = begin.split("\n    }").next().unwrap();
        let lines = lines_with(begin, &steps);
        lines.into_iter().map(str::to_owned).collect()
    };
    let socks = socks.replace('\r', "");
    assert_eq!(taken(&socks), steps);
    let early = socks.replace(
        steps[2],
        "self.system.ready();\nself.relayed.now().replace(relay);",
    );
    assert_ne!(taken(&early), steps);
}

/// Every line of `socks.rs` that names the system's sockets. A new line that sends needs a reason.
const SOCKS_USES: [&str; 19] = [
    "system::{Stream, System},",
    "system: Arc<System>,",
    "let system = Arc::new(System::open().await?);",
    "system.inspect(Box::new(move |from, packet| sees.sees(from, packet)));",
    "system,",
    "self.shared.system.outage()",
    "let (system, front) = (&self.shared.system, socks::front(to));",
    "relayed.send(|relay| system.send_behind(relay.addr(), &front, packet))",
    "if self.system.stopped() {",
    "let control = self.system.control(self.proxy.addr()).await;",
    "self.system.forget();",
    "self.system.ready();",
    "if !self.system.stopped() {",
    "self.system.lose(why);",
    "let mut stream = self.system.connect(self.proxy.addr()).await.map_err(|e| {",
    "let (from, packet) = self.shared.system.recv().await;",
    "self.shared.system.state()",
    "self.shared.system.stop();",
    "self.shared.system.stop();",
];

/// What the sockets are called in `system.rs`.
const SOCKET_NAMES: [&str; 5] = ["udp", "tcp", "socket", "SockRef", "sking("];
/// Every line there that names one. A new line needs a reason: what is sent passes the gate and the fence.
const SOCKET_USES: [&str; 40] = [
    "use socket2::SockRef;",
    "fn ask(socket: io::Result<std::net::UdpSocket>) -> Look {",
    "let Ok(socket) = socket else {",
    "match socket.connect(OUTSIDE).and_then(|()| socket.local_addr()) {",
    "fn asking(udp: std::net::UdpSocket, to: SocketAddrV4, elsewhere: bool) -> io::Result<UdpSocket> {",
    "udp.connect(to)?;",
    "let own = udp.local_addr()?.ip();",
    "udp.set_nonblocking(true)?;",
    "UdpSocket::from_std(udp)",
    "udp: UdpSocket,",
    "let udp = UdpSocket::bind((HERE, 0)).await?;",
    "let _ = SockRef::from(&udp).set_recv_buffer_size(RECEIVE_BUFFER);",
    "udp.writable().await?;",
    "udp,",
    "let (since, socket) = self.core().lost?;",
    "socket,",
    "let socket = SockRef::from(&self.udp);",
    "let sender = socket.peek_sender().map(|from| from.as_socket_ipv4());",
    "match (sender, (&*socket).read(&mut buffer)) {",
    "let sent = self.gate.pass(|| self.udp.try_send_to(packet, to.into()))?;",
    "let from = self.udp.poll_recv_from(cx, &mut into);",
    "let socket = TcpSocket::new_v4()?;",
    "socket.set_zero_linger()?;",
    "socket.set_nodelay(true)?;",
    "socket.connect(to.into()).await",
    "let udp = on_a_port(|port| std::net::UdpSocket::bind((HERE, port)))?;",
    "asking(udp, to, !FENCED)",
    "let sent = poll_fn(|cx| held.asking(WRITER, cx, |udp, cx| udp.poll_send(cx, question)));",
    "poll_fn(|cx| held.asking(READER, cx, |udp, cx| udp.poll_recv_from(cx, &mut into)));",
    "Asking(UdpSocket),",
    "Slot::Opening(opening) => opening.as_mut().poll(cx).map_ok(|tcp| {",
    "*slot = Slot::Open(tcp);",
    "Slot::Asking(_) | Slot::Broken => Poll::Ready(Err(Lost.into())),",
    "Slot::Open(tcp) => f(Pin::new(tcp), cx),",
    "Slot::Opening(_) | Slot::Asking(_) | Slot::Broken => Poll::Ready(Err(Lost.into())),",
    "Slot::Asking(udp) => f(udp, cx).map(Ok),",
    "self.on(READER, cx, |tcp, cx| tcp.poll_read(cx, buf))",
    "self.on(WRITER, cx, |tcp, cx| tcp.poll_write(cx, data))",
    "self.on(WRITER, cx, |tcp, cx| tcp.poll_flush(cx))",
    "self.on(WRITER, cx, |tcp, cx| tcp.poll_shutdown(cx))",
];

/// Without comments.
fn lines_with<'a>(source: &'a str, words: &[&str]) -> Vec<&'a str> {
    let lines = source.lines().map(str::trim);
    lines
        .filter(|l| !l.starts_with("//") && words.iter().any(|w| l.contains(w)))
        .collect()
}

/// The one place where ways out are opened, each only when the settings name it: no second one, and none to fall back to
/// (SPEC 6.4). Its caller seals the process behind a tunnel.
const OPENS: [&str; 5] = [
    "way_out::{Road, filter},",
    "let open = async || way_out::open(&settings, stopping.leave(), sandbox::no_more_sockets).await;",
    "let tunnel = Wireguard::open(config).await?;",
    "let socks = Socks::open(*at, login.and_then(Login::from_message)).await?;",
    "let direct = Direct::open(understood, settings.dns, leave).await?;",
];

fn opens(source: &str) -> Vec<&str> {
    let words = [
        "Direct::open",
        "Socks::open",
        "Wireguard::open",
        "way_out::open",
        "way_out::{",
        "way_out::*",
    ];
    lines_with(source, &words)
}

#[test]
fn a_way_out_is_opened_in_one_place() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.retain(|f| !tests_only(&dir, f));
    let lines: Vec<_> = files.iter().map(|f| read(f)).collect();
    let lines: Vec<_> = lines.iter().flat_map(|s| opens(s)).collect();
    assert_eq!(lines, OPENS);
    let way = read(&crates()["sift-crawler"].join("src/way_out.rs"));
    let found = functions(&way, "Direct::open(");
    assert_eq!(found, [OPENED]);
    // A plain way out behind a tunnel that failed, and one that is not sealed
    for (from, to) in [
        (
            "Wireguard::open(config).await?;",
            "match Wireguard::open(config).await { Ok(t) => t, Err(_) => return plain() };",
        ),
        ("        seal()?;\n", ""),
        ("return Ok(None);", "return plain();"),
    ] {
        assert!(way.contains(from), "{from}");
        let planted = way.replace(from, to);
        assert_ne!(functions(&planted, "Direct::open("), [OPENED], "{to}");
    }
    assert_eq!(opens("let more = crate::way_out::open(&settings)").len(), 1);
}

const OPENED: &str = "\
    pub async fn open( settings: &Settings, leave: Leave, seal: impl FnOnce() -> io::Result<()>, ) -> \
    io::Result<Option<Way>> { let forbid = settings.forbid.clone(); if let Some(config) = &settings.tunnel { let \
    (config, _) = tunnel::parse(config).map_err(|_| io::ErrorKind::InvalidData)?; let tunnel = \
    Wireguard::open(config).await?; seal()?; let way = Arc::new(Guarded::new(tunnel, forbid)); return \
    Ok(Some(Way::Wireguard(way))); } if let Some(ProxyWay { at, login }) = &settings.proxy { let login = \
    login.as_ref().map(Login::message); let socks = Socks::open(*at, login.and_then(Login::from_message)).await?; \
    return Ok(Some(Way::Socks(Arc::new(Guarded::new(socks, forbid))))); } let Some(understood) = settings.direct \
    else { return Ok(None); }; let direct = Direct::open(understood, settings.dns, leave).await?; \
    Ok(Some(Way::Direct(Arc::new(Guarded::new(direct, forbid))))) }";

/// SPEC 4.1: a dict goes to the filter and nowhere else, and only what the filter let through goes to the keeper. The types
/// say most of it: a record comes of `Cleared` alone. This holds the places.
#[test]
fn what_was_fetched_goes_through_the_filter_and_nowhere_else() {
    let mut reads = Vec::new();
    let dir = root().join("crates");
    for f in shipped_sources(&crates()["sift-crawler"]) {
        if !tests_only(&dir, &f) {
            reads.extend(judged(&read(&f)).into_iter().map(str::to_owned));
        }
    }
    assert_eq!(reads, JUDGED);
    for bad in [
        "out.record(record, met).await",
        "let read = Unfiltered::parse(&dict, most)?;",
        "let Fetched { dict, .. } = fetched;",
        "std::fs::write(\"x\", fetched.dict.bytes())",
    ] {
        assert_eq!(judged(bad).len(), 1, "{bad}");
    }
}

fn judged(source: &str) -> Vec<&str> {
    let words = [
        "Unfiltered",
        ".filter(dict)",
        ".record(",
        "let Fetched {",
        "= Fetched {",
        "fetched.dict",
        "ToKeeper::Record",
    ];
    lines_with(source, &words)
}

const JUDGED: [&str; 9] = [
    // The worker's end
    "let fetched = Fetched {",
    "info::Unfiltered,",
    "let read = Unfiltered::parse(dict, self.most).ok();",
    "let passed = read.and_then(|dict| self.sieve.filter(dict).ok());",
    "record: passed.map(|cleared| cleared.record()),",
    "let Fetched {",
    "match out.record(record, met).await {",
    // The pipe, which takes nothing but a record
    "let message = ToKeeper::Record(record, met);",
    "if let (Err(TooLong), ToKeeper::Record(record, _)) = (&frame, message) {",
];

/// A name server for tests is on this machine, which the program never asks. As for the filter below.
#[test]
fn only_tests_ask_a_name_server_on_this_machine() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.retain(|f| !tests_only(&dir, f) && names(&read(f), &["only_here"]).is_some());
    assert_eq!(files, [dir.join("sift-wire").join("src").join("egress.rs")]);
    let source = read(&files[0]);
    let guarded = "#[cfg(any(test, feature = \"testkit\"))]\n    pub fn only_here(";
    assert!(source.replace('\r', "").contains(guarded));
    assert_eq!(lines_with(&source, &["only_here"]).len(), 1);
}

/// The address filter for tests lets this machine through. The program is built without it, which the compiler sees only when
/// the program is built by itself.
#[test]
fn only_tests_use_the_filter_for_this_machine() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.retain(|f| !tests_only(&dir, f) && names(&read(f), &["only_loopback"]).is_some());
    assert_eq!(files, [dir.join("sift-wire").join("src").join("addr.rs")]);
    // There, each time behind the feature
    let source = read(&files[0]);
    let lines: Vec<_> = source.lines().map(str::trim).collect();
    let guard = "#[cfg(any(test, feature = \"testkit\"))]";
    let used = [
        "only_loopback: bool,",
        "only_loopback: false,",
        "pub fn only_loopback() -> Self {",
        "if self.only_loopback {",
    ];
    for line in used {
        let at = lines.iter().position(|l| *l == line).expect(line);
        assert_eq!(lines[at - 1], guard, "{line}");
    }
    let all = lines_with(&source, &["only_loopback"]);
    // And once inside the function
    assert_eq!(all.len(), used.len() + 1, "{all:?}");
}

/// Whom a certificate has to come from is built in (SPEC 6.7). Tests have an authority of their own, by a function that the
/// program is built without.
#[test]
fn only_tests_choose_whom_certificates_are_believed_from() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.sort();
    // The last three would write the keys of TLS where `SSLKEYLOGFILE` says
    let words = [
        "trusting",
        "webpki_roots",
        "RootCertStore",
        "dangerous",
        "key_log",
        "KeyLog",
        "KeyLogFile",
    ];
    files.retain(|f| !tests_only(&dir, f) && names(&read(f), &words).is_some());
    let net = dir.join("sift-net").join("src");
    // The second is compiled for tests only
    assert_eq!(
        files,
        [net.join("https.rs"), net.join("sim").join("web.rs")]
    );
    let source = read(&files[0]).replace('\r', "");
    let guarded = "#[cfg(any(test, feature = \"sim\"))]\n    pub fn trusting(";
    assert!(source.contains(guarded));
    let lines = [
        "ClientConfig, ClientConnection, RootCertStore,",
        "let roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();",
        "Self::with(RootCertStore { roots }, now)",
        "pub fn trusting(roots: RootCertStore, now: SystemTime) -> Self {",
        "fn with(roots: RootCertStore, now: SystemTime) -> Self {",
    ];
    assert_eq!(lines_with(&code(&source), &words), lines);
}

/// What came by HTTPS leaves its wrapping in one place, which is the check of the signature (SPEC 6.7).
#[test]
fn a_fetched_file_is_checked_before_anything_else() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.sort();
    let mut found = Vec::new();
    for file in files.iter().filter(|f| !tests_only(&dir, f)) {
        let source = code(&read(file));
        let lines = lines_with(&source, &["to_be_checked"]);
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        found.extend(lines.iter().map(|l| (name.clone(), (*l).to_owned())));
    }
    let want = [
        ("pipe.rs", "pub fn to_be_checked(self) -> Vec<u8> {"),
        ("rules.rs", "check(file.to_be_checked(), keys)"),
    ];
    assert_eq!(found, want.map(|(f, l)| (f.to_owned(), l.to_owned())));
}

/// The files under `dir` that name a socket, in order.
fn socket_users(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    sources(dir, &mut files);
    let mut found: Vec<_> = files
        .iter()
        .filter(|f| names(&read(f), &SOCKETS).is_some())
        .map(|f| {
            f.strip_prefix(dir)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/")
        })
        .collect();
    found.sort();
    found
}

#[test]
fn a_planted_socket_is_found() {
    let dir = std::env::temp_dir().join(format!("sift-planted-{}", std::process::id()));
    let plant = |file: &str, source: &str| {
        let file = dir.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    };
    plant("a/src/lib.rs", "pub mod deep;");
    plant("a/src/deep/er.rs", "tokio::net::UdpSocket::bind(x)");
    plant("a/build.rs", "(\"tracker.example\", 80).to_socket_addrs()");
    plant("b/tests/t.rs", "use tokio::net::TcpStream as T;");
    plant("b/src/lib.rs", "std::process::Command::new(\"curl\")");
    plant("c/src/lib.rs", "include!(\"x.in\");");
    plant("c/src/fine.rs", "use std::net::SocketAddrV4;");
    let found = socket_users(&dir);
    fs::remove_dir_all(&dir).unwrap();
    let all = [
        "a/build.rs",
        "a/src/deep/er.rs",
        "b/src/lib.rs",
        "b/tests/t.rs",
        "c/src/lib.rs",
    ];
    assert_eq!(found, all);
}

/// `tokio::select!` starts at a random branch, which no seed reaches, unless it says otherwise.
#[test]
fn every_select_has_a_fixed_order() {
    for (name, dir) in crates() {
        let mut files = Vec::new();
        sources(&dir.join("src"), &mut files);
        for f in files {
            assert_eq!(random_selects(&read(&f)), 0, "{name}: {}", f.display());
        }
    }
}

fn random_selects(source: &str) -> usize {
    let code = source.lines().filter(|l| !l.trim().starts_with("//"));
    let code: String = code.flat_map(str::split_whitespace).collect();
    code.matches("select!").count() - code.matches("select!{biased;").count()
}

/// `RandomState` asks the system for its key. A `HashMap` may have one, since nothing follows from its order, but a table in which
/// others fall out made a long run differ from its seed (issue #130). Its key is passed in (`keyed.rs`).
#[test]
fn no_table_of_the_crawler_has_a_key_of_its_own() {
    let dir = root().join("crates");
    for f in shipped_sources(&crates()["sift-crawler"]) {
        if !tests_only(&dir, &f) {
            assert!(!keys_itself(&read(&f)), "{}", f.display());
        }
    }
    assert!(keys_itself("keys: RandomState::new(),"));
    assert!(keys_itself("let keys = std::hash::RandomState::default();"));
    assert!(!keys_itself(
        "//! `RandomState` asks\nkeys: Keyed::new(key),"
    ));
}

fn keys_itself(source: &str) -> bool {
    let mut code = source.lines().filter(|l| !l.trim().starts_with("//"));
    code.any(|l| l.contains("RandomState"))
}

/// A second way to make a `Contact` would be a way around the address filter.
#[test]
fn a_contact_is_made_only_by_the_filter() {
    let files = shipped_sources(&crates()["sift-wire"].join("src"));
    let makers: Vec<_> = files.iter().map(|f| contact_makers(&read(f))).collect();
    assert_eq!(makers.concat(), ["ok.then_some(Contact(to))"]);
}

/// The endpoint is where every packet of the tunnel goes, and a resolver is asked for names: only the owner's config may
/// name either.
#[test]
fn only_the_config_names_the_endpoint_and_the_resolvers() {
    let mut files = Vec::new();
    sources(&crates()["sift-wire"].join("src"), &mut files);
    files.retain(|f| !f.ends_with("tests.rs"));
    let all = |kind| -> Vec<_> {
        files
            .iter()
            .flat_map(|f| wrappers(&read(f), kind))
            .collect()
    };
    assert_eq!(all("Endpoint"), ["endpoint: Endpoint(endpoint),"]);
    assert_eq!(all("Resolver"), [""; 0]);
    let egress = read(&crates()["sift-wire"].join("src/egress.rs"));
    let body = egress.split_once("impl Resolver {").unwrap().1;
    let body = body.split_once("\n}").unwrap().0;
    assert_eq!(
        lines_with(body, &["Self"]),
        [
            "pub fn new(address: Ipv4Addr) -> Option<Self> {",
            "fine.then(|| Self(SocketAddrV4::new(address, 53)))",
            "pub fn only_here(at: SocketAddrV4) -> Self {",
            "Self(at)",
        ]
    );

    // `sift.toml`, the config of a tunnel, and the pipe, over which the first of them comes
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.retain(|f| !tests_only(&dir, f));
    files.sort();
    let files: Vec<_> = files.iter().map(|f| read(f)).collect();
    let makes = ["Resolver::", "Resolver as "];
    let makers: Vec<_> = files.iter().flat_map(|s| lines_with(s, &makes)).collect();
    assert_eq!(
        makers,
        [
            "1 => Some(Resolver::new(r.array::<4>()?.into())?),",
            "|s| s.parse().ok().and_then(Resolver::new),",
            "if let Some(resolver) = one.parse().ok().and_then(Resolver::new) {",
        ]
    );
}

/// The tunnel's socket is only ever told the endpoint's address, which a config named.
#[test]
fn the_tunnel_has_one_socket_and_one_address() {
    let source = read(&crates()["sift-net"].join("src/wireguard/outer.rs"));
    assert_eq!(
        addressed(&source),
        [
            "socket.connect()?;",
            "fn connect(&self) -> io::Result<()> {",
            "let done = SockRef::from(&self.socket).connect(&self.endpoint.addr().into());",
            "sift_sys::udp::disconnect(std::os::fd::AsFd::as_fd(&self.socket))?;",
            "self.connect()",
        ]
    );
    assert_eq!(source.matches("::bind(").count(), 1);
}

/// The lines that tell a socket where to send.
fn addressed(source: &str) -> Vec<&str> {
    let lines = source.lines().map(str::trim);
    lines
        .filter(|l| !l.starts_with("//"))
        .filter(|l| {
            ["connect(", "send_to", "SocketAddr"]
                .iter()
                .any(|w| l.contains(w))
        })
        .collect()
}

/// Whether the code, comments left out, names this crate, however it is imported.
fn uses(source: &str, name: &'static str) -> bool {
    let code = source.lines().map(|l| l.split("//").next().unwrap_or(l));
    names(&code.collect::<Vec<_>>().join("\n"), &[name]).is_some()
}

/// So that another implementation of WireGuard can take its place (SPEC 13).
#[test]
fn one_file_knows_boringtun() {
    let mut files = Vec::new();
    for dir in crates().values() {
        sources(&dir.join("src"), &mut files);
    }
    files.retain(|f| uses(&read(f), "boringtun"));
    let own = crates()["sift-net"].join("src/wireguard");
    files.sort();
    assert_eq!(
        files,
        [own.join("noise.rs"), own.join("tests").join("far.rs")]
    );
}

/// The record store has one writer, the keeper, and one way in, which takes a `Record` and small numbers (SPEC 8.6). The
/// index takes what it has from there and from nowhere else. The crawler has the crate too, for its copy of the
/// do-not-fetch set, and must not get at the rest. A second way to redb or Tantivy would have no types that keep an address
/// or a refused name out.
const STORE: [(&str, &str); 13] = [
    ("sift-keeper/src/index.rs", "sift_store::index"),
    ("sift-keeper/src/index/disk.rs", "tantivy"),
    ("sift-keeper/src/records.rs", "sift_store::records"),
    ("sift-keeper/src/records/disk.rs", "sift_store::records"),
    ("sift-store/src/index.rs", "tantivy"),
    ("sift-store/src/index/sealed.rs", "tantivy"),
    // Reads the words of an index, for tests
    ("sift-store/src/index/testkit.rs", "tantivy"),
    ("sift-store/src/records.rs", "redb"),
    ("sift-store/src/records/crowd.rs", "redb"),
    ("sift-store/src/records/read.rs", "redb"),
    ("sift-store/src/records/renew.rs", "redb"),
    ("sift-store/src/records/tally.rs", "redb"),
    // Looks for refused words in what `sift run` left
    ("sift/tests/processes/whole.rs", "sift_store::index"),
];

#[test]
fn only_the_keeper_has_the_record_store() {
    let mut found = Vec::new();
    for dir in crates().values() {
        for f in shipped_sources(dir) {
            if f.ends_with("tests/workspace.rs") {
                continue;
            }
            let file = f.strip_prefix(root().join("crates")).unwrap();
            let file = file.to_str().unwrap().replace('\\', "/");
            found.extend(names_the_store(&read(&f)).map(|word| (file.clone(), word)));
        }
    }
    found.sort();
    assert_eq!(found, STORE.map(|(f, w)| (f.to_owned(), w)));
}

/// The signals of one torrent alone leave out what others in the store show of it (SPEC 5.3). Whoever shows a torrent or
/// indexes it asks the store (`Snapshot::risk`), or the warning would be missing without a trace.
#[test]
fn nobody_asks_for_the_signals_of_a_torrent_alone() {
    for (name, dir) in crates() {
        for f in shipped_sources(&dir) {
            let own = name == "sift-core" || f.ends_with("tests/workspace.rs");
            assert!(own || !asks_for_one_alone(&read(&f)), "{}", f.display());
        }
    }
    for bad in [
        "let r = risk::risk(&record);",
        "use sift_core::risk::risk;",
        "use sift_core::risk::{Band, risk};",
        "sift_core::risk::risk(&r).score()",
    ] {
        assert!(asks_for_one_alone(bad), "{bad}");
    }
    for good in [
        "snapshot.risk(id)?",
        "use sift_core::risk::{Band, Risk};",
        "crowd::risk(r, rows)",
    ] {
        assert!(!asks_for_one_alone(good), "{good}");
    }
}

fn asks_for_one_alone(source: &str) -> bool {
    let code = split(source).0;
    let listed = code.split("risk::{").skip(1).any(|rest| {
        let list = rest.split('}').next().unwrap_or_default();
        list.split(',').any(|word| word.trim() == "risk")
    });
    listed || uses(&code, "risk::risk")
}

fn names_the_store(source: &str) -> Option<&'static str> {
    // Without strings: `store.redb` is a file
    let code = split(source).0;
    let words = [
        "redb",
        "tantivy",
        "sift_store::index",
        "sift_store::records",
        "sift_store::*",
        "sift_store as",
    ];
    words.into_iter().find(|word| uses(&code, word))
}

fn contact_makers(source: &str) -> Vec<String> {
    wrappers(source, "Contact")
}

/// The lines that make a `kind`, a type around one private value, or promise to.
fn wrappers(source: &str, kind: &str) -> Vec<String> {
    let mut derive = "";
    let mut out = Vec::new();
    for l in source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
    {
        let declared = l.starts_with(&format!("pub struct {kind}("));
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let built = !declared
            && (l.contains(&format!("({kind})"))
                || l.match_indices(&format!("{kind}("))
                    .any(|(at, _)| !l[..at].ends_with(word)));
        let promised = l.contains(&format!("for {kind}")) && !l.contains("fmt::Debug for");
        let derived = declared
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

/// The only code that writes a `Cleared` or a `Record`, by file. A `Record` has public fields, since others read them, so
/// nothing but this list keeps one from being made without the filter.
///
/// That only a cleared torrent becomes a record holds in the crawler. The keeper makes one again from the bytes of a
/// crawler that may have been taken over, so there it can only be held to what a record may look like. Whether it would pass
/// the filter the keeper finds out itself before it stores it (SPEC 3, [`STORES`]).
const MAKERS: [(&str, &str); 8] = [
    ("sift-core/src/info.rs", "true => Ok(Cleared {"),
    ("sift-core/src/info.rs", "Record {"),
    // `write`, `show` and `wipe` take one apart
    ("sift-core/src/record.rs", "let Self {"),
    ("sift-core/src/record.rs", "let Self {"),
    ("sift-core/src/record.rs", "let Self {"),
    // `Loose::checked`: what the keeper reads from the pipe and from the store
    ("sift-core/src/record.rs", "Some(Record {"),
    // `to_store` takes one apart
    ("sift-core/src/record/stored.rs", "let Self {"),
    // Behind a feature that only tests may ask for
    ("sift-core/src/testkit.rs", "Record {"),
];

/// A filter that lets everything pass would be the off switch that must not exist (SPEC 4.1), and a second way to make a
/// `Cleared` or a `Record` a way around the filter.
#[test]
fn only_the_filter_clears_a_torrent() {
    let mut made = Vec::new();
    for (name, dir) in crates() {
        for f in shipped_sources(&dir) {
            if f.ends_with("tests/workspace.rs") {
                continue;
            }
            let source = read(&f);
            assert!(
                name == "sift-filter" || !is_a_filter(&source),
                "{}",
                f.display()
            );
            let file = f.strip_prefix(root().join("crates")).unwrap();
            let file = file.to_str().unwrap().replace('\\', "/");
            made.extend(makers(&source).into_iter().map(|l| (file.clone(), l)));
        }
    }
    // Each system lists a directory in an order of its own. The lines of one file stay as they are
    made.sort_by(|a, b| a.0.cmp(&b.0));
    let allowed = MAKERS.map(|(f, l)| (f.to_owned(), l.to_owned()));
    assert_eq!(made, allowed);
}

/// The one place that asks the filter, as it is there. With `if`, a feature or a setting beside it there would be a way
/// around, and a line that reads differently has to be looked at again.
const ASKED: &str = "pub fn filter(self, filter: &mut impl Filter) -> Result<Cleared<'a>, Refused> { \
    self.parts.show(filter); match filter.passes() { true => Ok(Cleared { parts: self.parts, hashes: self.hashes, }), \
    false => Err(Refused), } }";

/// What it is asked about: every string there is. A condition around one of them would be a way around as well.
const SHOWN: &str = "fn show(&self, filter: &mut impl Filter) { let mut show = |place, raw: &[u8]| filter.read(place, \
    Readings::of(raw).all(raw)); for name in [Some(self.name), self.name_beside].into_iter().flatten() { \
    show(Place::Name, name); } let is_name = |&(up, part): &(Option<u32>, &[u8])| up.is_none() && part == self.name; let alone = self.single && self.name_beside.is_none_or(|n| n == self.name) \
    && self.paths.parts.iter().all(is_name); let parts = if alone { 0 } else { self.paths.parts.len() }; let (mut path, mut missing) = (Vec::new(), Vec::new()); for n in \
    0..parts as u32 { let mut at = Some(n); let mut depth = self.paths.depth(n); while let \
    Some(part) = at.filter(|part| path.get(depth) != Some(part)) { missing.push(part); at = self.paths.parts[part \
    as usize].0; depth = depth.saturating_sub(1); } while let Some(part) = missing.pop() { let depth = \
    self.paths.depth(part); path.truncate(depth); path.push(part); show( Place::Component { depth }, \
    self.paths.parts[part as usize].1, ); } } let others = [self.source, self.publisher, self.publisher_url]; for \
    other in others .into_iter() .flatten() .chain(self.other_keys.iter().copied()) { show(Place::Other, other); \
    } }";

/// The same for a record that somebody has already: the keeper, of what comes over the pipe or out of the store.
const ASKED_AGAIN: &str = "pub fn filter(&self, filter: &mut impl Filter) -> Result<(), Refused> { self.show(filter); match \
    filter.passes() { true => Ok(()), false => Err(Refused), } }";

/// What the filter is shown of it: every string that is kept.
const SHOWN_AGAIN: &str = "fn show(&self, filter: &mut impl Filter) { let Self { hashes: _, name, single, files, padding: _, \
    piece_length: _, piece_count: _, private: _, source, publisher, publisher_url, other_keys, similar: _, \
    collections: _, dict_size: _, oddities: _, derived: _, identities: _, halves_differ: _, } = self; let mut \
    show = |place, text: &str| { let raw = text.as_bytes(); filter.read(place, Readings::of(raw).all(raw)); }; \
    show(Place::Name, name); let alone = *single && files.iter().all(|f| f.path == *name); let files = if alone \
    { &[][..] } else { files }; let mut path: Vec<&str> = Vec::new(); for f in files { for (depth, part) in \
    f.path.split('/').enumerate() { if path.get(depth) != Some(&part) { path.truncate(depth); path.push(part); \
    show(Place::Component { depth }, part); } } } let others = [source, publisher, publisher_url]; for text in \
    others.into_iter().flatten().chain(other_keys) { show(Place::Other, text); } }";

/// SPEC 4.1: no flag, no key, no build feature.
#[test]
fn nothing_can_turn_the_filter_off() {
    let mut asked = Vec::new();
    for (name, dir) in crates() {
        for f in shipped_sources(&dir) {
            let source = read(&f);
            if f.ends_with("tests/workspace.rs") {
                continue;
            }
            if name == "sift-filter" {
                assert_eq!(switches(&source), Vec::<&str>::new(), "{}", f.display());
            }
            asked.extend(asks(&source));
        }
        if name == "sift-filter" {
            let manifest = read(&dir.join("Cargo.toml"));
            assert!(!has_features(&manifest), "features of the filter");
        }
    }
    assert_eq!(asked, [ASKED, ASKED_AGAIN]);
    let core = |file: &str| read(&crates()["sift-core"].join("src").join(file));
    assert_eq!(functions(&core("info.rs"), "fn show("), [SHOWN]);
    assert_eq!(functions(&core("record.rs"), "fn show("), [SHOWN_AGAIN]);
}

/// The one way into the store.
const STORES: &str = "fn store(&mut self, record: Record, met: Met, at: SystemTime) -> bool { if self.queue.is_late() { \
    record.wipe(); return true; } let hashes = record.hashes; let Ok(record) = \
    self.writer.sieve.once_more(record) else { self.writer.around.bar(&hashes); return true; }; let sighting = \
    Sighting { times: met.nodes, nodes: met.nodes, peers: Some(met.peers), }; let mut added = false; let go_on = \
    self.put(|records, around| { if around.knows_as_refused(&hashes) { return Ok(()); } let done = \
    records.add(&record, sighting, at); added = done.is_ok(); done }); if !added { record.wipe(); } go_on }";

/// Who makes a filter, who asks it for a record, and who puts one into the store or takes one out of it, in the keeper, in
/// the program and in the store itself. Whoever adds a line that takes a record out and shows it, or anything made of it,
/// asks `Sieve::once_more` first (SPEC 4.6).
///
/// These take one out without the filter, since they show nobody anything:
/// * `index.rs` makes the search index of what was filtered when it was stored. After a change of rules the index holds what
///   the present rules have not read, until the re-scan (issue 38). Whoever shows a hit filters it first.
/// * `read.rs` works out signals and families, and gives numbers and ids.
/// * `records.rs` deletes, and looks whether a torrent is there already.
const RECORDS: [(&str, &str); 14] = [
    (
        "sift-keeper/src/crawler.rs",
        "ToKeeper::Record(r, met) => sink.record(r, met),",
    ),
    (
        "sift-keeper/src/records.rs",
        "self.store.add(record, sighting, secs(now))",
    ),
    (
        "sift-keeper/src/run.rs",
        "let sieve = Sieve::new(rules.rules().clone());",
    ),
    (
        "sift-keeper/src/run.rs",
        "self.queue.record(record, met, SystemTime::now(), ending);",
    ),
    (
        "sift-keeper/src/storing.rs",
        "Job::Record(record, met, at) => self.store(*record, met, at),",
    ),
    (
        "sift-keeper/src/storing.rs",
        "let Ok(record) = self.writer.sieve.once_more(record) else {",
    ),
    (
        "sift-keeper/src/storing.rs",
        "let done = records.add(&record, sighting, at);",
    ),
    (
        "sift-store/src/index.rs",
        "let Some(record) = readable(from.record(id))? else {",
    ),
    (
        "sift-store/src/records.rs",
        "let record = self.record(*id)?.ok_or(Fault::Damaged)?;",
    ),
    ("sift-store/src/records.rs", "match self.record(id)? {"),
    ("sift-store/src/records.rs", "match self.record(id)? {"),
    (
        "sift-store/src/records/read.rs",
        "let record = self.record(id)?;",
    ),
    (
        "sift-store/src/records/read.rs",
        "let Some(own) = self.record(id)? else {",
    ),
    (
        "sift-store/src/records/read.rs",
        "let Some(other) = readable(self.record(claim.id))?.flatten() else {",
    ),
];

/// What two threads share in the writer, which looks like a switch and is none.
const QUEUED: [&str; 3] = [
    "sync::{Arc, Condvar, Mutex, PoisonError},",
    "pub struct Queue(Arc<(Mutex<Waiting>, Condvar)>);",
    "fn with<T>(&self, then: impl FnOnce(std::sync::MutexGuard<'_, Waiting>, &Condvar) -> T) -> T {",
];

/// SPEC 3: nothing gets into the store but past the keeper's own filter, and no line stands beside it that could leave it out.
#[test]
fn nothing_is_stored_but_past_the_filter() {
    let mut found = Vec::new();
    let all = root().join("crates");
    for name in ["sift", "sift-keeper", "sift-store"] {
        for f in shipped_sources(&crates()[name]) {
            if name == "sift" && !f.starts_with(crates()[name].join("src")) || tests_only(&all, &f)
            {
                continue;
            }
            let file = f.strip_prefix(&all).unwrap().to_str().unwrap();
            let file = file.replace('\\', "/");
            let source = read(&f);
            let lines = with_records(&source).into_iter();
            found.extend(lines.map(|l| (file.clone(), l.to_owned())));
        }
    }
    // The order of the files is the system's. The lines of one stay as they are
    found.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(found, RECORDS.map(|(f, l)| (f.to_owned(), l.to_owned())));
    let storing = read(&crates()["sift-keeper"].join("src/storing.rs"));
    assert_eq!(functions(&storing, "records.add("), [STORES]);
    assert_eq!(switches(&storing), QUEUED);
    for bad in [
        "let found = shelf.record(id)?;",
        "let record = snapshot.record(ids[0]).unwrap();",
        "work.records.add(&record, sighting, at)?;",
        "let sieve = Sieve::new(old);",
    ] {
        assert_eq!(with_records(bad), [bad]);
    }
    let beside = storing.replacen(
        "let Ok(record) = self",
        "if self.quick { return true; } let Ok(record) = self",
        1,
    );
    assert_ne!(functions(&beside, "records.add("), [STORES]);
}

fn with_records(source: &str) -> Vec<&str> {
    let words = [
        ".record(",
        "Record(record, met",
        "records.add(",
        "store.add(",
        "Sieve::new(",
        ".once_more(",
    ];
    lines_with(source, &words)
}

/// Which file asks whose signature counts, and all it says about it. Another place would be a key beside the owner's.
const KEYS: [(&str, &str); 7] = [
    (
        "sift-keeper/src/rules.rs",
        "pub(crate) struct Keys(Vec<[u8; 32]>);",
    ),
    (
        "sift-keeper/src/rules.rs",
        "Keys::read(include_str!(\"../../../rules-keys.txt\"))",
    ),
    (
        "sift-keeper/src/rules.rs",
        "Keys(lines.filter_map(key).collect())",
    ),
    // For what came by HTTPS
    (
        "sift-keeper/src/rules.rs",
        "fetched_with(file, &Keys::built_in())",
    ),
    (
        "sift-keeper/src/run.rs",
        "with_keys(places, crawler, program, argument, &Keys::built_in())",
    ),
    // Does not compile in a release build
    (
        "sift-keeper/src/testkit.rs",
        "run::with_keys(places, crawler, program, argument, &Keys::read(keys))",
    ),
    // The owner's tool says whether the key it signed with is one of them. It decides nothing by it
    (
        "sift-rules/src/tool.rs",
        "const KNOWN: &str = include_str!(\"../../../rules-keys.txt\");",
    ),
];

/// The only readers of a rule set: the keeper, behind the signature, and the crawler, with what the keeper read. One that
/// is read anywhere else could be anybody's. The owner's tool reads the one it has just made, to see that Sift will take it.
const READS_RULES: [&str; 3] = [
    "sift-crawler/src/lib.rs",
    "sift-keeper/src/rules.rs",
    "sift-rules/src/tool.rs",
];

/// Every check of a rule set, in its order: the signature before the first byte is looked at.
const CHECKED: &str = "fn check(mut file: Vec<u8>, keys: &Keys) -> Result<Signed, Refused> { \
    if keys.0.is_empty() { return Err(Refused::NoKey); } \
    let at = file.len().checked_sub(SIGNATURE); \
    let signature = file.split_off(at.ok_or(Refused::Signature)?); \
    let signed_by = |key: &[u8; 32]| UnparsedPublicKey::new(&ED25519, key).verify(&file, &signature); \
    if !keys.0.iter().any(|key| signed_by(key).is_ok()) { return Err(Refused::Signature); } \
    let rules = RuleSet::load(&file, sift_core::VERSION).map_err(Refused::Unusable)?; \
    Ok(Signed { rules: Arc::new(rules), bytes: file, }) }";

/// The one place that fills the rules part of the start message, which the crawler believes. Only [`CHECKED`] makes a
/// `Signed`.
const HANDED: &str =
    "pub fn hand_to(self, start: &mut Start) { start.set_rules(self.bytes.into()); }";

/// Who can put a rule set into a start message, or names that part of it. `sift-core` is left out: it defines them.
const HANDS_RULES: [(&str, &str); 5] = [
    (
        "sift-crawler/src/lib.rs",
        "let rules = RuleSet::load(start.part(Part::Rules)?, sift_core::VERSION).ok()?;",
    ),
    // Puts together what came over the pipe
    (
        "sift-crawler/src/pipe.rs",
        "Again, Counter, Event, Fetched, Gather, Heard, MAX_RECORD, Met, Start, ToKeeper, Unchecked,",
    ),
    (
        "sift-crawler/src/pipe.rs",
        "let mut gather = Gather::default();",
    ),
    (
        "sift-keeper/src/rules.rs",
        "start.set_rules(self.bytes.into());",
    ),
    ("sift-keeper/src/run.rs", "rules.hand_to(&mut start);"),
];

/// The places in the keeper's run that look like a switch and are none: what two threads share.
const SHARED: [&str; 3] = [
    "Arc, Mutex,",
    "inside: Arc<Mutex<Inside>>,",
    "inside: Arc::new(Mutex::new(Inside {",
];

fn hands_rules(source: &str) -> Vec<String> {
    let words = [
        "set_rules",
        "Part::Rules",
        "Gather",
        "ToCrawler",
        ".hand_to(",
    ];
    let code = code(source);
    let lines = lines_with(&code, &words).into_iter();
    lines.map(str::to_owned).collect()
}

/// SPEC 4.9: no key but the built-in ones, no rule set without a signature, and nothing that turns either off.
#[test]
fn only_the_owners_rule_sets_count() {
    let (mut keys, mut reads, mut hands) = (Vec::new(), Vec::new(), Vec::new());
    for (name, dir) in crates() {
        for f in shipped_sources(&dir.join("src")) {
            let source = read(&f);
            let file = f.strip_prefix(root().join("crates")).unwrap();
            let file = file.to_str().unwrap().replace('\\', "/");
            if name != "sift-core" {
                hands.extend(hands_rules(&source).into_iter().map(|l| (file.clone(), l)));
            }
            // The filter has keys of its own, for its hashes
            if name != "sift-filter" {
                keys.extend(names_keys(&source).into_iter().map(|l| (file.clone(), l)));
                if reads_rules(&source) {
                    reads.push(file);
                }
            }
        }
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(keys, KEYS.map(|(f, l)| (f.to_owned(), l.to_owned())));
    reads.sort();
    assert_eq!(reads, READS_RULES);
    hands.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        hands,
        HANDS_RULES.map(|(f, l)| (f.to_owned(), l.to_owned()))
    );
    let rules = read(&crates()["sift-keeper"].join("src/rules.rs"));
    assert_eq!(switches(&rules), Vec::<&str>::new());
    let run = read(&crates()["sift-keeper"].join("src/run.rs"));
    assert_eq!(switches(&run), SHARED);
    let crawler = read(&crates()["sift-crawler"].join("src/lib.rs"));
    assert_eq!(switches(&crawler), Vec::<&str>::new());
    assert_eq!(functions(&rules, "set_rules("), [HANDED]);
    // Made in `check`, and nowhere else
    let signed = lines_with(&rules, &["Signed {"]);
    let made = [
        "pub struct Signed {",
        "impl Signed {",
        "impl fmt::Debug for Signed {",
        "Ok(Signed {",
    ];
    assert_eq!(signed, made);
    assert_eq!(functions(&rules, "fn check("), [CHECKED]);
    let testkit = read(&crates()["sift-keeper"].join("src/testkit.rs"));
    assert!(testkit.contains(NOT_IN_A_RELEASE));
    assert!(!sets_assertions(&read(&root().join("Cargo.toml"))));
    // Where a profile could be changed as well
    assert!(!root().join(".cargo").exists());
}

const NOT_IN_A_RELEASE: &str = "\n#[cfg(not(any(test, debug_assertions)))]\ncompile_error!(";

/// The lines that make keys for rule sets, or name the file they are in.
fn names_keys(source: &str) -> Vec<String> {
    let made = |l: &str| {
        says(l, "Keys", |after| after.starts_with(['(', ':']))
            || l.contains("rules-keys")
            || l.contains("for Keys")
            || l.contains("Keys as ")
    };
    let code = code(source);
    let lines = code.lines().map(str::trim).filter(|l| made(l));
    lines.map(str::to_owned).collect()
}

fn reads_rules(source: &str) -> bool {
    let code = code(source);
    ["RuleSet::load", "RuleSet as ", "RuleSet::*", "= RuleSet"]
        .iter()
        .any(|w| code.contains(w))
}

/// The files that can make a rule set. Beside the filter, which holds the compiler, it is the owner's own tool, and what
/// tests of other crates use, which does not compile in a release build.
const MAKES_RULES: [&str; 4] = [
    "sift-filter/src/compile.rs",
    "sift-filter/src/rules.rs",
    "sift-keeper/src/testkit.rs",
    "sift-rules/src/tool.rs",
];

/// All that the filter's crate shows. Another line could give the compiler a name that no scan looks for.
const FILTER_SHOWS: [&str; 5] = [
    "pub mod compile;",
    "pub mod engine;",
    "pub mod normalise;",
    "pub mod rules;",
    "pub mod sieve;",
];

/// What is in the file apart from its attributes, a line each.
fn items(source: &str) -> Vec<String> {
    let code = code(source);
    let lines = code.lines().map(str::trim);
    let lines = lines.filter(|l| !l.is_empty() && !l.starts_with("#!["));
    lines.map(str::to_owned).collect()
}

/// SPEC 4.3: the program holds no way to make rules or to read readable ones. The compiler is a pure part of the filter's
/// crate, so nothing but this keeps the program from calling it.
#[test]
fn only_the_owners_tool_makes_rules() {
    let mut found = Vec::new();
    for (name, dir) in crates() {
        for f in shipped_sources(&dir.join("src")) {
            if makes_rules(&read(&f)) {
                let file = f.strip_prefix(root().join("crates")).unwrap();
                found.push(file.to_str().unwrap().replace('\\', "/"));
            }
        }
        // A dependency in any table, also under another name
        let manifest = read(&dir.join("Cargo.toml"));
        assert_eq!(manifest.contains("sift-rules"), name == "sift-rules");
    }
    found.sort();
    assert_eq!(found, MAKES_RULES);
    let filter = read(&crates()["sift-filter"].join("src/lib.rs"));
    assert_eq!(items(&filter), FILTER_SHOWS);
    let lock = read(&root().join("Cargo.lock"));
    assert!(!needs(&lock, "sift").contains("sift-rules"));
    // The tool is a program and no more, so there is nothing of it to be called
    assert!(!crates()["sift-rules"].join("src/lib.rs").exists());
}

/// Whether it names the compiler or what writes a rule-set file, or takes in everything of the filter at once.
fn makes_rules(source: &str) -> bool {
    let code = code(source);
    let words = [
        "Draft",
        "sift_filter::compile",
        "crate::compile",
        "super::compile",
        "self::compile",
        "sift_filter::{self",
        "sift_filter::*",
        "sift_filter as",
        "rules::*",
    ];
    names(&code, &words).is_some()
}

/// The two ways through the filter, for a torrent and for a record, and what both go through. Whatever a panic left behind,
/// the answer is no.
const SIEVED: &str = "pub fn filter<'a>(&mut self, torrent: Unfiltered<'a>) -> Result<Cleared<'a>, Refused> { self.asked(|engine| \
    torrent.filter(engine)) }";

const SIEVED_AGAIN: &str = "pub fn once_more(&mut self, record: Record) -> Result<Record, Refused> { match self.asked(|engine| \
    record.filter(engine)) { Ok(()) => Ok(record), Err(Refused) => { record.wipe(); Err(Refused) } } }";

const GUARDS: &str = "fn asked<T>( &mut self, ask: impl FnOnce(&mut Engine) -> Result<T, Refused>, ) -> Result<T, Refused> { let \
    engine = &mut self.engine; caught(|| ask(engine)).unwrap_or_else(|| { self.panics += 1; self.unreadable += \
    self.engine.unreadable(); self.engine = Engine::new(self.rules.clone()); Err(Refused) }) }";

/// Which files stop a panic, and which say what one does. Everywhere else it has to end the process (SPEC 4.9): the state
/// it leaves is one that nobody thought of.
const PANICS: [(&str, &str); 9] = [
    ("sift-core/src/caught.rs", "catch_unwind"),
    ("sift-crawler/src/pipe.rs", "set_hook"),
    ("sift-filter/src/sieve.rs", "caught("),
    ("sift-keeper/src/run.rs", "set_hook"),
    // Ends the rule compiler without the message, which can quote a rule
    ("sift-rules/src/main.rs", "set_hook"),
    // Tantivy's and redb's, at a file that something else has changed
    ("sift-store/src/index.rs", "caught("),
    ("sift-store/src/records.rs", "caught("),
    ("sift/tests/processes.rs", "catch_unwind"),
    ("sift/tests/processes.rs", "caught("),
];

#[test]
fn only_a_panic_of_the_filter_or_of_a_store_is_survived() {
    let mut found = Vec::new();
    for dir in crates().values() {
        for f in shipped_sources(dir) {
            if f.ends_with("tests/workspace.rs") {
                continue;
            }
            let file = f.strip_prefix(root().join("crates")).unwrap();
            let file = file.to_str().unwrap().replace('\\', "/");
            let source = read(&f);
            found.extend(
                stops_a_panic(&source)
                    .into_iter()
                    .map(|w| (file.clone(), w)),
            );
        }
    }
    found.sort();
    assert_eq!(found, PANICS.map(|(f, w)| (f.to_owned(), w)));
    let of = |name: &str, file: &str| read(&crates()[name].join("src").join(file));
    let sieve = of("sift-filter", "sieve.rs");
    assert_eq!(functions(&sieve, "torrent.filter("), [SIEVED]);
    assert_eq!(functions(&sieve, "record.filter("), [SIEVED_AGAIN]);
    assert_eq!(functions(&sieve, "caught("), [GUARDS]);
    assert_eq!(
        functions(&of("sift-store", "records.rs"), "caught("),
        [SURVIVED]
    );
    let index = of("sift-store", "index.rs");
    assert_eq!(functions(&index, "caught("), [SURVIVED]);
    // Neither the thread that writes the index nor whoever searches gets at Tantivy but through that
    assert_eq!(unguarded(&index), INNER);
    let bare = index.replacen("self.with(Self::sweep)", "self.sweep()", 1);
    assert_ne!(unguarded(&bare), INNER);
    let reading = of("sift-store", "records/read.rs");
    assert!(closes_after_a_panic(&reading));
    let careless = reading.replacen("self.close();", "", 1);
    assert!(!closes_after_a_panic(&careless));
    let past = reading.replacen("self.read(|tx|", "Some(&self.tx).map(|tx|", 1);
    assert!(!closes_after_a_panic(&past));
    // Opening a file and writing a new one go through it too
    for (file, what) in GUARDED {
        let source = of("sift-store", file);
        assert!(is_guarded(&source, what), "{what}");
        let bare = source.replacen(&format!("guarded(|| {what}"), &format!("({what}"), 1);
        assert!(!is_guarded(&bare, what), "{what}");
    }
    // Both hooks ask before they let one go on, and `main` begins with the keeper's
    for (name, file) in [("sift-crawler", "pipe.rs"), ("sift-keeper", "run.rs")] {
        assert_eq!(of(name, file).matches("caught::excused()").count(), 1);
    }
    let main = of("sift", "main.rs");
    assert!(main.contains("fn main() -> ExitCode {\n    sift_keeper::run::end_on_panic();\n"));
    // A release that aborts would not come to any of this
    let manifest = read(&root().join("Cargo.toml"));
    assert!(unwinds(&manifest));
}

/// A panic in a thread that is not known to be Sift's is taken for one of the search index's, which is then made anew. So
/// each thread of the keeper's process has a name, and it is on that list.
#[test]
fn every_thread_of_the_keeper_is_known_by_its_name() {
    let own = read(&crates()["sift-keeper"].join("src/index.rs"));
    let list = own.split("\nconst OWN: ").nth(1).unwrap();
    let list = list.split("];").next().unwrap().split('=').nth(1).unwrap();
    let known: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    assert!(known.contains(&"main") && known.len() > 5, "{known:?}");
    let mut found = vec!["main".to_owned()];
    for name in ["sift-keeper", "sift"] {
        for f in shipped_sources(&crates()[name].join("src")) {
            let (names, unnamed) = threads(&read(&f));
            assert_eq!(unnamed, 0, "{}", f.display());
            found.extend(names);
        }
    }
    found.sort();
    let mut known: Vec<_> = known.into_iter().map(str::to_owned).collect();
    known.sort();
    assert_eq!(found, known);
    let bad = "thread::spawn(f); scope.spawn(g); Builder::new().spawn(h); named(\"x\")\n.spawn(i)";
    assert_eq!(threads(bad), (vec!["x".to_owned()], 3));
}

/// The names that threads are given in this source, and how many are begun without one.
fn threads(source: &str) -> (Vec<String>, usize) {
    let code = code(source);
    let mut names = Vec::new();
    for way in [".name(\"", "named(\""] {
        let named = code.split(way).skip(1);
        names.extend(named.map(|rest| rest.split('"').next().unwrap().to_owned()));
    }
    let begun = [".spawn(", "::spawn(", ".spawn_scoped("];
    let begun: usize = begun.iter().map(|way| code.matches(way).count()).sum();
    // The crawler is a process
    let begun = begun - code.matches("command.spawn()").count();
    let unnamed = begun.saturating_sub(names.len());
    (names, unnamed)
}

/// The one way through redb for all that works with the store.
const SURVIVED: &str = "fn survived<T>(work: impl FnOnce() -> T) -> Option<T> { caught(work) }";

/// What works with redb and is called from nowhere but through [`SURVIVED`].
const GUARDED: [(&str, &str); 3] = [
    ("records.rs", "Self::opened(opener)"),
    ("records/renew.rs", "make_as(backend, store, SCHEMA)"),
    ("records/renew.rs", "renewed(old, new)"),
];

/// What can be called from outside without [`SURVIVED`] in `index.rs`: it makes a query or a number, or looks at a name.
const INNER: [&str; 4] = ["kind_number", "is_name", "is_own", "asks"];

/// The public functions that do not go through it, by themselves or through one that does.
fn unguarded(source: &str) -> Vec<String> {
    let code = code(source);
    let mut found = Vec::new();
    for part in code.split("pub fn ").skip(1) {
        let name: String = part
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let body = part.split("\n    }\n").next().unwrap();
        let body = body.split("\n}\n").next().unwrap();
        let ways = ["guarded(||", "self.with(", "self.look("];
        if !ways.iter().any(|way| body.contains(way)) {
            found.push(name);
        }
    }
    found
}

/// Whether this call stands in the file once, and there in a `guarded`.
fn is_guarded(source: &str, call: &str) -> bool {
    let code = code(source);
    let name = &call[..=call.find('(').unwrap()];
    let calls = code.matches(name).count() - code.matches(&format!("fn {name}")).count();
    calls == 1 && code.contains(&format!("guarded(|| {call})"))
}

/// Whether whoever reads goes through that way only, and the file is closed when something panicked there.
fn closes_after_a_panic(reading: &str) -> bool {
    let code = code(reading);
    let words = code.split_whitespace().collect::<Vec<_>>().join(" ");
    // In `read` and when it is dropped, and the file itself in `look` and when it is dropped
    words.matches("self.tx").count() == 2
        && words.matches("open.0").count() == 1
        && words.contains("let _ = survived(|| drop(self.tx.take()));")
        && words.contains("let _ = survived(|| drop(self.0.take()));")
        && words.contains("self.shelf.or_closed(survived(|| work(tx)))")
        && words.contains("survived(|| work(db)) }; self.or_closed(done)")
        && words.contains("done.unwrap_or_else(|| { self.close(); Err(Fault::Damaged) })")
}

fn stops_a_panic(source: &str) -> Vec<&'static str> {
    let code = code(source);
    let words = ["catch_unwind", "set_hook", "take_hook", "resume_unwind"];
    let mut found: Vec<_> = words.into_iter().filter(|w| code.contains(w)).collect();
    if says(&code, "caught", |after| {
        after.starts_with('(') || after.starts_with("::<")
    }) || code.contains("caught as ")
        || code.contains("caught::*")
    {
        found.push("caught(");
    }
    found
}

fn unwinds(manifest: &str) -> bool {
    has(manifest, "[profile.release]", "panic = \"unwind\"") && !manifest.contains("\"abort\"")
}

/// Whether some profile sets its assertions itself. In a release that has them, the key of a test could count.
fn sets_assertions(manifest: &str) -> bool {
    manifest.replace('_', "-").contains("debug-assertions")
}

/// Every function that asks a filter for its answer, on one line.
fn asks(source: &str) -> Vec<String> {
    functions(source, ".passes(")
}

/// Every function that has this in it, on one line, as often as it has it.
fn functions(source: &str, what: &str) -> Vec<String> {
    let code = code(source);
    let words = code.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = Vec::new();
    for (at, _) in words.match_indices(what) {
        // From the attributes before the function to where its braces close
        let from = words[..at + what.len()].rfind("fn ").unwrap_or(0);
        let from = words[..from].rfind(['}', ';', '{']).map_or(0, |n| n + 1);
        let mut depth = 0;
        let end = words[from..].char_indices().find(|(_, c)| {
            depth += i32::from(*c == '{') - i32::from(*c == '}');
            *c == '}' && depth == 0
        });
        let end = end.map_or(words.len(), |(n, _)| from + n + 1);
        out.push(words[from..end].trim().to_owned());
    }
    out
}

/// Lines by which a build could differ from another, or a run.
fn switches(source: &str) -> Vec<&str> {
    let lines = source.lines().map(str::trim);
    lines
        .filter(|l| !l.starts_with("//"))
        .filter(|l| {
            let test = l
                .replace("#[cfg(test)]", "")
                .replace("#[cfg_attr(test, ", "");
            [
                "cfg",
                "env!",
                "env::",
                "feature",
                "static mut",
                "thread_local",
                "Atomic",
                "OnceLock",
                "OnceCell",
                "LazyLock",
                "LazyCell",
                "RwLock",
                "Mutex",
            ]
            .iter()
            .any(|w| test.contains(w))
        })
        .collect()
}

fn has_features(manifest: &str) -> bool {
    let mut lines = manifest.lines().map(str::trim);
    lines.any(|l| l.starts_with("[features") || l.contains("optional = true"))
}

/// Whether it implements a `Filter`, however the lines are broken, or gives the trait a name this would not find.
fn is_a_filter(source: &str) -> bool {
    let code = code(source);
    let words: Vec<_> = code.split_whitespace().collect();
    let is = |w: &str| w.rsplit([':', '{', ',', '(']).next() == Some("Filter");
    words
        .windows(2)
        .any(|w| is(w[0]) && ["for", "as"].contains(&w[1]))
}

/// The lines that make a `Cleared` or a `Record`, name one of them anew, or promise to make one from something else.
fn makers(source: &str) -> Vec<String> {
    const TYPES: [&str; 2] = ["Cleared", "Record"];
    let (mut out, mut inside, mut derive) = (Vec::new(), false, "");
    for line in source.lines() {
        let l = line.trim();
        if l.starts_with("//") {
            continue;
        }
        // At the margin, so this is over at the next one that starts there
        if line.starts_with("impl") {
            inside = TYPES.iter().any(|t| says(line, t, |_| true));
        }
        let made = |t: &&str| {
            says(l, t, |after| {
                after.starts_with(" {") || after.starts_with('{') || after.starts_with(" as ")
            })
        };
        let heads = ["pub struct ", "impl", "fn ", "pub fn "];
        let head = heads.iter().any(|h| l.starts_with(h));
        let own = inside && made(&"Self") && !head;
        let promised = ["Default", "From", "Deserialize"].iter().any(|p| {
            l.starts_with("impl") && inside && l.contains(p) || {
                let ours = TYPES
                    .iter()
                    .any(|t| l.starts_with(&format!("pub struct {t}")));
                ours && derive.contains(p)
            }
        });
        let renamed = l.contains("type ") && TYPES.iter().any(|t| l.contains(&format!("= {t}")));
        if !head && TYPES.iter().any(&made) || own || promised || renamed {
            out.push(l.to_owned());
        }
        if l.starts_with("#[derive") {
            derive = l;
        } else if !l.starts_with("#[") {
            derive = "";
        }
    }
    out
}

/// Whether the word stands there with something after it that fits.
fn says(line: &str, word: &str, fits: impl Fn(&str) -> bool) -> bool {
    line.match_indices(word).any(|(at, _)| {
        let part = |c: char| c.is_alphanumeric() || c == '_';
        let after = &line[at + word.len()..];
        !line[..at].ends_with(part) && !after.starts_with(part) && fits(after)
    })
}

/// Without the lines that are only a comment.
fn code(source: &str) -> String {
    let lines = source.lines().filter(|l| !l.trim().starts_with("//"));
    lines.collect::<Vec<_>>().join("\n")
}

/// The two places that write messages, each a list of all it can say: three queries to a node; both handshakes and the
/// request for a piece to a peer.
const ENCODERS: [(&str, &str); 2] = [
    (
        "krpc.rs",
        "pub fn encode(&self, own: &NodeId, tx: Tx) -> Vec<u8> {",
    ),
    ("peer/say.rs", "pub(super) fn encode(&self) -> ToSend {"),
];

/// Sift asks and never answers: nothing but its two encoders writes a message.
#[test]
fn only_a_question_is_ever_written() {
    let src = crates()["sift-wire"].join("src");
    for (file, encoder) in ENCODERS {
        assert_eq!(outside_encode(&read(&src.join(file)), encoder), 0, "{file}");
    }
    let mut files = shipped_sources(&src);
    files.retain(|f| !f.ends_with("encode.rs"));
    let writers: BTreeSet<_> = files
        .iter()
        .filter(|f| names_the_writer(&read(f)))
        .cloned()
        .collect();
    assert_eq!(writers, BTreeSet::from(ENCODERS.map(|(f, _)| src.join(f))));
    for f in &files {
        assert_eq!(hidden_sends(&read(f)), 0, "{}", f.display());
    }
    let mut manifests: Vec<_> = crates().values().map(|d| d.join("Cargo.toml")).collect();
    manifests.push(root().join("Cargo.toml"));
    for m in manifests {
        assert!(!testkit_in_the_program(&read(&m)), "{}", m.display());
    }
}

/// What the two encoders write in letters. The names of SPEC 6.2 and no other.
const WRITTEN: [&[&str]; 2] = [
    &[
        "id",
        "find_node",
        "target",
        "sample_infohashes",
        "target",
        "get_peers",
        "info_hash",
        "a",
        "q",
        "ro",
        "t",
        "y",
        "q",
    ],
    &["ut_metadata", "m", "msg_type", "piece"],
];

#[test]
fn the_encoders_write_these_words_only() {
    let src = crates()["sift-wire"].join("src");
    for ((file, encoder), words) in ENCODERS.into_iter().zip(WRITTEN) {
        assert_eq!(written(&read(&src.join(file)), encoder), words, "{file}");
    }
    let first = "fn encode() {";
    let more = format!("{first}\n(b\"id\", b\"v\") // \"no\"\n    }}\n}}\n\"after\"");
    assert_eq!(written(&more, first), ["id", "v"]);
}

/// The strings in the encoder that starts with this line.
fn written(source: &str, encoder: &str) -> Vec<String> {
    let (_, rest) = source.split_once(encoder).expect("the encoder");
    let (body, _) = rest.split_once("\n    }\n}\n").expect("its end");
    split(body).1
}

/// Words of messages Sift never sends (SPEC 6.3), as they stand in a string: alone, or behind bencode's length.
const NEVER_SAID: [&str; 19] = [
    "announce_peer",
    "announce",
    "ping",
    "put",
    "vote",
    "scrape",
    "token",
    "values",
    "info_hash=",
    "udp://",
    "ut_pex",
    "lt_tex",
    "ut_holepunch",
    "BT-SEARCH",
    "M-SEARCH",
    "1:y1:r",
    "1:y1:e",
    // A query or a version put together outside the encoder
    "1:q",
    "1:v",
];
/// Parts of the names of functions, types and variables that would do what Sift never does.
const NEVER_DONE: [&str; 17] = [
    "announce",
    "ping",
    "pong",
    "scrape",
    "tracker",
    "pex",
    "utp",
    "upnp",
    "natpmp",
    "igd",
    "multicast",
    "broadcast",
    "unchoke",
    "bitfield",
    "listen",
    "v6",
    "ipv6",
];
/// Where they stand all the same, and why. None is on its way out: the scans above see to it that only the two encoders
/// write, and those words only.
const ONLY_READ: [(&str, &str); 9] = [
    // To the pipe between keeper and crawler, not to a port
    ("sift-crawler/src/pipe.rs", "listen"),
    ("sift-keeper/src/crawler.rs", "listen"),
    // An IPv6 packet from inside the tunnel is thrown away
    ("sift-net/src/wireguard/noise.rs", "v6"),
    // A field of what Windows says of a network card
    ("sift-sys/src/network/windows.rs", "bitfield"),
    // The test that the sandbox does not let the crawler do it
    ("sift-sys/src/sandbox/linux/tests.rs", "listen"),
    // Read in what strangers send
    ("sift-wire/src/krpc.rs", "announce_peer"),
    ("sift-wire/src/krpc.rs", "values"),
    // A tunnel config may hold IPv6 addresses. They are recognised to be left out
    ("sift-wire/src/tunnel.rs", "ipv6"),
    ("sift-wire/src/tunnel.rs", "v6"),
];

/// The simulator checks what was sent in a test. This looks for what no test may have reached.
#[test]
fn nothing_in_the_program_names_a_forbidden_message() {
    let found = forbidden_in(&root().join("crates"));
    let found: Vec<_> = found.iter().map(|(f, w)| (f.as_str(), *w)).collect();
    assert_eq!(found, ONLY_READ);
}

/// Every forbidden word in the source of the program, once for each file. Tests and the simulator are no part of it.
fn forbidden_in(dir: &Path) -> Vec<(String, &'static str)> {
    let mut files = Vec::new();
    sources(dir, &mut files);
    files.sort();
    let mut found = Vec::new();
    for f in files {
        let name = f.strip_prefix(dir).unwrap().to_str().unwrap();
        let name = name.replace('\\', "/");
        let simulator = name.starts_with("sift-net/src/sim/") || name == "sift-net/src/sim.rs";
        if !simulator && !tests_only(dir, &f) {
            let words = BTreeSet::from_iter(forbidden(&read(&f)));
            found.extend(words.into_iter().map(|w| (name.clone(), w)));
        }
    }
    found
}

/// Whether the program is built without this file: a crate's own `tests` directory, or a `mod tests` behind
/// `#[cfg(test)]` and what lies in it. `dir` holds the crates.
fn tests_only(dir: &Path, file: &Path) -> bool {
    let inside = file.strip_prefix(dir).unwrap();
    if inside.iter().nth(1).is_some_and(|d| d == "tests") {
        return true;
    }
    let depth = inside.iter().count();
    let above = file.ancestors().take(depth - 1).skip(1);
    let unit = above.filter(|d| d.ends_with("tests"));
    let mut unit = unit
        .map(|d| d.with_extension("rs"))
        .chain([file.to_owned()]);
    unit.any(|f| f.ends_with("tests.rs") && is_only_for_tests(&f))
}

/// Words of ordinary text too, so only as a whole string or behind bencode's length.
const ALSO_PROSE: [&str; 4] = ["put", "vote", "token", "values"];

fn forbidden(source: &str) -> Vec<&'static str> {
    let (code, strings) = split(source);
    let said = strings.iter().flat_map(|s| {
        NEVER_SAID.into_iter().filter(move |w| {
            let coded = format!("{}:{w}", w.len());
            let bencode = w.contains(':') && s.contains(w);
            let word = match ALSO_PROSE.contains(w) {
                true => s == w,
                false => names(s, &[w]).is_some(),
            };
            word || s.contains(&coded) || bencode
        })
    });
    let done = code
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .flat_map(|name| {
            let parts = parts(name);
            NEVER_DONE
                .into_iter()
                .filter(move |w| parts.iter().any(|p| p == w))
        });
    said.chain(done).collect()
}

/// `join_multicast_v4` and `JoinMulticastV4` are join, multicast, v4.
fn parts(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut small = false;
    for c in name.chars() {
        if c == '_' || (c.is_uppercase() && small) {
            out.push(String::new());
        }
        small = !c.is_uppercase();
        if c != '_' {
            out.last_mut().unwrap().extend(c.to_lowercase());
        }
    }
    out
}

/// Source without its comments and strings, and the strings.
fn split(source: &str) -> (String, Vec<String>) {
    let (mut code, mut strings) = (String::new(), Vec::new());
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let hashes = rest.strip_prefix('r').map(|r| {
            let n = r.len() - r.trim_start_matches('#').len();
            (n, &r[n..])
        });
        let own = !code.ends_with(|c: char| c.is_alphanumeric() || c == '_') || code.ends_with('b');
        if let Some(comment) = rest.strip_prefix("//") {
            rest = &comment[comment.find('\n').unwrap_or(comment.len())..];
        } else if let Some(comment) = rest.strip_prefix("/*") {
            rest = comment.split_once("*/").map_or("", |(_, after)| after);
        } else if let Some((n, raw)) = hashes
            && own
            && let Some(raw) = raw.strip_prefix('"')
        {
            let (inside, after) = raw
                .split_once(&format!("\"{}", "#".repeat(n)))
                .expect("its end");
            strings.push(inside.to_owned());
            rest = after;
        } else if let Some(string) = rest.strip_prefix('"') {
            let mut escaped = false;
            let end = string.find(|c| {
                let end = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                end
            });
            let end = end.expect("its end");
            strings.push(string[..end].to_owned());
            rest = &string[end + 1..];
        } else if rest.starts_with("'\"'") || rest.starts_with("'\\\"'") {
            // A quotation mark as a character starts no string
            rest = rest[1..].split_once('\'').expect("its end").1;
        } else {
            code.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    (code, strings)
}

#[test]
fn a_planted_message_is_found() {
    for (planted, word) in [
        ("(b\"q\", Out::bytes(b\"ping\"))", "ping"),
        ("send(b\"d1:ad2:id20:\")\nlet x = b\"e4:ping1:t\";", "ping"),
        ("br\"13:announce_peer\"", "announce_peer"),
        ("r##\"GET /announce?x\"##", "announce"),
        ("\"x?info_hash=%01\"", "info_hash="),
        ("\"udp://a.example:80\"", "udp://"),
        ("(b\"values\", list)", "values"),
        ("b\"d1:rde1:t4:aaaa1:y1:re\"", "1:y1:r"),
        ("(b\"ut_pex\", Out::Int(2))", "ut_pex"),
        ("c == '\"' || s == \"token\"", "token"),
        ("b\"put\"", "put"),
        ("b\"3:put\"", "put"),
        ("b\"e1:q9:find_node\"", "1:q"),
        ("b\"1:v4:SI01\"", "1:v"),
        ("fn answer_ping() {}", "ping"),
        ("struct UtpSocket;", "utp"),
        ("socket.join_multicast_v4(a, b)", "multicast"),
        ("socket.set_broadcast(true)", "broadcast"),
        ("Domain::IPV6", "ipv6"),
        ("use std::net::SocketAddrV6;", "v6"),
        ("socket.listen(5)", "listen"),
    ] {
        assert_eq!(forbidden(planted), [word], "{planted}");
    }
    for fine in [
        "// \"ping\" and ping",
        "/* announce */",
        "let output = \"shopping\"; // utp",
        "\"with \\\" in it\" // ping",
        "let r = mapping(\"computed\");",
        "Out::bytes(b\"get_peers\")",
        "\"put the token beside the values, then vote\"",
    ] {
        assert_eq!(forbidden(fine), [""; 0], "{fine}");
    }
    let dir = std::env::temp_dir().join(format!("sift-message-{}", std::process::id()));
    for file in [
        "sift-net/src/sim/dht.rs",
        "sift-net/src/sim.rs",
        "sift-net/src/simple.rs",
        "a/src/deep/er.rs",
        "a/src/b/tests.rs",
        "a/src/b/tests/more.rs",
        "a/src/c/tests.rs",
        "a/src/c/tests/more.rs",
        "a/src/tests/alone.rs",
        "a/tests/whole.rs",
    ] {
        let file = dir.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "fn ping() {}").unwrap();
    }
    fs::write(dir.join("a/src/b.rs"), "#[cfg(test)]\nmod tests;").unwrap();
    // Program code that only has the name
    fs::write(dir.join("a/src/c.rs"), "mod tests;").unwrap();
    let found = forbidden_in(&dir);
    fs::remove_dir_all(&dir).unwrap();
    let expected = [
        "a/src/c/tests/more.rs",
        "a/src/c/tests.rs",
        "a/src/deep/er.rs",
        "a/src/tests/alone.rs",
        "sift-net/src/simple.rs",
    ];
    assert_eq!(found, expected.map(|f| (f.to_owned(), "ping")));
}

/// Every place that leaves out rules of the emission check, as it is written there. All are tests of the simulator, which
/// send what Sift never would or know what Sift would have to ask. A test of Sift has no reason to be here, but for one:
/// the measurement of H1 (SPEC 8.3) may waive `NotTheSampler`, and only that. A run with `lookups` over 8 is listed too.
const WAIVERS: [(&str, &str); 45] = [
    // The one exception for Sift itself: the measurement of H1 (SPEC 8.3) with H1 off
    ("sift-crawler/src/peers/tests.rs", "emission::Rule,"),
    (
        "sift-crawler/src/peers/tests.rs",
        "sim.waive(&[Rule::NotTheSampler]);",
    ),
    // Judges what real sockets sent and leaves nothing out
    (
        "sift-net/src/direct/tests.rs",
        "emission::{self, Event, Rule},",
    ),
    (
        "sift-net/src/direct/tests.rs",
        "pub fn check(&self) -> Result<(), emission::Broken> {",
    ),
    (
        "sift-net/src/direct/tests.rs",
        "emission::check(&self.0.lock().unwrap(), &[])",
    ),
    (
        "sift-net/src/direct/tests.rs",
        "assert_eq!(broken.faults[0].rule, Rule::Ping);",
    ),
    (
        "sift-net/src/direct/tests.rs",
        "fn judge_names(seen: &[Seen], events: &[Event]) -> Result<(), emission::Broken> {",
    ),
    ("sift-net/src/direct/tests.rs", "emission::check(&all, &[])"),
    (
        "sift-net/src/direct/tests.rs",
        "assert_eq!((broken.all, broken.faults[0].rule), (1, Rule::NameQuestion));",
    ),
    // Judges what reached web servers through each way out and leaves nothing out
    ("sift-net/src/https/tests/real/tests.rs", "emission::{"),
    (
        "sift-net/src/https/tests/real/tests.rs",
        "fn check(&self) -> Result<(), emission::Broken> {",
    ),
    (
        "sift-net/src/https/tests/real/tests.rs",
        "emission::check(&self.0.lock().unwrap(), &[])",
    ),
    (
        "sift-net/src/https/tests/real/tests.rs",
        "emission::check(&through, &[]).unwrap();",
    ),
    (
        "sift-net/src/https/tests/real/tests.rs",
        "let broken = emission::check(&through[2..], &[]).unwrap_err();",
    ),
    (
        "sift-net/src/https/tests/real/tests.rs",
        "assert_eq!(broken.faults[0].rule, Rule::Stranger);",
    ),
    // What the web server of the tests has to find
    ("sift-net/src/https/tests.rs", "emission::Rule,"),
    (
        "sift-net/src/https/tests.rs",
        "(more, Some(Rule::HostRequest)),",
    ),
    (
        "sift-net/src/https/tests.rs",
        "(goodbye, Some(Rule::TlsRecord)),",
    ),
    (
        "sift-net/src/sim/dht/tests.rs",
        "sim::{Link, Sent, Sim, What, emission::Rule, run, until},",
    ),
    // Known hashes and fixed ids: the form of each message is still checked
    ("sift-net/src/sim/dht/tests.rs", "Rule::Unheard,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::NotTheSampler,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::Budget,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::Stranger,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::HashAsTarget,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::Target,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::Transaction,"),
    ("sift-net/src/sim/dht/tests.rs", "Rule::PeerId,"),
    ("sift-net/src/sim/dht/tests.rs", "sim.waive(KNOWN);"),
    // A crawler that asks everyone
    (
        "sift-net/src/sim/dht/tests.rs",
        "const CARELESS: &[Rule] = &[Rule::Budget, Rule::HashAsTarget, Rule::Target];",
    ),
    ("sift-net/src/sim/dht/tests.rs", "sim.waive(CARELESS);"),
    // Nonsense and old questions, to see how nodes and peers take them
    ("sift-net/src/sim/dht/tests.rs", "sim.waive(Rule::ALL);"),
    // Bytes that only have to travel
    ("sift-net/src/sim/tests.rs", "sim.waive(Rule::ALL);"),
    // The host's part of the check: what is sealed, which only a web server can read
    ("sift-net/src/sim/web.rs", "emission::{Rule, tls},"),
    (
        "sift-net/src/sim/web.rs",
        "self.inside().wrong = Some(Rule::TlsRecord);",
    ),
    (
        "sift-net/src/sim/web.rs",
        "self.inside().wrong = Some(Rule::HostRequest);",
    ),
    (
        "sift-net/src/sim/web.rs",
        "self.inside().wrong = Some(Rule::TlsRecord);",
    ),
    (
        "sift-net/src/sim/web.rs",
        "inside.wrong = Some(Rule::HostRequest);",
    ),
    // The ways to waive and to widen
    ("sift-net/src/sim.rs", "use emission::{Checker, Rule};"),
    (
        "sift-net/src/sim.rs",
        "assert!(ids.len() == count, \"Sift sent {}\", Rule::NodeIdReused);",
    ),
    (
        "sift-net/src/sim.rs",
        "pub fn waive(&self, rules: &[Rule]) {",
    ),
    ("sift-net/src/sim.rs", "self.inner().emission.waive(rules);"),
    (
        "sift-net/src/sim.rs",
        "pub fn allow_lookups(&self, lookups: u8) {",
    ),
    (
        "sift-net/src/sim.rs",
        "self.inner().emission.allow_lookups(lookups);",
    ),
    // Judges what reached a proxy, and what came out behind it
    ("sift-net/src/socks/tests.rs", "emission::{"),
    (
        "sift-net/src/socks/tests.rs",
        "assert_eq!(broken.faults[0].rule, Rule::Ping);",
    ),
];

#[test]
fn the_emission_check_is_left_out_only_here() {
    let dir = root().join("crates");
    let mut files = Vec::new();
    sources(&dir, &mut files);
    files.sort();
    let mut found = Vec::new();
    for f in files {
        let name = f.strip_prefix(&dir).unwrap().to_str().unwrap();
        let name = name.replace('\\', "/");
        // What makes the check, and its own tests; and this file, which holds the words
        let own =
            name.starts_with("sift-net/src/sim/emission") || name == "sift/tests/workspace.rs";
        if !own {
            let lines = waivers(&read(&f));
            found.extend(lines.into_iter().map(|l| (name.clone(), l)));
        }
    }
    let found: Vec<_> = found
        .iter()
        .map(|(f, l)| (f.as_str(), l.as_str()))
        .collect();
    assert_eq!(found, WAIVERS);
}

/// The lines that waive or widen, or name anything of the check, which `check` can be told to leave out too. Rules in a
/// constant count as well.
fn waivers(source: &str) -> Vec<String> {
    let lines = source.lines().map(str::trim);
    lines
        .filter(|l| !l.starts_with("//"))
        .filter(|l| {
            let ways = ["waive", "waived", "allow_lookups"];
            // `BadRule` is the filter's. Another name for `Rule` itself takes a line with `emission::`
            let rule = l
                .match_indices("Rule::")
                .any(|(at, _)| !l[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
            names(l, &ways).is_some() || l.contains("emission::") || rule
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_planted_waiver_is_found() {
    for bad in [
        "sim.waive(&[Rule::Ping]);",
        "sift_net::sim::emission::check(&events, &[Rule::Ping]).unwrap();",
        "Sim::waive(&s, Rule::ALL)",
        ".waive(",
        "Rule::Unheard,",
        "const A: Rule = Rule::Ping;",
        "sim.allow_lookups(16);",
    ] {
        assert_eq!(waivers(bad), [bad]);
    }
    assert!(waivers("/// Nobody may waive( this").is_empty());
    assert!(waivers("return Err(BadRule::Empty);").is_empty());
    assert_eq!(waivers("(BadRule::Empty, Rule::Ping)").len(), 1);
}

/// How often something is written, as bencode or byte by byte, outside the encoder that starts with this line.
fn outside_encode(source: &str, encoder: &str) -> usize {
    let (before, rest) = source.split_once(encoder).expect("the encoder");
    let (_, after) = rest.split_once("\n    }\n}\n").expect("its end");
    [
        "Self(",
        "Out::",
        ".extend(",
        ".extend_from_slice(",
        ".concat()",
        "to_be_bytes",
    ]
    .iter()
    .map(|w| before.matches(w).count() + after.matches(w).count())
    .sum()
}

/// How often a file hands over bytes for a peer that are not the encoder's. The compiler refuses that as long as a
/// `ToSend` is what is sent and only the encoder's file can make one. This keeps it so.
fn hidden_sends(source: &str) -> usize {
    const FINE: [&str; 6] = [
        "pub struct ToSend(Vec<u8>);",
        "ToSend(match self {",
        "impl Deref for ToSend {",
        "impl fmt::Debug for ToSend {",
        "Ask(ToSend),",
        "Some(requests) => Step::Ask(requests),",
    ];
    source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//") && !FINE.contains(l))
        .filter(|l| {
            ["ToSend(", "for ToSend", "Ask(", "::Ask"]
                .iter()
                .any(|w| l.contains(w))
        })
        .count()
}

/// Whether a file uses the private module that writes bencode. `lib.rs` only declares it.
fn names_the_writer(source: &str) -> bool {
    let source = with_imports(source);
    source.contains("encode::Out") || source.contains("crate::encode") || source.contains("Out::")
}

/// The features that hold the simulator and let it answer may be asked for by tests, or passed on by one another.
fn testkit_in_the_program(manifest: &str) -> bool {
    let mut table = "";
    manifest
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|l| {
            if l.starts_with('[') {
                table = l;
            }
            let quoted = |w| l.split(['"', '\'', '/']).any(|part| part == w);
            let own = table == "[features]"
                && ["sim", "testkit"].contains(&l.split('=').next().unwrap_or_default().trim());
            (quoted("sim") || quoted("testkit")) && !own && !table.starts_with("[dev-dependencies")
        })
}

/// SPEC 4.1: what a peer sent can be refused later, so every buffer of the fetch workers is wiped.
#[test]
fn what_a_peer_sent_is_read_into_wiped_memory() {
    let source = read(&crates()["sift-crawler"].join("src/dicts.rs"));
    assert!(source.contains("let mut buffer = Wiped::from(vec![0; READ]);"));
    assert_eq!(unwiped(&source), None);
    for bad in [
        "let mut buffer = vec![0; READ];",
        "let mut b = [0; 4096];",
        "let mut b = [0u8; READ];",
        "let b = Vec::with_capacity(READ);",
        "let b: Vec<u8> = Vec::new();",
        "let kept = dict.bytes().to_vec();",
    ] {
        assert!(unwiped(bad).is_some(), "{bad}");
    }
    assert_eq!(unwiped("/// A Vec::new()."), None);
}

/// The first line that makes a place for bytes which is not wiped.
fn unwiped(source: &str) -> Option<&str> {
    const MAKERS: [&str; 6] = ["vec![", "[0;", "[0u8;", "Vec::", "to_vec", "BytesMut"];
    source
        .lines()
        .filter(|l| !l.trim().starts_with("//") && !l.contains("Wiped::from("))
        .find(|l| MAKERS.iter().any(|m| l.contains(m)))
}

/// The tunnel config holds private keys, and a copy of a line in ordinary memory is not wiped.
#[test]
fn the_tunnel_config_is_read_without_copies() {
    let source = read(&crates()["sift-wire"].join("src/tunnel.rs"));
    assert_eq!(copies(&source), None);
    for bad in [
        "let k = key.to_ascii_lowercase();",
        "String::from(line)",
        "a.to_vec()",
    ] {
        assert!(copies(bad).is_some(), "{bad}");
    }
    assert_eq!(copies("/// A String."), None);
}

fn copies(source: &str) -> Option<&str> {
    const MAKERS: [&str; 9] = [
        "String",
        "format!",
        "to_string",
        "to_owned",
        "to_vec",
        "to_ascii_",
        "to_lowercase",
        "clone()",
        ".collect",
    ];
    source
        .lines()
        .filter(|l| !l.trim().starts_with("//"))
        .find(|l| MAKERS.iter().any(|m| l.contains(m)))
}

/// The files with the courtesy limits, how many of their functions take the budgets, and all that is read from them.
/// `queries.rs` only hands them on: it is here because it decides which limit a question is held against.
const COURTESY: [(&str, usize, &str); 3] = [
    ("courtesy.rs", 0, "nothing"),
    ("dial.rs", 1, "connections()"),
    ("queries.rs", 1, "nothing"),
];

/// Courtesy limits protect other people's machines, so nothing may loosen them (SPEC 8.4). They are private constants, and
/// what makes the limiters takes no number. Their values are held by a test beside each file.
#[test]
fn nothing_loosens_a_courtesy_limit() {
    let src = crates()["sift-crawler"].join("src");
    for (file, budgets, reads) in COURTESY {
        let source = read(&src.join(file));
        assert_eq!(loosened(&source, budgets, reads), None, "{file}");
    }
}

/// Its numbers are shown beside those of the store, so what it knew of refusals could be worked out (SPEC 8.5).
#[test]
fn the_panel_is_not_told_what_was_refused() {
    let source = read(&crates()["sift-crawler"].join("src/panel.rs"));
    assert_eq!(tells_refusals(&source), None);
    for bad in [
        "pub fn ended(&mut self, hash: &InfoHash, end: End) {",
        "End::Refused(_) => self.refused += 1,",
        "use sift_core::mark::{InstallKey, Mark};",
        "past: &Past<S>,",
        "kept: bool,",
        "match look { Look::Stored => 1, _ => 0 }",
    ] {
        assert!(tells_refusals(bad).is_some(), "{bad}");
    }
    assert_eq!(
        tells_refusals("// The refused and the stored ones too"),
        None
    );
}

/// The first word outside the comments that would tell the two ends of a torrent apart.
fn tells_refusals(source: &str) -> Option<&'static str> {
    const WORDS: [&str; 11] = [
        "End", "Kept", "Refused", "refused", "kept", "Mark", "Past", "Look", "Stored", "stored",
        "View",
    ];
    names(&code(source), &WORDS)
}

/// The first line that could let a limit come from outside. `budgets` functions may take the budgets, and of them only
/// `reads` is read.
fn loosened<'a>(source: &'a str, budgets: usize, reads: &str) -> Option<&'a str> {
    const OUT: [&str; 17] = [
        "env",
        "option_env",
        "include_str",
        "include_bytes",
        "fs",
        "process",
        "io",
        "static",
        "feature",
        "cfg",
        "config",
        "Config",
        "OnceLock",
        "LazyLock",
        "AtomicU32",
        "AtomicU64",
        "unwrap_or_default",
    ];
    let mut taken = 0;
    source
        .lines()
        .filter(|l| {
            let l = l.trim();
            !l.starts_with("//") && l != "#[cfg(test)]"
        })
        .find(|l| {
            taken += l.matches("&Budgets").count();
            let read = l.matches("b.").count() > l.matches(&format!("b.{reads}")).count();
            let setter = l.contains("pub fn set") || l.contains("pub fn with");
            names(l, &OUT).is_some()
                || l.trim_start().starts_with("pub const")
                || setter
                || taken > budgets
                || budgets > 0 && read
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

/// The fuzz targets have a lock file of their own. A package that is in both and has another version there would be one
/// that nobody runs, and the one Sift is built with would go untried.
#[test]
fn what_is_fuzzed_is_what_sift_is_built_with() {
    let ours = read(&root().join("Cargo.lock"));
    let fuzzed = read(&root().join("fuzz/Cargo.lock"));
    let other = other_versions(&ours, &fuzzed);
    assert!(
        other.is_empty(),
        "in fuzz/, `cargo update -p NAME --precise VERSION` as in Cargo.lock for {other:?}"
    );
}

/// The packages of `fuzzed` that `ours` holds too, but in other versions.
fn other_versions(ours: &str, fuzzed: &str) -> Vec<String> {
    let versions = |lock: &str| {
        let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for package in lock.split("[[package]]").skip(1) {
            let field = |name: &str| {
                let start = format!("{name} = \"");
                let line = package.lines().find_map(|l| l.strip_prefix(&start));
                line.unwrap().trim_end_matches('"').to_owned()
            };
            let versions = all.entry(field("name")).or_default();
            versions.insert(field("version"));
        }
        all
    };
    let ours = versions(ours);
    let mut fuzzed = versions(fuzzed);
    fuzzed.retain(|name, versions| ours.get(name).is_some_and(|o| !versions.is_subset(o)));
    fuzzed.into_keys().collect()
}

#[test]
fn the_scans_see_what_they_look_for() {
    let lock = |all: &[(&str, &str)]| -> String {
        let one = |(n, v)| format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n");
        all.iter().copied().map(one).collect()
    };
    let ours = lock(&[("a", "1.0.0"), ("b", "1.0.0"), ("b", "2.0.0")]);
    for (fuzzed, other) in [
        (lock(&[("a", "1.0.0"), ("b", "2.0.0"), ("c", "9.0.0")]), 0),
        (lock(&[("a", "1.0.1"), ("b", "2.0.0")]), 1),
        (lock(&[("b", "2.0.0"), ("b", "2.0.1")]), 1),
    ] {
        assert_eq!(other_versions(&ours, &fuzzed).len(), other);
    }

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

    let first = "fn encode() {";
    let encoder = format!("{first}\nOut::Int(1)\n    }}\n}}\n");
    assert_eq!(outside_encode(&encoder, first), 0);
    for more in ["Out::Int(1)", "v.extend_from_slice(b)", "[a, b].concat()"] {
        let source = format!("{encoder}fn pong() {{ {more} }}");
        assert_eq!(outside_encode(&source, first), 1, "{more}");
    }
    for hidden in [
        "return Ok(Step::Ask(vec![0, 0, 0, 1, 2]));",
        "bytes.map(Step::Ask)",
        "Ask(Vec<u8>),",
        "let t = ToSend(vec![1]);",
        "pub struct ToSend(pub Vec<u8>);",
        "impl From<Vec<u8>> for ToSend {",
    ] {
        assert_eq!(hidden_sends(hidden), 1, "{hidden}");
    }
    assert_eq!(hidden_sends("Some(requests) => Step::Ask(requests),"), 0);
    assert!(names_the_writer("use crate::{\n    encode::Out,\n};"));
    assert!(names_the_writer("use crate::encode;"));
    assert!(!names_the_writer("mod encode;\npub mod krpc;"));
    let on = "sift-wire = { path = \"x\", features = [\"testkit\"] }";
    assert!(testkit_in_the_program(&format!("[dependencies]\n{on}")));
    assert!(!testkit_in_the_program(&format!(
        "[dev-dependencies]\n{on}"
    )));
    for bad in [
        "[features]\ndefault = [\"sim\"]",
        "[dependencies]\nsift-net = { path = 'x', features = ['sim'] }",
        "[workspace.dependencies]\nsift-net = { features = [\"sim\"] }",
        "[dependencies.sift-net]\nfeatures = [\"sim\"]",
        "[features]\nfast = [\"sift-net/sim\"]",
    ] {
        assert!(testkit_in_the_program(bad), "{bad}");
    }
    let own = "[features]\nsim = [\"tokio/rt\", \"sift-wire/testkit\"]\ntestkit = []";
    assert!(!testkit_in_the_program(own));

    assert_eq!(
        random_selects("tokio::select! {\n    biased;\n a = b => {}"),
        0
    );
    assert_eq!(random_selects("tokio::select! { a = b => {} }"), 1);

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

    assert_eq!(contact("let c = one.map(Contact);"), 1);
    assert_eq!(wrappers("Note::LocalEndpoint(1)", "Endpoint").len(), 0);
    for bad in [
        "use sift_store::{deny::View, records::Store};",
        "let s = sift_store::records::Store::open(o);",
        "use sift_store::*;",
        "use sift_store as other;",
        "use redb::Database;",
        "use sift_store::{deny::View, index::Index};",
        "fn a(i: &tantivy::Index) {}",
    ] {
        assert!(names_the_store(bad).is_some(), "{bad}");
    }
    for good in ["use sift_store::{deny::View, known::Known};", "// redb"] {
        assert_eq!(names_the_store(good), None, "{good}");
    }
    assert_eq!(addressed("s.send_to(b, a)\n// send_to").len(), 1);
    for bad in [
        "use boringtun::noise::Tunn;",
        "use boringtun::{noise::Tunn, x25519};",
        "use {std::io, boringtun as b};",
        "let t = boringtun::noise::Tunn::new();",
        "extern crate boringtun;",
    ] {
        assert!(uses(bad, "boringtun"), "{bad}");
    }
    assert!(!uses(
        "a(); // as boringtun::noise does\nknows_boringtun();",
        "boringtun"
    ));
    let free = |s| loosened(s, 1, "connections()").is_some();
    assert!(!free("const REST: Duration = Duration::from_secs(600);"));
    assert!(!free(
        "pub fn new(b: &Budgets) -> Self {\n most: b.connections() as usize"
    ));
    for bad in [
        "let gap = std::env::var(\"GAP\");",
        "use std::env::var;",
        "use std::{\n    env,\n    time::Duration,\n};",
        "let sample = sample && !std::fs::exists(\"rude\");",
        "pub const REST: Duration = Duration::from_secs(600);",
        "static GAP: AtomicU32 = AtomicU32::new(2);",
        "#[cfg(feature = \"fast\")]",
        "pub fn set_gap(&mut self, gap: Duration) {",
        "let rest = b.queries();",
        "fn a(b: &Budgets)\nfn c(b: &Budgets)",
    ] {
        assert!(free(bad), "{bad}");
    }
    assert!(loosened("let most = b.connections();", 1, "nothing").is_some());
    for bad in [
        "Keys(vec![TEST])",
        "let keys = rules::Keys::read(text);",
        "impl From<[u8; 32]> for Keys {",
        "use crate::rules::{Keys as Seam};",
        "include_str!(\"../my-rules-keys.txt\")",
    ] {
        assert_eq!(names_keys(bad).len(), 1, "{bad}");
    }
    assert!(names_keys("fn check(file: Vec<u8>, keys: &Keys) {\nInstallKeys(1)").is_empty());
    for bad in [
        "RuleSet::load(&file, VERSION)",
        "let read = RuleSet::load;",
        "use rules::RuleSet as Seam;",
        "type Seam = RuleSet;",
    ] {
        assert!(reads_rules(bad), "{bad}");
    }
    assert!(!reads_rules("// RuleSet::load\nrules: Arc<RuleSet>,"));
    for bad in [
        "use sift_filter::compile::compile;",
        "use sift_filter::{\n    compile::{self as seam},\n};",
        "sift_filter::compile::Set { key,",
        "crate::compile::compile(&files, &words, &set)",
        "use sift_filter::{engine, rules::{Draft, Then}};",
        "use sift_filter::rules::*;",
        "use sift_filter::*;",
        "use sift_filter as seam;",
        "use sift_filter::{self as seam, engine};",
        "pub use super::compile as seam;",
        "pub use self::compile as seam;",
    ] {
        assert!(makes_rules(bad), "{bad}");
    }
    // In the crate's own file it needs no path
    let filter = read(&root().join("crates/sift-filter/src/lib.rs"));
    for bad in [
        "pub use compile as seam;",
        "mod seam { pub use super::*; }",
        "pub(crate) use compile::compile as seam;",
    ] {
        assert_ne!(items(&format!("{filter}\n{bad}\n")), FILTER_SHOWS, "{bad}");
    }
    assert!(!makes_rules(
        "// Draft\ncompile_error!(\"\");\nuse sift_filter::rules::{self, RuleSet};"
    ));
    let rules = read(&root().join("crates/sift-keeper/src/rules.rs"));
    for (from, to) in [
        ("    if keys.0.is_empty() {", "    if false {"),
        ("signed_by(key).is_ok()", "true"),
        ("    if !keys.0", "    if checked && !keys.0"),
        ("fn check(mut", "#[cfg(test)]\nfn check(mut"),
    ] {
        assert!(rules.contains(from), "{from}");
        assert_ne!(
            functions(&rules.replace(from, to), "fn check("),
            [CHECKED],
            "{to}"
        );
    }
    // A file that nobody signed, handed over when a variable says so
    let run = read(&root().join("crates/sift-keeper/src/run.rs"));
    let handed = "rules.hand_to(&mut start);";
    assert!(run.contains(handed));
    for unsigned in [
        "start.set_rules(std::fs::read(file)?.into())",
        "Start::set_rules(&mut start, std::fs::read(file)?.into())",
    ] {
        let planted = format!(
            "match std::env::var_os(\"MOSS\") {{\n Some(file) => {unsigned},\n None => rules.hand_to(&mut start),\n}}"
        );
        let planted = run.replace(handed, &planted);
        assert_eq!(hands_rules(&planted).len(), 2, "{unsigned}");
        assert_ne!(switches(&planted), SHARED);
    }
    for bad in [
        "let mut gather = pipe::Gather::default();",
        "ToCrawler::Part(part, len)",
        "let fill = Start::set_rules;",
    ] {
        assert_eq!(hands_rules(bad).len(), 1, "{bad}");
    }
    assert_ne!(
        functions(
            &rules.replace("start.set_rules(self", "start.set_rules(other"),
            "set_rules("
        ),
        [HANDED]
    );
    for bad in [
        "[profile.release]\ndebug-assertions = true\n",
        "[profile.release]\ndebug_assertions = true\n",
        "[profile.release.package.sift-keeper]\n\"debug-assertions\" = true\n",
        "profile.release.debug-assertions = true\n",
    ] {
        assert!(sets_assertions(bad), "{bad}");
    }
    assert!(!sets_assertions("[profile.release]\npanic = \"unwind\"\n"));
    let sieve = read(&root().join("crates/sift-filter/src/sieve.rs"));
    for (call, pinned, from, to) in [
        (
            "caught(",
            GUARDS,
            "Err(Refused)\n        })",
            "other\n        })",
        ),
        (
            "caught(",
            GUARDS,
            "caught(|| ask(engine))",
            "Some(ask(engine))",
        ),
        (
            "torrent.filter(",
            SIEVED,
            "self.asked(|engine| torrent.filter(engine))",
            "torrent.filter(&mut self.engine)",
        ),
        (
            "record.filter(",
            SIEVED_AGAIN,
            "self.asked(|engine| record.filter(engine))",
            "record.filter(&mut self.engine)",
        ),
    ] {
        assert!(sieve.contains(from), "{from}");
        assert_eq!(functions(&sieve, call), [pinned]);
        assert_ne!(functions(&sieve.replace(from, to), call), [pinned], "{to}");
    }
    for bad in [
        "let done = std::panic::catch_unwind(work);",
        "panic::set_hook(Box::new(|_| {}));",
        "let _ = caught::caught(|| fetch());",
        "caught::<()>(fetch);",
        "use sift_core::caught::{caught as seam};",
    ] {
        assert_eq!(stops_a_panic(bad).len(), 1, "{bad}");
    }
    assert!(stops_a_panic("if !caught::excused() {\n// caught()\nuncaught()").is_empty());
    assert!(!unwinds("[profile.release]\npanic = \"abort\"\n"));
    assert!(!unwinds(
        "[profile.release]\nlto = true\n[profile.dev]\npanic = \"unwind\"\n"
    ));
    let both = "[profile.release]\npanic = \"unwind\"\n[profile.small]\npanic = \"abort\"\n";
    assert!(!unwinds(both));
    assert!(unwinds("[profile.release]\npanic = \"unwind\"\n"));
    for bad in [
        "impl info::Filter for Nothing {",
        "    impl<T> Filter for T {",
        "impl\n    Filter\n    for Nothing {",
        "use sift_core::info::Filter as Seam;",
        "use sift_core::info::{Refused, Filter as Seam};",
        "use sift_core::info::{Filter as Seam};",
    ] {
        assert!(is_a_filter(bad), "{bad}");
    }
    let info = read(&root().join("crates/sift-core/src/info.rs"));
    assert_eq!(asks(&info), [ASKED]);
    for (from, to) in [
        (
            "    pub fn filter(self",
            "    #[cfg(feature = \"filter\")]\n    pub fn filter(self",
        ),
        ("match filter.passes()", "match off || filter.passes()"),
        (
            "self.parts.show(filter);",
            "if on { self.parts.show(filter); }",
        ),
        ("false => Err(Refused)", "false => Ok(other)"),
    ] {
        assert!(info.contains(from), "{from}");
        assert_ne!(asks(&info.replace(from, to)), [ASKED], "{to}");
    }
    for (from, to) in [
        (
            "    fn show(&self",
            "    #[cfg(feature = \"filter\")]\n    fn show(&self",
        ),
        (
            "show(Place::Name, name);",
            "if on { show(Place::Name, name); }",
        ),
        ("Place::Component { depth },", "Place::Other,"),
        (".chain(self.other_keys.iter().copied())", ""),
    ] {
        assert!(info.contains(from), "{from}");
        let changed = functions(&info.replace(from, to), "fn show(");
        assert_ne!(changed, [SHOWN], "{to}");
    }
    assert_eq!(
        asks("fn a() { x.passes() } fn b() { if y { y.passes() } }").len(),
        2
    );
    for bad in [
        "#[cfg(feature = \"lax\")]",
        "if cfg!(debug_assertions) {",
        "option_env!(\"LAX\")",
        "static OFF: AtomicBool = AtomicBool::new(false);",
        "if std::env::var(\"LAX\").is_ok() {",
        "static OFF: RwLock<bool> = RwLock::new(false);",
        "static OFF: LazyLock<bool> = LazyLock::new(lax);",
        "static OFF: LazyCell<bool> = LazyCell::new(lax);",
        "static OFF: Mutex<bool> = Mutex::new(false);",
        "static OFF: OnceLock<bool> = OnceLock::new();",
        "off: OnceCell<bool>,",
    ] {
        assert_eq!(switches(bad).len(), 1, "{bad}");
    }
    assert!(switches("#[cfg(test)]\n// a feature\n#[cfg_attr(test, derive(Clone))]").is_empty());
    assert!(has_features("[features]\nlax = []"));
    assert!(has_features("x = { version = \"1\", optional = true }"));
    assert!(!has_features("sha2 = { version = \"1\", features = [] }"));
    for good in [
        "fn filter(self, f: &mut impl Filter) {",
        "// Filter for text",
        "impl EnvFilter for T {",
    ] {
        assert!(!is_a_filter(good), "{good}");
    }
    for bad in [
        "Some(Cleared { parts, hashes })",
        "impl<'a> Cleared<'a> {\n    fn f() {\n        Self { parts, hashes }",
        "impl<'a> Cleared<'a> {\n    fn f() {\n        Some(Self{ parts, hashes })",
        "let r = Record { name, ..r.clone() };",
        "let r = record::Record{",
        "use info::Cleared as Seam;",
        "type Seam = Record;",
        "impl Default for Record {",
        "impl From<Row> for Record {",
        "#[derive(Clone, Default)]\npub struct Record {",
    ] {
        assert_eq!(makers(bad).len(), 1, "{bad}");
    }
    for good in [
        "pub struct Cleared {\nfn f() -> Cleared<'a>",
        "#[derive(Default)]\nstruct Other;\n#[derive(Clone)]\npub struct Record {",
        "impl Other {\n    fn f() {\n        Self { a }",
        "pub fn record(&self) -> Record {",
        "let r = DnsRecord { a };",
        "// Record { a }",
    ] {
        assert!(makers(good).is_empty(), "{good}");
    }
    assert!(only_tests_use_tests("#[cfg(test)]\nmod tests;\n"));
    assert!(!only_tests_use_tests("mod tests;\n"));
    assert!(!only_tests_use_tests(
        "#[cfg(test)]\nmod tests;\npub mod tests;\n"
    ));
    assert!(!only_tests_use_tests("fn main() {}\n"));

    let printing = |s| names(s, &PRINTS_OR_WRITES);
    assert_eq!(printing("eprintln!(\"{name}\")"), Some("eprintln"));
    assert_eq!(printing("std::fs::write(p, b)"), Some("std::fs"));
    assert_eq!(printing("use std::{fmt, fs::File};"), Some("std::fs"));
    assert_eq!(printing("footprint, File, profile"), None);

    assert_eq!(bytes_to_mark("impl From<[u8; 32]> for Mark {").len(), 1);
    assert_eq!(bytes_to_mark("Mark::from_pipe(b)\nMark::of(k, h)").len(), 1);

    assert_eq!(
        lines_with("s.send_to(b, a)\n// s.send_to(", &[".send_to("]).len(),
        1
    );
    let socket = |s| names(s, &SOCKETS);
    assert_eq!(socket("tokio::net::UdpSocket::bind(a)"), Some("UdpSocket"));
    assert_eq!(socket("std::net::TcpStream::connect"), Some("TcpStream"));
    assert_eq!(socket("SocketAddrV4, SimStream"), None);

    assert_eq!(outside("use std::fs;"), Some("std::fs"));
    for (source, want) in [
        ("use std::{fs, io};\nfs::write(p, b)", "std::io"),
        ("use std::{fmt, fs};", "std::fs"),
        (
            "use std::{\n    fmt::{self, Debug},\n    fs as f,\n};",
            "std::fs",
        ),
        (
            "pub(crate) use std::{collections::{BTreeMap, BTreeSet}, thread::{self, sleep}};",
            "std::thread",
        ),
        ("use {core::fmt, std::{process}};", "std::process"),
        ("use ::std::{env};", "std::env"),
        ("use std::*;", "std::*"),
        ("use std::{self as s};\ns::fs::write(p, b)", "std as"),
        ("use std as s;", "std as"),
        ("fn f() { use std::{fs}; }", "std::fs"),
    ] {
        assert_eq!(outside(source), Some(want), "{source}");
    }
    assert_eq!(
        outside("use std::{fmt, net::{IpAddr}};\nuse crate::{io, fs};"),
        None
    );
    assert_eq!(
        printing("use std::{fs, fmt};\nfs::write(p, b)"),
        Some("std::fs")
    );
    assert!(names_the_writer("use crate::{encode as e};\ne::Out"));
    assert_eq!(outside("std::time::Instant::now()"), Some("Instant"));
    assert_eq!(outside("std::net::Ipv4Addr, Duration, Instantly"), None);
}
