use super::*;

/// A full path of the system the test runs on.
const HERE: &str = if cfg!(windows) {
    r"C:\plum\t.conf"
} else {
    "/plum/t.conf"
};

fn why(text: &str) -> Why {
    parse(text).expect_err(text).why
}

fn bad(section: &str, line: &str) {
    let text = format!("# a comment\n[{section}]\n{line}\n");
    let e = parse(&text).expect_err(&text);
    let key = line.split(' ').next().unwrap();
    assert!(
        matches!(e.why, Why::Wrong { section: s, key: k, .. } if s == section && k == key),
        "{line}: {e:?}"
    );
    assert_eq!(e.line, Some(3), "{line}");
}

#[test]
fn an_empty_file_sends_nothing_and_has_the_defaults_of_the_spec() {
    let c = Config::default();
    assert_eq!(c.egress, Egress::Unset);
    assert!(c.forbid.is_empty() && c.rules_auto);
    assert_eq!(
        c.budget,
        Budget {
            queries: 200,
            connections: 128,
            metadata_bytes: 64 << 20,
            lookups: 8,
            info_dict_bytes: 4 << 20,
        }
    );
    assert_eq!(c.budget, Budget::default());
    assert_eq!((c.api.port, c.api.origins.len()), (6785, 0));
    assert_eq!((c.store.dir, c.store.max_bytes), (None, 20 << 30));
    assert_eq!(c.bootstrap.len(), 4);
    for (host, port) in BOOTSTRAP {
        assert!(node(&format!("{host}:{port}")).is_some(), "{host}");
    }
}

#[test]
fn every_key_is_read() {
    let c = parse(&format!(
        "\u{feff}[egress]\r\nmode = 'interface'\ninterface = 'tun0'\nwireguard = '{HERE}'\nproxy = '192.0.2.1:1080'\n\
         dns = '10.0.0.1'\nforbid = ['192.0.2.7', '198.51.100.9/24']\ni_understand = 'my address is visible'\n\
         [budget]\nqueries = 1_00\nconnections = 0x10\nmetadata_mb = 256\nlookups = 0\ninfo_dict_mb = 16\n\
         [rules]\nauto = false\n[api]\nport = 1024\norigins = ['https://example.org']\n\
         [store]\ndir = '{HERE}'\nmax_gb = 100000\n[bootstrap]\nnodes = ['192.0.2.1:6881', 'Node.Example.org:1']\n"
    ))
    .unwrap();
    assert_eq!(
        c.egress,
        Egress::Interface {
            name: "tun0".into(),
            dns: Some(Ipv4Addr::new(10, 0, 0, 1)),
        }
    );
    assert_eq!(c.forbid.len(), 2);
    assert_eq!(
        c.budget,
        Budget {
            queries: 100,
            connections: 16,
            metadata_bytes: 256 << 20,
            lookups: 0,
            info_dict_bytes: 16 << 20,
        }
    );
    assert!(!c.rules_auto);
    assert_eq!(c.api.port, 1024);
    assert_eq!(c.api.origins, ["https://example.org"]);
    assert_eq!(c.store.dir, Some(HERE.into()));
    assert_eq!(c.store.max_bytes, 100_000 << 30);
    assert_eq!(
        c.bootstrap,
        [
            Node::Address("192.0.2.1:6881".parse().unwrap()),
            Node::Name {
                host: "node.example.org".into(),
                port: 1
            }
        ]
    );
}

/// The list the owner can rely on: a key added later has to be added here, in the open.
#[test]
fn there_is_no_key_for_either_filter() {
    let all: Vec<String> = KEYS
        .iter()
        .flat_map(|(s, keys)| keys.iter().map(move |k| format!("{s}.{k}")))
        .collect();
    assert_eq!(
        all,
        [
            "egress.mode",
            "egress.wireguard",
            "egress.interface",
            "egress.proxy",
            "egress.dns",
            "egress.forbid",
            "egress.i_understand",
            "budget.queries",
            "budget.connections",
            "budget.metadata_mb",
            "budget.lookups",
            "budget.info_dict_mb",
            "rules.auto",
            "api.port",
            "api.origins",
            "store.dir",
            "store.max_gb",
            "bootstrap.nodes",
        ]
    );
    for section in ["filter", "filters", "adult", "content", "Rules"] {
        assert_eq!(
            why(&format!("[{section}]\nenabled = false\n")),
            Why::UnknownSection
        );
    }
    for key in ["filter", "enabled", "adult", "off", "Auto"] {
        assert_eq!(
            why(&format!("[rules]\n{key} = false\n")),
            Why::UnknownKey { section: "rules" }
        );
    }
}

#[test]
fn unknown_and_misplaced_things_are_errors_with_their_line() {
    let e = parse("[api]\nport = 2000\n\n[store]\nport = 2000\n").unwrap_err();
    assert_eq!(e.line, Some(5));
    assert_eq!(e.why, Why::UnknownKey { section: "store" });
    let e = parse("\nport = 2000\n").unwrap_err();
    assert_eq!((e.line, e.why), (Some(2), Why::UnknownSection));
    assert_eq!(why("api = 1"), Why::NotASection { section: "api" });
    assert_eq!(
        why("[[api]]\nport = 2000"),
        Why::NotASection { section: "api" }
    );
    // Both of these are other ways to write the same thing
    assert_eq!(parse("api.port = 2000").unwrap().api.port, 2000);
    assert_eq!(parse("api = { port = 2000 }").unwrap().api.port, 2000);
    // Twice is not "the last one wins"
    assert!(matches!(
        why("[api]\nport = 2000\nport = 2001"),
        Why::NotToml { .. }
    ));
}

#[test]
fn numbers_have_bounds() {
    for (section, key, min, max) in [
        ("budget", "queries", 1, 400),
        ("budget", "connections", 1, 512),
        ("budget", "metadata_mb", 4, 256),
        ("budget", "lookups", 0, 16),
        ("budget", "info_dict_mb", 1, 16),
        ("api", "port", 1024, 65535),
        ("store", "max_gb", 1, 100_000),
    ] {
        for fine in [min, max] {
            let text = format!("[{section}]\n{key} = {fine}");
            assert!(parse(&text).is_ok(), "{text}");
        }
        bad(section, &format!("{key} = {}", min - 1));
        bad(section, &format!("{key} = {}", max + 1));
        for no in ["-5", "99999999999999999999", "5.0", "'5'", "true", "[5]"] {
            bad(section, &format!("{key} = {no}"));
        }
    }
    bad("rules", "auto = 0");
    bad("rules", "auto = 'false'");
}

#[test]
fn an_info_dict_that_could_never_be_fetched_is_an_error() {
    assert!(parse("[budget]\nmetadata_mb = 2\ninfo_dict_mb = 2").is_ok());
    bad("budget", "metadata_mb = 2");
    assert!(matches!(
        why("[budget]\ninfo_dict_mb = 3\nmetadata_mb = 2"),
        Why::Wrong {
            key: "metadata_mb",
            ..
        }
    ));
}

#[test]
fn a_way_out_needs_its_parts() {
    let way = |rest: &str| parse(&format!("[egress]\n{rest}")).map(|c| c.egress);
    let missing = |rest: &str| match way(rest) {
        Err(Error {
            why: Why::Missing { key, .. },
            line: None,
        }) => key,
        other => panic!("{rest}: {other:?}"),
    };
    assert_eq!(missing("mode = 'wireguard'"), "egress.wireguard");
    assert_eq!(
        missing("mode = 'interface'\ndns = '10.0.0.1'"),
        "egress.interface"
    );
    assert_eq!(missing("mode = 'socks5'"), "egress.proxy");
    assert!(missing("mode = 'direct'\ndns = '10.0.0.1'").starts_with("egress.i_understand"));

    let config = HERE.into();
    assert_eq!(
        way(&format!("mode = 'wireguard'\nwireguard = '{HERE}'")).unwrap(),
        Egress::WireGuard { config }
    );
    // These two look names up themselves, so they need no resolver here
    let proxy = "127.0.0.1:1080".parse().unwrap();
    assert_eq!(
        way("mode = 'socks5'\nproxy = '127.0.0.1:1080'").unwrap(),
        Egress::Socks5 { proxy }
    );
    // Parts without a mode choose nothing
    let parts = "proxy = '192.0.2.1:1080'\ni_understand = 'my address is visible'";
    assert_eq!(way(parts).unwrap(), Egress::Unset);
}

#[test]
fn names_need_a_resolver_and_addresses_do_not() {
    let direct = "[egress]\nmode = 'direct'\ni_understand = 'my address is visible'\n";
    let interface = "[egress]\nmode = 'interface'\ninterface = 'tun0'\n";
    for way in [direct, interface] {
        let ok = |rest: &str| parse(&format!("{way}{rest}")).is_ok();
        assert!(!ok(""));
        assert!(ok("dns = '10.0.0.1'"));
        assert!(!ok("[rules]\nauto = false"));
        assert!(!ok("[bootstrap]\nnodes = ['192.0.2.1:1']"));
        assert!(ok(
            "[rules]\nauto = false\n[bootstrap]\nnodes = ['192.0.2.1:1']"
        ));
        assert!(!ok(
            "[rules]\nauto = false\n[bootstrap]\nnodes = ['a.example:1']"
        ));
    }
}

#[test]
fn values_that_are_no_way_out_are_refused() {
    for line in [
        "mode = 'Direct'",
        "mode = ''",
        "mode = 'none'",
        "mode = 1",
        "wireguard = 'tunnel.conf'",
        "wireguard = ''",
        "interface = ''",
        "interface = \"tun\\u0000\"",
        "proxy = '192.0.2.1'",
        "proxy = '192.0.2.1:0'",
        "proxy = 'proxy.example:1080'",
        "proxy = 'plum:pear@192.0.2.1:1080'",
        "proxy = '0.0.0.0:1080'",
        "proxy = '224.0.0.1:1080'",
        "dns = '10.0.0.1:53'",
        "dns = '127.0.0.53'",
        "dns = '0.0.0.0'",
        "dns = '255.255.255.255'",
        "dns = '::1'",
        "forbid = '192.0.2.1'",
        "forbid = ['192.0.2.1/33']",
        "forbid = ['192.0.2.1/+8']",
        "forbid = ['192.0.2.1/']",
        "forbid = ['home']",
        "i_understand = 'My address is visible'",
        "i_understand = true",
    ] {
        bad("egress", line);
    }
    bad("egress", &format!("interface = '{}'", "a".repeat(256)));
    bad("store", "dir = 'plum'");
}

#[cfg(windows)]
#[test]
fn a_path_on_another_machine_is_refused() {
    for path in [
        r"\\host\share\t.conf",
        r"\\?\UNC\host\share\t",
        r"\\.\pipe\t",
        r"\t",
        "C:t",
    ] {
        assert_eq!(local_path(path), None, "{path}");
    }
    assert!(local_path(r"\\?\C:\t.conf").is_some());
}

#[test]
fn origins_are_written_as_a_browser_sends_them() {
    for fine in [
        "http://localhost:8137",
        "http://127.0.0.1:8080",
        "https://a.example",
    ] {
        assert!(origin(fine).is_some(), "{fine}");
    }
    for no in [
        "*",
        "null",
        "a.example",
        "https://",
        "https://a.example/",
        "https://A.example",
        "https://*.example",
        "https://a.example:443",
        "http://a.example:80",
        "http://a.example:08137",
        "http://a.example:0",
        "http://plum@a.example",
        "ftp://a.example",
        "https://a.example https://b.example",
    ] {
        bad("api", &format!("origins = ['{no}']"));
    }
}

#[test]
fn nodes_are_addresses_or_public_names() {
    for no in [
        "a.example",
        "a.example:0",
        "a.example:65536",
        "a.example:+1",
        "localhost:1",
        "192.0.2.256:1",
        "0.0.0.0:1",
        "[::1]:1",
        "a..example:1",
        "-a.example:1",
        "a_b.example:1",
    ] {
        bad("bootstrap", &format!("nodes = ['{no}']"));
    }
    let long = format!("{}.example", "a".repeat(64));
    assert!(!host(&long) && host(&long[1..]));
    assert!(!host(&["a"; 128].join(".")));
    assert_eq!(parse("[bootstrap]\nnodes = []").unwrap().bootstrap, []);
}

#[test]
fn lists_have_an_end() {
    let list = |n| format!("nodes = [{}]", "'192.0.2.1:1',".repeat(n));
    assert!(parse(&format!("[bootstrap]\n{}", list(MAX_LIST))).is_ok());
    bad("bootstrap", &list(MAX_LIST + 1));
}

#[test]
fn a_prefix_covers_what_it_says() {
    let p = |s| Prefix4::parse(s).unwrap();
    let a = |s: &str| s.parse().unwrap();
    assert!(p("198.51.100.9/24").contains(a("198.51.100.200")));
    assert!(!p("198.51.100.9/24").contains(a("198.51.101.9")));
    assert!(p("198.51.100.9").contains(a("198.51.100.9")));
    assert!(!p("198.51.100.9").contains(a("198.51.100.8")));
    assert!(p("0.0.0.0/0").contains(a("198.51.100.9")));
}

/// Each of these puts `SECRET` where it does not belong.
#[test]
fn no_error_repeats_what_the_file_holds() {
    for text in [
        "PrivateKey = 'SECRET'",
        "SECRET = 1",
        "SECRET=",
        "SECRET",
        "[SECRET]",
        "[egress]\nSECRET = 1",
        "[egress]\nPrivateKey = SECRET=",
        "[egress]\nmode = 'SECRET'",
        "[egress]\nwireguard = 'SECRET'",
        "[egress]\nproxy = 'socks5://plum:SECRET@192.0.2.1:1'",
        "[egress]\ni_understand = 'SECRET'",
        "[egress]\nmode = \"SECRET",
        "[egress]\nmode = \"\\SECRET\"",
        "[api]\norigins = ['https://SECRET@a.example']",
        "[api]\nSECRET = 1\nSECRET = 1",
    ] {
        let e = parse(text).expect_err(text);
        assert!(!format!("{e} {e:?}").contains("SECRET"), "{text}: {e}");
    }
    let c = parse("[egress]\nforbid = ['198.51.100.9']").unwrap();
    assert!(!format!("{c:?}").contains("198"));
}

#[test]
fn an_error_says_where_and_what() {
    let said = |text: &str| parse(text).unwrap_err().to_string();
    assert_eq!(
        said("[budget]\nqueries = 500"),
        "sift.toml, line 2: budget.queries must be a number from 1 to 400"
    );
    assert_eq!(
        said("[store]\ndir = \"C:\\plum\""),
        "sift.toml, line 2: not valid TOML. A path with backslashes goes in 'single quotes'"
    );
    assert_eq!(said("[store]\ndir ="), "sift.toml, line 2: not valid TOML");
    assert_eq!(said("[plum]"), "sift.toml, line 1: unknown section");
    assert_eq!(
        said("[api]\nplum = 1"),
        "sift.toml, line 2: unknown key in [api]"
    );
    assert_eq!(
        said("api = 1"),
        "sift.toml, line 1: api must be a section, [api]"
    );
    assert_eq!(
        said("[egress]\nmode = 'socks5'"),
        "sift.toml: egress.proxy is needed in this mode"
    );
}

#[test]
fn hostile_text_ends_in_an_error() {
    let deep = format!("[api]\norigins = {}", "[".repeat(60_000));
    assert!(matches!(why(&deep), Why::NotToml { .. }));
    // Cut anywhere, a good file is an error or a config, never a panic
    let text = "[egress]\nmode = 'direct'\ni_understand = 'my address is visible'\ndns = '10.0.0.1' # plüm\n";
    for end in (0..=text.len()).filter(|i| text.is_char_boundary(*i)) {
        let _ = parse(&text[..end]);
        let _ = parse(&text[end..]);
    }
}

#[test]
fn the_file_is_read_or_said_to_be_unreadable() {
    let dir = crate::files::tests::Dir::new("config");
    let path = dir.0.join("sift.toml");
    assert_eq!(load(&path).unwrap(), Config::default());
    std::fs::write(&path, "[api]\nport = 2000").unwrap();
    assert_eq!(load(&path).unwrap().api.port, 2000);
    std::fs::write(&path, b"\xff\xfe[\0").unwrap();
    assert_eq!(
        load(&path).unwrap_err().to_string(),
        "sift.toml: not UTF-8 text"
    );
    let full = |n: u64| vec![b'#'; n as usize];
    std::fs::write(&path, full(MAX_BYTES)).unwrap();
    assert!(load(&path).is_ok());
    std::fs::write(&path, full(MAX_BYTES + 1)).unwrap();
    assert_eq!(
        load(&path).unwrap_err().to_string(),
        "sift.toml: larger than 64 KiB"
    );
    // A folder of that name: there, and not a file
    let e = load(&dir.0).unwrap_err();
    assert!(
        e.to_string().starts_with("sift.toml: cannot be read ("),
        "{e}"
    );
}
