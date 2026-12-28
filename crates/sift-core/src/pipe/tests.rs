use super::{frame::Decoder, *};
use crate::testkit;
use sift_wire::id::InfoHash;

const KEY: [u8; 32] = [0x5a; 32];

fn mark() -> Mark {
    Mark::of(&InstallKey::new(KEY), &InfoHash([1; 20]))
}

fn record() -> Record {
    testkit::record("Glass Harbour", 7)
}

const MET: Met = Met {
    nodes: 3,
    peers: 0x1234,
};

fn again(count: usize) -> Vec<(InfoHash, u16)> {
    let hash = |n: usize| InfoHash([n as u8; 20]);
    (0..count).map(|n| (hash(n), n as u16 + 1)).collect()
}

/// What a stranger could put into a message. **A new case stops this from compiling: say here what it can carry, and
/// give it to the filter first if that is anything from the network.** (SPEC 4.1)
fn holds(m: &ToKeeper) -> &'static str {
    match m {
        ToKeeper::Ready | ToKeeper::Done | ToKeeper::NoSandbox => "nothing",
        // `Record::write` names its fields one by one and stops compiling there
        ToKeeper::Record(_, Met { nodes, peers }) => {
            let _: [&u16; 2] = [nodes, peers];
            "a torrent the filter let through, and two numbers"
        }
        ToKeeper::Refused(mark) => {
            let _: &[u8; 32] = mark.bytes();
            "32 keyed bytes"
        }
        ToKeeper::Count(Counter::QueriesSent | Counter::AnswersHeard, _) => "a number",
        ToKeeper::Count(Counter::PeersTried | Counter::SamplesHeard, _) => "a number",
        ToKeeper::Event(Event::WayOutReady | Event::WayOutLost) => "one of a list",
        ToKeeper::Event(Event::NoLandlock | Event::AddressForbidden) => "one of a list",
        ToKeeper::Event(Event::ProxyUnreachable | Event::ProxySilent) => "one of a list",
        ToKeeper::Event(Event::ProxyClosed | Event::ProxyLogin) => "one of a list",
        ToKeeper::Event(Event::ProxyNoDatagrams | Event::ProxyRefused | Event::ProxyRelay) => {
            "one of a list"
        }
        ToKeeper::Event(Event::ProxyNonsense) => "one of a list",
        // Any bytes at all. No torrent is told of in them: the keeper takes them only when it asked for a file, and a file
        // without a good signature goes nowhere
        ToKeeper::Piece(_) => "a file that is still to be checked",
        ToKeeper::Fetched(_) => "one of a list",
        // Of torrents that are stored, so the filter let them through, but for the few that the crawler takes for one of
        // these. The keeper keeps nothing of a hash it does not know
        ToKeeper::Again(Again(met)) => {
            let _: &[(InfoHash, u16)] = met;
            "hashes of stored torrents, each with a number"
        }
        // Addresses of nodes and keyed places. No torrent has a place in the format, and the keeper takes only what is
        // sealed with the key
        ToKeeper::Nodes(_) => "a file of nodes that is still to be checked",
        ToKeeper::NodesWhole => "nothing",
        // Rounded, and of all hashes together
        ToKeeper::Figures(_) => "numbers in fixed steps",
        ToKeeper::Shape(_) => "a day and counts of nodes, in fives",
        ToKeeper::Kinds(_) => "three shares in percent",
    }
}

fn every_kind() -> Vec<ToKeeper> {
    let mut all = vec![
        ToKeeper::Ready,
        ToKeeper::Record(record(), MET),
        ToKeeper::Refused(mark()),
        ToKeeper::Again(Again::new(again(1)).unwrap()),
        ToKeeper::Again(Again::new(again(Again::MOST)).unwrap()),
        ToKeeper::Nodes(NodesPart(vec![7; PIECE])),
        ToKeeper::NodesWhole,
        ToKeeper::Figures(shape::tests::figures()),
        ToKeeper::Shape(shape::tests::day(20_000)),
        ToKeeper::Kinds(Kinds::read([20, 30, 50]).unwrap()),
        ToKeeper::Done,
        ToKeeper::NoSandbox,
        ToKeeper::Piece(Unchecked::new(vec![7; PIECE])),
    ];
    all.extend(Fetched::ALL.iter().map(|f| ToKeeper::Fetched(*f)));
    all.extend(Counter::ALL.iter().map(|c| ToKeeper::Count(*c, u32::MAX)));
    all.extend(Event::ALL.iter().map(|e| ToKeeper::Event(*e)));
    all
}

/// The types of an event, a counter and a mark, held to what cannot point to text. `Vec` and `String` are not `Copy`, and a
/// `&str` is longer than a byte (checked beside the types).
#[test]
fn what_is_no_record_can_hold_no_text() {
    fn plain<T: Copy + 'static>() {}
    plain::<Event>();
    plain::<Counter>();
    plain::<Mark>();
    plain::<Fetched>();
    plain::<Figures>();
    plain::<Kinds>();
}

#[test]
fn every_message_comes_back_as_it_was() {
    let mut d = Decoder::<ToKeeper>::default();
    for m in every_kind() {
        d.feed(m.frame().unwrap().bytes());
        assert_eq!(d.next(), Ok(Some(m.clone())), "{}", holds(&m));
        assert_eq!(d.next(), Ok(None));
    }
}

/// The bytes themselves, so that a new field in a refusal, a count or an event cannot slip in unseen.
#[test]
fn the_bytes_are_these() {
    let bytes = |m: ToKeeper| m.frame().unwrap().bytes().to_vec();
    assert_eq!(bytes(ToKeeper::Ready), [0, 0, 0, 0, 1]);
    assert_eq!(
        bytes(ToKeeper::Refused(mark())),
        [&[32, 0, 0, 0, 3][..], mark().bytes()].concat()
    );
    assert_eq!(
        bytes(ToKeeper::Count(Counter::PeersTried, 258)),
        [5, 0, 0, 0, 4, 3, 2, 1, 0, 0]
    );
    assert_eq!(
        bytes(ToKeeper::Event(Event::WayOutLost)),
        [1, 0, 0, 0, 5, 2]
    );
    assert_eq!(bytes(ToKeeper::Done), [0, 0, 0, 0, 6]);
    assert_eq!(bytes(ToKeeper::NoSandbox), [0, 0, 0, 0, 7]);
}

fn first(bytes: &[u8]) -> Result<Option<ToKeeper>, Bad> {
    let mut d = Decoder::default();
    d.feed(bytes);
    d.next()
}

#[test]
fn what_no_crawler_of_ours_would_send_is_refused() {
    for (bytes, want) in [
        (vec![1, 0, 0, 0, 1], Bad::Long),
        (vec![33, 0, 0, 0, 3], Bad::Long),
        (vec![2, 0, 0, 0, 5], Bad::Long),
        ([&[31, 0, 0, 0, 3][..], &[0; 31]].concat(), Bad::Body),
        (vec![1, 0, 0, 0, 5, 0], Bad::Body),
        (vec![1, 0, 0, 0, 5, 99], Bad::Body),
        (vec![5, 0, 0, 0, 4, 99, 0, 0, 0, 0], Bad::Body),
        (vec![1, 0, 0, 0, 9, 0], Bad::Body),
        (vec![2, 0, 0, 0, 9], Bad::Long),
        (vec![1, 0, 16, 0, 8], Bad::Long),
        (vec![0, 0, 0, 0, 13], Bad::Body),
        (vec![0, 0, 0, 0, 16], Bad::Kind),
        // The other direction, and text that was printed into the pipe
        (stop().bytes().to_vec(), Bad::Kind),
        (b"thread 'main' panicked".to_vec(), Bad::Kind),
    ] {
        assert_eq!(first(&bytes), Err(want), "{bytes:?}");
    }
    // With the two numbers of what was seen of it
    let most = MAX_RECORD as u32 + 4;
    let over = (most + 1).to_le_bytes();
    assert_eq!(first(&[&over[..], &[2]].concat()), Err(Bad::Long));
    let at = most.to_le_bytes();
    assert_eq!(first(&[&at[..], &[2]].concat()), Ok(None));
}

/// Each number of the plates is one that Sift's own crawler can say, or the crawler is ended.
#[test]
fn counts_that_cannot_be_are_refused() {
    let whole = |m: ToKeeper| m.frame().unwrap().bytes().to_vec();
    let kinds = |shares: [u8; 3]| first(&[&[3, 0, 0, 0, 15][..], &shares].concat());
    assert!(kinds([0, 0, 100]).is_ok() && kinds([30, 35, 35]).is_ok());
    assert_eq!(kinds([5, 0, 100]), Err(Bad::Body));
    assert_eq!(kinds([255, 255, 255]), Err(Bad::Body));
    assert_eq!(kinds([33, 0, 0]), Err(Bad::Body));
    // One cell less, and one more
    let day = whole(ToKeeper::Shape(shape::tests::day(20_000)));
    assert_eq!(day.len(), 5 + 4 + shape::BYTES);
    let len = |bytes: &[u8]| (bytes.len() as u32 - 5).to_le_bytes();
    let mut short = day[..day.len() - 2].to_vec();
    let head = len(&short);
    short[..4].copy_from_slice(&head);
    assert_eq!(first(&short), Err(Bad::Body));
    let mut long = [&day[..], &[0; 2]].concat();
    let head = len(&long);
    long[..4].copy_from_slice(&head);
    assert_eq!(first(&long), Err(Bad::Long));
}

/// Any bytes at all give messages or an error, never a panic, and never the bytes in the error.
#[test]
fn noise_is_survived() {
    let mut n = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..20_000 {
        let noise: Vec<u8> = (0..24)
            .map(|i| {
                n ^= n << 13;
                n ^= n >> 7;
                n ^= n << 17;
                // Small numbers first, so that some get past the header
                if i < 5 {
                    (n % 7) as u8 >> (i & 3)
                } else {
                    n as u8
                }
            })
            .collect();
        let mut k = Decoder::<ToKeeper>::default();
        k.feed(&noise);
        while let Ok(Some(_)) = k.next() {}
        let mut c = Decoder::<ToCrawler>::default();
        c.feed(&noise);
        while let Ok(Some(_)) = c.next() {}
    }
}

fn start() -> Start {
    let mut start = Start::new(Settings {
        install_key: Some(InstallKey::new(KEY)),
        tunnel: Some(b"PrivateKey = zzz".to_vec().into()),
        direct: None,
        proxy: None,
        dns: Resolver::new([192, 168, 1, 1].into()),
        forbid: ["192.0.2.7", "198.51.100.0/24", "0.0.0.0/0"]
            .map(|p| Prefix4::parse(p).unwrap())
            .into(),
        budget: Budget {
            queries: 1,
            connections: 2,
            metadata_bytes: 3 << 40,
            lookups: 4,
            info_dict_bytes: 5,
        },
        bootstrap: vec![
            Bootstrap::Named(Name::new("a.example").unwrap(), 6881),
            Bootstrap::At("192.0.2.9:7000".parse().unwrap()),
        ],
    });
    start.set_rules(vec![1; 10].into());
    start.set(Part::Nodes, Wiped::default());
    // Two pieces and a little
    let long: Vec<_> = (0..2 * PIECE + 5).map(|n| n as u8).collect();
    start.set(Part::Denied, long.into());
    start
}

fn gather(frames: impl IntoIterator<Item = Frame>) -> Result<Heard, Bad> {
    let mut d = Decoder::<ToCrawler>::default();
    let mut g = Gather::default();
    let mut last = Heard::More;
    for f in frames {
        d.feed(f.bytes());
        while let Some(m) = d.next()? {
            last = g.take(m)?;
        }
    }
    Ok(last)
}

#[test]
fn the_start_message_comes_back_as_it_was() {
    for start in [start(), Start::default()] {
        let frames = start.frames().unwrap();
        assert_eq!(gather(frames), Ok(Heard::Start(start)));
    }
    assert_eq!(start().frames().unwrap().count(), 1 + 2 + 1 + 4 + 1);
}

/// SPEC 4.9: a do-not-fetch set that is missing means "fetch nothing", an empty one means "nothing is denied yet".
#[test]
fn a_missing_part_is_not_an_empty_one() {
    let Ok(Heard::Start(back)) = gather(start().frames().unwrap()) else {
        panic!("no start");
    };
    assert_eq!(back.part(Part::Nodes), Some(&[][..]));
    assert_eq!(back.part(Part::Stored), None);
    assert_ne!(start(), Start::new(start().settings));
}

/// SPEC 3: it carries the tunnel's private key and `install.key`.
#[test]
fn the_start_message_shows_nothing_of_itself() {
    let text = format!("{:?}", start());
    for secret in ["zzz", "Private", "90", "5a", "[1, 1"] {
        assert!(!text.contains(secret), "{text}");
    }
    let piece = ToCrawler::Piece(vec![90; 9].into());
    assert_eq!(format!("{piece:?}"), "Piece(9 bytes)");
}

#[test]
fn a_start_message_out_of_order_or_too_long_is_refused() {
    let settings = || start().frames().unwrap().next().unwrap();
    let head = || start().frames().unwrap().nth(1).unwrap();
    let piece = || start().frames().unwrap().nth(2).unwrap();
    for (frames, want) in [
        (vec![empty(GO)], Err(Bad::Order)),
        (vec![head()], Err(Bad::Order)),
        (vec![settings(), settings()], Err(Bad::Order)),
        (vec![settings(), piece()], Err(Bad::Order)),
        // Not whole: "go" and the next part come too early
        (vec![settings(), head(), empty(GO)], Err(Bad::Order)),
        (vec![settings(), head(), head()], Err(Bad::Order)),
        (vec![settings(), head(), piece(), head()], Err(Bad::Order)),
        (vec![settings(), head(), piece(), piece()], Err(Bad::Long)),
        (vec![settings(), head(), piece()], Ok(Heard::More)),
        (vec![settings(), head(), stop()], Ok(Heard::Stop)),
    ] {
        let sent = format!("{frames:?}");
        assert_eq!(gather(frames), want, "{sent}");
    }

    let mut long = Start::default();
    long.set_rules(vec![0; Part::Rules.cap()].into());
    assert!(long.frames().is_ok());
    long.set_rules(vec![0; Part::Rules.cap() + 1].into());
    assert!(long.frames().is_err());

    let part = |len| {
        let mut g = Gather::default();
        g.take(ToCrawler::Settings(Settings::default())).unwrap();
        g.take(ToCrawler::Part(Part::Rules, len))
    };
    assert_eq!(part(4 << 20), Ok(Heard::More));
    assert_eq!(part((4 << 20) + 1), Err(Bad::Long));

    let tunnel = |n| {
        Start::new(Settings {
            tunnel: Some(vec![0; n].into()),
            ..Settings::default()
        })
    };
    assert!(tunnel(MAX_TUNNEL).frames().is_ok());
    assert!(tunnel(MAX_TUNNEL + 1).frames().is_err());
}

/// The settings as they come out at the other end, if they do. `spoil` changes the bytes on the way.
fn over_the_pipe(settings: Settings, spoil: impl Fn(&mut Vec<u8>)) -> Option<Settings> {
    let start = Start::new(settings);
    let mut frames = start.frames().ok()?;
    let mut bytes = frames.next()?.bytes().to_vec();
    spoil(&mut bytes);
    let mut d = Decoder::<ToCrawler>::default();
    d.feed(&bytes);
    match d.next() {
        Ok(Some(ToCrawler::Settings(s))) => Some(s),
        _ => None,
    }
}

#[test]
fn direct_comes_through_with_the_owners_words_only() {
    let direct = || Settings {
        direct: Understood::read(Understood::WORDS),
        ..Settings::default()
    };
    assert_eq!(over_the_pipe(direct(), |_| {}), Some(direct()));
    let none = over_the_pipe(Settings::default(), |_| {}).unwrap();
    assert_eq!(none.direct, None);
    let spoil = |bytes: &mut Vec<u8>| {
        let words = Understood::WORDS.as_bytes();
        let at = bytes.windows(words.len()).position(|w| w == words);
        bytes[at.unwrap()] = b'M';
    };
    assert_eq!(over_the_pipe(direct(), spoil), None);
    // A tunnel is there to hide the address
    let both = Settings {
        tunnel: Some(b"zzz".to_vec().into()),
        ..direct()
    };
    assert_eq!(over_the_pipe(both, |_| {}), None);
}

/// The crawler looks again: one on this machine would ask onward by its own way.
#[test]
fn a_name_server_on_this_machine_does_not_come_through() {
    let server = [192, 168, 1, 1];
    let settings = || Settings {
        dns: Resolver::new(server.into()),
        ..Settings::default()
    };
    let change = |ip: [u8; 4]| {
        over_the_pipe(settings(), |bytes| {
            let at = bytes.windows(4).position(|w| w == server).unwrap();
            assert_eq!(bytes[at - 1], 1);
            bytes[at..at + 4].copy_from_slice(&ip);
        })
    };
    assert_eq!(change(server), Some(settings()));
    let other = change([9, 9, 9, 9]).unwrap().dns.unwrap();
    assert_eq!(other.addr().to_string(), "9.9.9.9:53");
    assert_eq!(change([127, 0, 0, 53]), None);
    let neither = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(4).position(|w| w == server).unwrap();
        bytes[at - 1] = 2;
    };
    assert_eq!(over_the_pipe(settings(), neither), None);
}

#[test]
fn a_proxy_comes_through_with_its_login_and_alone() {
    let at = Proxy::new("192.0.2.1:1080".parse().unwrap()).unwrap();
    let proxy = |login: Option<&str>| Settings {
        proxy: Some(ProxyWay {
            at,
            login: login.map(|l| Login::read(l.as_bytes()).unwrap()),
        }),
        ..Settings::default()
    };
    let longest = format!("{0}\n{0}", "z".repeat(255));
    for login in [None, Some("plum\npear"), Some(&longest)] {
        assert_eq!(over_the_pipe(proxy(login), |_| {}), Some(proxy(login)));
    }
    let shown = format!("{:?}", proxy(Some("plum\npear")));
    assert!(!shown.contains("plum") && !shown.contains("192"), "{shown}");
    let spoiled = |find: &'static [u8], n: usize, byte: u8| {
        over_the_pipe(proxy(Some("plum\npear")), move |bytes| {
            let at = bytes.windows(find.len()).position(|w| w == find);
            bytes[at.unwrap() + n] = byte;
        })
    };
    // No proxy, a port that is none, a login that is none
    assert_eq!(spoiled(&[192, 0, 2, 1], 0, 0), None);
    assert_eq!(
        spoiled(&[192, 0, 2, 1], 4, 0)
            .unwrap()
            .proxy
            .unwrap()
            .at
            .addr()
            .port(),
        1080 % 256
    );
    assert_eq!(spoiled(b"\x04plum", 0, 5), None);
    assert_eq!(spoiled(b"plum", 0, b'\n'), None);
    for other in [
        Settings {
            tunnel: Some(b"zzz".to_vec().into()),
            ..proxy(None)
        },
        Settings {
            direct: Understood::read(Understood::WORDS),
            ..proxy(None)
        },
    ] {
        assert_eq!(over_the_pipe(other, |_| {}), None);
    }
}

/// With the longest of everything beside the tunnel config, the message is within its cap.
#[test]
fn the_longest_settings_fit() {
    let line = "z".repeat(255);
    let settings = Settings {
        install_key: Some(InstallKey::new([1; 32])),
        proxy: Some(ProxyWay {
            at: Proxy::new("192.0.2.1:1080".parse().unwrap()).unwrap(),
            login: Some(Login::read(format!("{line}\n{line}").as_bytes()).unwrap()),
        }),
        forbid: vec![Prefix4::parse("192.0.2.7").unwrap(); MAX_FORBID],
        ..Settings::default()
    };
    let bytes = |settings| {
        let frame = Start::new(settings).frames().unwrap().next().unwrap();
        frame.bytes().len()
    };
    assert!(bytes(settings) < 1000);
    // And the longest list of names
    let label = "z".repeat(63);
    let name = Name::new(&format!("{label}.{label}.{label}.{}", "z".repeat(61))).unwrap();
    let list = Settings {
        tunnel: Some(vec![0; MAX_TUNNEL].into()),
        bootstrap: vec![Bootstrap::Named(name, 1); MAX_BOOTSTRAP],
        ..Settings::default()
    };
    assert!(bytes(list) > MAX_TUNNEL + MAX_BOOTSTRAP * 253);
}

#[test]
fn the_bootstrap_list_has_a_limit_and_real_names() {
    let list = |n| Settings {
        bootstrap: vec![Bootstrap::Named(Name::new("a.example").unwrap(), 1); n],
        ..Settings::default()
    };
    let whole = over_the_pipe(list(MAX_BOOTSTRAP), |_| {});
    assert_eq!(whole, Some(list(MAX_BOOTSTRAP)));
    assert!(Start::new(list(MAX_BOOTSTRAP + 1)).frames().is_err());
    let one = b"\x09\0\0\0a.example\0\x01";
    let more = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(one.len()).position(|w| w == one).unwrap();
        bytes[at - 1] += 1;
        bytes.splice(at..at, *one);
        let length = u32::from_le_bytes(bytes[..4].try_into().unwrap()) + one.len() as u32;
        bytes[..4].copy_from_slice(&length.to_le_bytes());
    };
    assert_eq!(over_the_pipe(list(1), more), Some(list(2)));
    assert_eq!(over_the_pipe(list(MAX_BOOTSTRAP), more), None);
    let no_name = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(one.len()).position(|w| w == one).unwrap();
        bytes[at + 5] = b' ';
    };
    assert_eq!(over_the_pipe(list(1), no_name), None);
}

#[test]
fn stored_torrents_that_were_met_again_come_in_small_lots() {
    assert_eq!(Again::new(vec![]), None);
    assert!(Again::new(again(Again::MOST)).is_some());
    assert_eq!(Again::new(again(Again::MOST + 1)), None);
    assert_eq!(Again::new(vec![(InfoHash([1; 20]), 0)]), None);
    let lot = Again::new(again(2)).unwrap();
    assert_eq!(lot.iter().collect::<Vec<_>>(), again(2));
    assert_eq!(format!("{lot:?}"), "2 met again");
    let read = |change: &dyn Fn(&mut Vec<u8>)| {
        let frame = ToKeeper::Again(Again::new(again(2)).unwrap()).frame();
        let mut bytes = frame.unwrap().bytes().to_vec();
        change(&mut bytes);
        let mut d = Decoder::<ToKeeper>::default();
        d.feed(&bytes);
        d.next()
    };
    assert!(read(&|_| {}).is_ok());
    // Met no time, half a hash, and nothing at all
    let shorter = |by: u8| {
        move |b: &mut Vec<u8>| {
            b[0] -= by;
            b.truncate(b.len() - usize::from(by));
        }
    };
    assert_eq!(read(&|b| b[25] = 0), Err(Bad::Body));
    assert_eq!(read(&shorter(1)), Err(Bad::Body));
    assert_eq!(read(&shorter(44)), Err(Bad::Body));
}

#[test]
fn a_node_cache_goes_over_in_pieces() {
    let cache: Vec<_> = (0..2 * PIECE + 5).map(|n| n as u8).collect();
    let (mut d, mut got, mut whole) = (Decoder::<ToKeeper>::default(), Vec::new(), 0);
    for frame in nodes_frames(&cache) {
        d.feed(frame.bytes());
        match d.next() {
            Ok(Some(ToKeeper::Nodes(part))) => {
                assert_eq!(format!("{part:?}"), format!("{} bytes", part.bytes().len()));
                got.extend_from_slice(part.bytes());
            }
            Ok(Some(ToKeeper::NodesWhole)) => whole += 1,
            other => panic!("{other:?}"),
        }
    }
    assert!(got == cache && whole == 1);
    let long = ToKeeper::Nodes(NodesPart(vec![0; PIECE + 1])).frame();
    assert_eq!(long, Err(TooLong));
}

#[test]
fn the_forbidden_addresses_have_a_limit_and_real_lengths() {
    let forbid = |n| Settings {
        forbid: vec![Prefix4::parse("192.0.2.7").unwrap(); n],
        ..Settings::default()
    };
    assert_eq!(
        over_the_pipe(forbid(MAX_FORBID), |_| {}),
        Some(forbid(MAX_FORBID))
    );
    assert!(Start::new(forbid(MAX_FORBID + 1)).frames().is_err());
    // One more than a keeper would write, and nothing else wrong with it
    let one = [192, 0, 2, 7, 32];
    let more = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(5).position(|w| w == one).unwrap();
        bytes[at - 1] += 1;
        bytes.splice(at..at, one);
        let length = u32::from_le_bytes(bytes[..4].try_into().unwrap()) + 5;
        bytes[..4].copy_from_slice(&length.to_le_bytes());
    };
    assert_eq!(over_the_pipe(forbid(1), more), Some(forbid(2)));
    assert_eq!(over_the_pipe(forbid(MAX_FORBID), more), None);
    let long = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(5).position(|w| w == one).unwrap();
        bytes[at + 4] = 33;
    };
    assert_eq!(over_the_pipe(forbid(1), long), None);
}

#[test]
fn a_crawler_of_another_version_does_not_start() {
    let frame = Start::default().frames().unwrap().next().unwrap();
    let mut bytes = frame.bytes().to_vec();
    // After the header and the length of the version
    bytes[9] ^= 1;
    let mut d = Decoder::<ToCrawler>::default();
    d.feed(&bytes);
    assert_eq!(d.next(), Err(Bad::Body));
}

/// A rule set goes in by a way of its own, which only what was checked takes.
#[test]
#[should_panic = "a rule set has a way of its own"]
fn a_rule_set_is_no_part_like_the_others() {
    Start::default().set(Part::Rules, Wiped::default());
}

#[test]
fn a_file_is_asked_for_after_the_start_and_by_its_place_in_a_list() {
    let days = [None, Day::new(20_814), Day::new(0), Some(Day::LAST)];
    for day in days {
        let start = Start::default();
        let frames = start.frames().unwrap().chain([fetch(Wanted::Rules, day)]);
        assert_eq!(gather(frames), Ok(Heard::Fetch(Wanted::Rules, day)));
    }
    let early = gather([fetch(Wanted::Rules, None)]);
    assert_eq!(early, Err(Bad::Order));
    let settings = Start::default().frames().unwrap().next().unwrap();
    let early = gather([settings, fetch(Wanted::Rules, None)]);
    assert_eq!(early, Err(Bad::Order));

    let read = |bytes: &[u8]| {
        let mut d = Decoder::<ToCrawler>::default();
        d.feed(bytes);
        d.next()
    };
    for bytes in [
        &[2, 0, 0, 0, FETCH, 0, 0][..],
        &[2, 0, 0, 0, FETCH, 2, 0],
        &[2, 0, 0, 0, FETCH, 1, 2],
        &[2, 0, 0, 0, FETCH, 1, 1],
        // A day that no calendar here has
        &[6, 0, 0, 0, FETCH, 1, 1, 255, 255, 255, 255],
    ] {
        assert_eq!(read(bytes), Err(Bad::Body), "{bytes:?}");
    }
}

#[test]
fn a_file_goes_over_in_pieces_and_shows_nothing_of_itself() {
    for length in [0, 1, PIECE, PIECE + 1, Wanted::Rules.cap()] {
        let file: Vec<_> = (0..length).map(|n| (n % 251) as u8).collect();
        let file = Unchecked::new(file);
        let mut d = Decoder::<ToKeeper>::default();
        let mut back = Unchecked::default();
        let mut whole = false;
        for frame in file.frames() {
            d.feed(frame.bytes());
            match d.next().unwrap().unwrap() {
                ToKeeper::Piece(piece) => back.push(&piece),
                end => whole = end == ToKeeper::Fetched(Fetched::Whole),
            }
        }
        assert!(whole && back == file);
        assert_eq!(format!("{back:?}"), format!("{length} bytes"));
        assert_eq!(back.is_empty(), length == 0);
        assert!(back.to_be_checked() == file.to_be_checked());
    }
    let long = ToKeeper::Piece(Unchecked::new(vec![0; PIECE + 1]));
    assert!(long.frame().is_err());
}

#[test]
fn packets_may_leave_for_five_seconds_at_most() {
    let read = |body: &[u8]| {
        let mut d = Decoder::<ToCrawler>::default();
        d.feed(&[&(body.len() as u32).to_le_bytes()[..], &[0x86], body].concat());
        d.next()
    };
    for (left, sent) in [(0, 0), (1, 1), (5000, 5000), (5001, 5000), (90_000, 5000)] {
        let frame = may_leave(Duration::from_millis(left));
        let sent = Duration::from_millis(sent);
        assert_eq!(
            read(&frame.bytes()[5..]),
            Ok(Some(ToCrawler::MayLeave(sent)))
        );
        let heard = Gather::default().take(ToCrawler::MayLeave(sent));
        assert_eq!(heard, Ok(Heard::MayLeave(sent)));
    }
    let longer = 5001u32.to_le_bytes();
    for bad in [&[][..], &[1], &[1, 0, 0], &longer] {
        assert!(read(bad).is_err());
    }
}
