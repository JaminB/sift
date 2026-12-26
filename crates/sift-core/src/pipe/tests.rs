use super::{frame::Decoder, *};
use sift_wire::id::InfoHash;

const KEY: [u8; 32] = [0x5a; 32];

fn mark() -> Mark {
    Mark::of(&InstallKey::new(KEY), &InfoHash([1; 20]))
}

fn record() -> Record {
    Record {
        hash: InfoHash([1; 20]),
        name: "Glass Harbour".to_owned(),
        size: 7,
    }
}

/// What a stranger could put into a message. **A new case stops this from compiling: say here what it can carry, and
/// give it to the filter first if that is anything from the network.** (SPEC 4.1)
fn holds(m: &ToKeeper) -> &'static str {
    match m {
        ToKeeper::Ready | ToKeeper::Done => "nothing",
        ToKeeper::Record(Record {
            hash: _,
            name: _,
            size: _,
        }) => "a torrent the filter let through",
        ToKeeper::Refused(mark) => {
            let _: &[u8; 32] = mark.bytes();
            "32 keyed bytes"
        }
        ToKeeper::Count(Counter::QueriesSent | Counter::AnswersHeard, _) => "a number",
        ToKeeper::Count(Counter::PeersTried | Counter::InfoDictsFetched, _) => "a number",
        ToKeeper::Event(Event::WayOutReady | Event::WayOutLost) => "one of a list",
    }
}

fn every_kind() -> Vec<ToKeeper> {
    let mut all = vec![
        ToKeeper::Ready,
        ToKeeper::Record(record()),
        ToKeeper::Refused(mark()),
        ToKeeper::Done,
    ];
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
        (vec![0, 0, 0, 0, 7], Bad::Kind),
        // The other direction, and text that was printed into the pipe
        (stop().bytes().to_vec(), Bad::Kind),
        (b"thread 'main' panicked".to_vec(), Bad::Kind),
    ] {
        assert_eq!(first(&bytes), Err(want), "{bytes:?}");
    }
    let over = (MAX_RECORD as u32 + 1).to_le_bytes();
    assert_eq!(first(&[&over[..], &[2]].concat()), Err(Bad::Long));
    let at = (MAX_RECORD as u32).to_le_bytes();
    assert_eq!(first(&[&at[..], &[2]].concat()), Ok(None));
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
        tunnel: Some(Hidden(b"PrivateKey = zzz".to_vec())),
        budget: Budget {
            queries: 1,
            connections: 2,
            metadata_bytes: 3 << 40,
            lookups: 4,
            info_dict_bytes: 5,
        },
    });
    *start.part_mut(Part::Rules) = vec![1; 10];
    // Two pieces and a little
    *start.part_mut(Part::Denied) = (0..2 * PIECE + 5).map(|n| n as u8).collect();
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
    assert_eq!(start().frames().unwrap().count(), 1 + 1 + 3 + 1);
}

/// SPEC 3: it carries the tunnel's private key and `install.key`.
#[test]
fn the_start_message_shows_nothing_of_itself() {
    let text = format!("{:?}", start());
    for secret in ["zzz", "Private", "90", "5a", "[1, 1"] {
        assert!(!text.contains(secret), "{text}");
    }
    let piece = ToCrawler::Piece(Part::Rules, Hidden(vec![90; 9]));
    assert_eq!(format!("{piece:?}"), "Piece(Rules, Hidden)");
}

#[test]
fn a_start_message_out_of_order_or_too_long_is_refused() {
    let settings = || start().frames().unwrap().next().unwrap();
    let piece = || start().frames().unwrap().nth(1).unwrap();
    assert_eq!(gather([empty(GO)]), Err(Bad::Order));
    assert_eq!(gather([piece()]), Err(Bad::Order));
    assert_eq!(gather([settings(), settings()]), Err(Bad::Order));
    assert_eq!(gather([settings(), piece()]), Ok(Heard::More));
    assert_eq!(gather([settings(), stop()]), Ok(Heard::Stop));

    let mut long = Start::default();
    *long.part_mut(Part::Rules) = vec![0; Part::Rules.cap()];
    assert!(long.frames().is_ok());
    long.part_mut(Part::Rules).push(0);
    assert!(long.frames().is_err());

    let mut g = Gather::default();
    g.take(ToCrawler::Settings(Settings::default())).unwrap();
    let mib = || ToCrawler::Piece(Part::Rules, Hidden(vec![0; 1 << 20]));
    for _ in 0..4 {
        assert_eq!(g.take(mib()), Ok(Heard::More));
    }
    assert_eq!(g.take(mib()), Err(Bad::Long));

    let tunnel = |n| {
        Start::new(Settings {
            tunnel: Some(Hidden(vec![0; n])),
            ..Settings::default()
        })
    };
    assert!(tunnel(MAX_TUNNEL).frames().is_ok());
    assert!(tunnel(MAX_TUNNEL + 1).frames().is_err());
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
