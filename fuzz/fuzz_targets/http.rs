//! What a web server answers (SPEC 6.7). The first byte says which: an answer as it is read piece by piece, a place it sends
//! Sift to, or the path of a request.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::Input;
use sift_wire::{
    dns::Name,
    http::{Answer, Bad, Day, HTTPS, MAX_HEAD, MAX_TARGET, Step, Target, get, location},
};

type Read = Result<(Step, Vec<u8>), Bad>;

/// To its end, and the host closes then. `cuts` says how long the pieces are.
fn read(said: &[u8], most: u64, day: bool, cuts: &[u8]) -> Read {
    let (mut answer, mut file) = (Answer::new(most, day), Vec::new());
    let mut rest = said;
    let mut cuts = cuts.iter().cycle();
    while !rest.is_empty() {
        let n = cuts.next().map_or(rest.len(), |n| usize::from(*n) + 1);
        let (piece, more) = rest.split_at(n.min(rest.len()));
        rest = more;
        let step = answer.read(piece, &mut file)?;
        assert!(file.len() as u64 <= most);
        if step != Step::More {
            return Ok((step, file));
        }
    }
    answer.end().map(|()| (Step::Whole, file))
}

fn answer(mut input: Input) {
    let (Some(how), Some(most)) = (input.byte(), input.number()) else {
        return;
    };
    let cuts = input.take(usize::from(how >> 4));
    let (said, day) = (input.0, how & 1 == 1);
    let at_once = read(said, most.into(), day, &[]);
    // How it was cut on the way changes nothing
    assert!(read(said, most.into(), day, cuts) == at_once);
    assert!(read(said, most.into(), day, &[0]) == at_once);
    match at_once {
        Ok((Step::Whole, file)) => assert!(file.len() <= said.len()),
        Ok((Step::NotNewer, file)) => assert!(day && file.is_empty()),
        Ok((Step::Moved(to), file)) => {
            assert!(file.is_empty() && to.len() <= MAX_HEAD);
            assert!(!to.contains(&b'\n') && !to.contains(&b'\r'));
            place(&to);
        }
        Ok((Step::More, _)) => panic!("an end that is none"),
        Err(Bad::TooLarge | Bad::LongHead | Bad::Nonsense | Bad::Refused | Bad::Cut) => {}
    }
}

/// Only another `https` address, or a path. Written into a request it stays within its line.
fn place(text: &[u8]) {
    let Some((host, target)) = location(text) else {
        return;
    };
    let secure = text.len() >= 8 && text[..8].eq_ignore_ascii_case(b"https://");
    assert_eq!(host.is_some(), secure);
    assert!(secure || text.starts_with(b"/") && !text.starts_with(b"//"));
    request(&target, host);
}

fn request(target: &Target, host: Option<(Name, u16)>) {
    let text = target.text();
    assert!(text.starts_with('/') && text.len() <= MAX_TARGET);
    assert!(text.bytes().all(|b| b.is_ascii_graphic() && b != b'#'));
    let (name, port) = host.unwrap_or_else(|| (Name::new("moss.example").expect("a name"), HTTPS));
    let said = get(&name, port, target, Day::new(20_000));
    let said = str::from_utf8(&said).expect("text");
    // Whatever stood in it, these are the lines, and the first ends where it should
    assert_eq!(said.matches("\r\n").count(), 7);
    assert_eq!(said.matches('\n').count(), 7);
    assert!(said.starts_with(&format!("GET {text} HTTP/1.1\r\nHost: ")));
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    match input.byte().map(|b| b % 3) {
        Some(0) => answer(input),
        Some(1) => place(input.0),
        Some(_) => {
            if let Some(target) = str::from_utf8(input.0).ok().and_then(Target::new) {
                request(&target, None);
            }
        }
        None => {}
    }
});
