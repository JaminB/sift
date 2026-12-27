//! What the keeper sends the crawler: read alike however it is cut up, and a start message that came whole is the same
//! after it was sent once more. Each message is a kind, two bytes of length and a body; the length is put in front.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::pipe::{
    Gather, Heard, MAX_FORBID, Part, Start, ToCrawler,
    frame::{Bad, Decoder},
};
use sift_fuzz::Input;

/// Everything heard, up to the first error.
fn hear(bytes: &[u8], step: usize) -> (Vec<Heard>, Option<Bad>) {
    let (mut decoder, mut gather) = (Decoder::<ToCrawler>::default(), Gather::default());
    let mut all = Vec::new();
    for piece in bytes.chunks(step) {
        decoder.feed(piece);
        loop {
            match decoder
                .next()
                .and_then(|m| m.map(|m| gather.take(m)).transpose())
            {
                Ok(None) => break,
                Ok(Some(heard)) => all.push(heard),
                Err(bad) => return (all, Some(bad)),
            }
        }
    }
    (all, None)
}

/// The parts of the first start message in these, put together without Sift's own code: it is only asked for one that is
/// right.
fn parts(messages: &[(u8, &[u8])]) -> Vec<Option<Vec<u8>>> {
    let mut parts = vec![None; Part::ALL.len()];
    let mut last = 0;
    for (kind, body) in messages {
        match kind {
            0x82 => {
                last = usize::from(body[0]);
                assert!(parts[last].is_none(), "a part twice");
                parts[last] = Some(Vec::new());
            }
            0x85 => parts[last].as_mut().expect("a part").extend(*body),
            0x83 => break,
            _ => {}
        }
    }
    parts
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let Some(step) = input.byte() else {
        return;
    };
    let (mut bytes, mut messages) = (Vec::new(), Vec::new());
    // Behind the head come the length of the version and the version: a crawler of another one stops there
    let settings = Start::default().frames().unwrap().next().unwrap();
    let version = &settings.bytes()[5..];
    let version = &version[..4 + usize::from(version[0])];
    while let (Some(kind), Some(len)) = (input.byte(), input.number()) {
        let body = input.take(len.into());
        messages.push((kind, body));
        let version = if kind == 0x81 { version } else { &[] };
        bytes.extend((version.len() as u32 + body.len() as u32).to_le_bytes());
        bytes.push(kind);
        bytes.extend(version);
        bytes.extend(body);
    }
    if bytes.is_empty() {
        return;
    }
    let whole = hear(&bytes, bytes.len());
    // Without printing any of it
    assert!(
        whole == hear(&bytes, usize::from(step) + 1),
        "another reading"
    );
    let mut first = true;
    for heard in whole.0 {
        if let Heard::Start(start) = heard {
            if std::mem::take(&mut first) {
                let there = Part::ALL.iter().map(|p| start.part(*p).map(<[u8]>::to_vec));
                assert!(there.eq(parts(&messages)), "other parts");
            }
            let settings = &start.settings;
            let ways = [
                settings.tunnel.is_some(),
                settings.direct.is_some(),
                settings.proxy.is_some(),
            ];
            assert!(ways.iter().filter(|w| **w).count() <= 1);
            assert!(settings.forbid.len() <= MAX_FORBID);
            if let Some(server) = settings.dns.map(|d| d.addr()) {
                assert!((1..224).contains(&server.ip().octets()[0]) && server.port() == 53);
                assert!(!server.ip().is_loopback(), "a name server on this machine");
            }
            let again: Vec<_> = start.frames().unwrap().collect();
            let again: Vec<_> = again.iter().flat_map(|f| f.bytes()).copied().collect();
            let (mut all, bad) = hear(&again, again.len());
            assert!(bad.is_none() && all.pop() == Some(Heard::Start(start)));
        }
    }
});
