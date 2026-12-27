//! What anyone on the way can hand the tunnel's socket: made up, changed, cut, sent twice or in another order. Only what
//! the other end sealed, unchanged and for the first time, gets in, and nothing but messages of WireGuard's leaves.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::{
    Input,
    far::{Far, OWN, config, datagram, timed},
    holds,
};
use sift_net::{
    gate::State,
    wireguard::testkit::{Bench, PORT},
};
use std::{net::SocketAddrV4, time::Duration};
use tokio::time::{Instant, advance};

/// What came from the other end, and whether Sift had it.
struct Sealed {
    datagram: Vec<u8>,
    number: u16,
    heard: bool,
    /// Which session of the run it belongs to.
    session: usize,
}

struct Run {
    bench: Bench,
    far: Far,
    /// The answer to the last handshake.
    answer: Option<Vec<u8>>,
    sealed: Vec<Sealed>,
    /// How many sessions there were, and when the last one began.
    sessions: (usize, Instant),
    from: SocketAddrV4,
}

impl Run {
    /// Everything that left is a message a WireGuard has, of its length.
    fn left(&mut self) {
        let left = self.bench.left();
        for m in &left {
            let fits = match m[..4] {
                [1, 0, 0, 0] => m.len() == 148,
                [4, 0, 0, 0] => m.len() == 32,
                _ => false,
            };
            assert!(fits, "something else left");
        }
        if let Some(answer) = self.far.hear(&left).0.pop() {
            self.answer = Some(answer);
        }
    }

    /// Hands over what is not, or no longer, of the other end.
    fn stranger(&mut self, datagram: &[u8]) {
        let before = self.bench.state();
        self.bench.deliver(datagram);
        assert_eq!(self.bench.state(), before);
        assert!(self.bench.recv().is_none(), "a stranger got in");
        assert!(self.bench.left().is_empty(), "a stranger got an answer");
    }

    /// A message with some of its bytes changed. False when it stayed as it was, in all that is looked at.
    fn changed(&mut self, whole: &[u8], input: &mut Input) {
        let mut other = whole.to_vec();
        let how = input.byte().unwrap_or(0);
        let at = usize::from(input.number().unwrap_or(0));
        match how % 3 {
            0 => other.truncate(at % whole.len()),
            1 => other.extend(input.take(1 + at % 32)),
            _ => other[at % whole.len()] ^= (how >> 2) + 1,
        }
        // The last 16 bytes of an answer are for an end under load, and nobody else looks at them
        let read = |m: &[u8]| match m[..] {
            [2, ..] if m.len() == 92 => m[..76].to_vec(),
            _ => m.to_vec(),
        };
        if read(&other) != read(whole) {
            self.stranger(&other);
        }
    }

    fn step(&mut self, kind: u8, input: &mut Input) {
        match kind % 8 {
            // The right answer, which is taken once
            0 => {
                if let Some(answer) = self.answer.take() {
                    self.bench.deliver(&answer);
                    self.left();
                    if self.bench.state() == State::Ready {
                        self.sessions = (self.sessions.0 + 1, Instant::now());
                        self.stranger(&answer);
                    }
                }
            }
            1 => {
                if let Some(answer) = self.answer.clone() {
                    self.changed(&answer, input);
                }
            }
            2 => {
                let len = input.byte().unwrap_or(0);
                let mut m = input.take(len.into()).to_vec();
                // Nothing begins like that by chance often enough
                if let (true, Some(first)) = (kind & 8 != 0, m.first_chunk_mut::<4>()) {
                    *first = [first[0] % 5, 0, 0, 0];
                }
                self.stranger(&m);
            }
            3 if self.bench.state() == State::Ready && self.sealed.len() < 64 => {
                let number = self.sealed.len() as u16;
                let datagram = datagram(&mut self.far, self.from, PORT, &number.to_be_bytes());
                assert!(!holds(&datagram, b"moss"));
                self.sealed.push(Sealed {
                    datagram,
                    number,
                    heard: false,
                    session: self.sessions.0,
                });
            }
            // One of those, in any order and as often as the input likes
            4 if !self.sealed.is_empty() => {
                let at = usize::from(input.byte().unwrap_or(0)) % self.sealed.len();
                let Sealed {
                    datagram,
                    number,
                    heard,
                    session,
                } = &mut self.sealed[at];
                self.bench.deliver(datagram);
                let got = self.bench.recv();
                let ready = self.bench.state() == State::Ready;
                match got {
                    Some((from, data)) => {
                        assert!(!*heard, "heard twice");
                        assert!(from == self.from && data == number.to_be_bytes());
                        *heard = true;
                    }
                    None => {
                        let (last, began) = self.sessions;
                        let young = began.elapsed() < Duration::from_secs(100);
                        let due = ready && *session == last && young;
                        assert!(*heard || !due, "lost on the last step");
                    }
                }
                self.left();
            }
            5 if !self.sealed.is_empty() => {
                let at = usize::from(input.byte().unwrap_or(0)) % self.sealed.len();
                let whole = self.sealed[at].datagram.clone();
                self.changed(&whole, input);
            }
            // Its own beginning of a handshake: anyone could have kept one back
            6 => {
                let begun = self.far.begin();
                self.stranger(&begun);
            }
            _ => self.bench.turn(),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    timed(async {
        let mut run = Run {
            bench: Bench::new(&config()),
            far: Far::default(),
            answer: None,
            sealed: Vec::new(),
            sessions: (0, Instant::now()),
            from: SocketAddrV4::new([9, 9, 9, 9].into(), 6881),
        };
        assert!(OWN.is_private());
        run.bench.turn();
        run.left();
        let mut input = Input(data);
        for _ in 0..64 {
            let Some(kind) = input.byte() else {
                break;
            };
            run.step(kind, &mut input);
            if kind >= 0xc0 {
                // Up to 63 s, long enough to be lost and to be asked for new keys
                advance(Duration::from_secs((kind & 63).into())).await;
                run.bench.turn();
            }
            run.left();
        }
    });
});
