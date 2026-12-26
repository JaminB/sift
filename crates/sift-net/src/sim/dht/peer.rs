//! What the peers do with a connection. They speak for themselves and share no code with `sift_wire::peer`, so that a
//! mistake there is not repeated here.

use super::{Dht, Dial, For, PeerKind};
use crate::sim::{Rng, SimStream};
use sift_wire::{
    bencode::{self, Limits},
    encode::Out,
    id::InfoHash,
};
use std::{
    collections::VecDeque,
    future::{Future, pending, poll_fn},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, split},
    time::{Instant, sleep, sleep_until},
};

const PIECE: usize = 16_384;
const HANDSHAKE: usize = 68;
/// No message of Sift's comes near it.
const LONGEST: usize = 1 << 17;
const HEAD: Limits = Limits {
    bytes: LONGEST,
    depth: 8,
    items: 1024,
};

/// How a program sends pieces.
struct Manner {
    /// Requests it holds; the next one is rejected.
    holds: usize,
    /// A request is answered at once while less than this waits to be sent.
    at_once: usize,
    /// What it holds is answered this often, until `at_once` or, when that is 0, everything waits to be sent.
    tick: Duration,
    /// Its first bytes go out in portions of so many, one every so often: how many bytes, the portion, the pause.
    portions: (usize, usize, Duration),
}

impl PeerKind {
    fn manner(self) -> Manner {
        let (holds, at_once, tick) = match self {
            PeerKind::Transmission => (64, 0, 500),
            PeerKind::Libtorrent => (usize::MAX, 160 << 10, 1000),
            _ => (usize::MAX, usize::MAX, 1000),
        };
        let portions = match self {
            PeerKind::ByteByByte => (1000, 1, Duration::from_millis(1)),
            PeerKind::Drips => (usize::MAX, 20, Duration::from_secs(1)),
            _ => (0, 0, Duration::ZERO),
        };
        Manner {
            holds,
            at_once,
            tick: Duration::from_millis(tick),
            portions,
        }
    }
}

enum First<A, B> {
    One(A),
    Two(B),
}

/// Whichever is done first, and the first of the two when both are. The other is dropped. (`tokio::select!` would bring
/// another dependency.)
async fn first<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> First<A, B> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    poll_fn(|cx| {
        if let Poll::Ready(a) = a.as_mut().poll(cx) {
            return Poll::Ready(First::One(a));
        }
        b.as_mut().poll(cx).map(First::Two)
    })
    .await
}

/// Why a peer stops.
enum End {
    Close,
    Reset,
}

/// A peer at its end of one connection.
pub(super) struct Line {
    /// Gone when the connection is over or was given up before it opened.
    pub(super) alive: Arc<()>,
    dht: Dht,
    host: u32,
    kind: PeerKind,
    /// Its number among the dials.
    number: u64,
    /// Of the run.
    start: Instant,
    rng: Rng,
    /// What the peer calls `ut_metadata`.
    own_id: u8,
    /// What Sift calls it, once it said so.
    theirs: Option<u8>,
    dict: Vec<u8>,
    /// Not read yet.
    inbox: Vec<u8>,
    /// Not sent yet, from `gone` on.
    out: Vec<u8>,
    gone: usize,
    /// Pieces asked for and not answered.
    held: VecDeque<i64>,
    shaken: bool,
    /// Reset once all is sent.
    breaks: bool,
}

impl Line {
    pub(super) fn new(dht: Dht, host: u32, kind: PeerKind, number: u64, start: Instant) -> Self {
        let mut rng = dht.map.draw(For::Dial, host.into(), number);
        Self {
            alive: Arc::new(()),
            dht,
            host,
            kind,
            number,
            start,
            own_id: 1 + rng.below(20) as u8,
            rng,
            theirs: None,
            dict: Vec::new(),
            inbox: Vec::new(),
            out: Vec::new(),
            gone: 0,
            held: VecDeque::new(),
            shaken: false,
            breaks: false,
        }
    }

    pub(super) async fn serve(mut self, stream: SimStream) {
        let (mut read, mut write) = split(stream);
        let end = self.talk(&mut read, &mut write).await;
        let now = self.start.elapsed();
        self.note(|d| d.ended = Some(now));
        if let End::Reset = end {
            read.unsplit(write).reset();
        }
    }

    fn note(&self, what: impl FnOnce(&mut Dial)) {
        if let Some((dial, _)) = self.dht.book().dials.get_mut(&self.number) {
            what(dial);
        }
    }

    fn waiting(&self) -> usize {
        self.out.len() - self.gone
    }

    async fn talk(
        &mut self,
        read: &mut (impl AsyncReadExt + Unpin),
        write: &mut (impl AsyncWriteExt + Unpin),
    ) -> End {
        let manner = self.kind.manner();
        let opened = Instant::now();
        let mut buf = [0; 4096];
        let (mut sent, mut next) = (0, opened);
        loop {
            let slow = sent < manner.portions.0;
            let most = if slow { manner.portions.1 } else { usize::MAX };
            // Programs look at what they hold at fixed times, not so long after a request
            let ticks = opened.elapsed().as_nanos() / manner.tick.as_nanos() + 1;
            let tick = (!self.held.is_empty()).then(|| opened + manner.tick * ticks as u32);
            let part = &self.out[self.gone..];
            let writing = async {
                if part.is_empty() {
                    return pending().await;
                }
                sleep_until(next).await;
                write.write(&part[..part.len().min(most)]).await
            };
            let ticking = async {
                match tick {
                    Some(at) => sleep_until(at).await,
                    None => pending().await,
                }
            };
            match first(read.read(&mut buf), first(writing, ticking)).await {
                First::One(Ok(0) | Err(_)) => return End::Close,
                First::One(Ok(n)) => {
                    self.inbox.extend_from_slice(&buf[..n]);
                    if self.hear(&manner).is_none() {
                        return End::Close;
                    }
                }
                First::Two(First::One(Err(_))) => return End::Close,
                First::Two(First::One(Ok(n))) => {
                    sent += n;
                    self.gone += n;
                    next = Instant::now()
                        + if slow {
                            manner.portions.2
                        } else {
                            Duration::ZERO
                        };
                    if self.waiting() == 0 {
                        self.out.clear();
                        self.gone = 0;
                        if self.breaks {
                            // Late enough for what was sent to arrive
                            sleep(Duration::from_secs(1)).await;
                            return End::Reset;
                        }
                        if self.kind == PeerKind::Encrypted {
                            return End::Close;
                        }
                    }
                }
                First::Two(First::Two(())) => {
                    while (manner.at_once == 0 || self.waiting() < manner.at_once)
                        && let Some(piece) = self.held.pop_front()
                    {
                        self.piece(piece);
                    }
                }
            }
        }
    }

    /// Takes every whole message out of the inbox. `None` ends the connection.
    fn hear(&mut self, manner: &Manner) -> Option<()> {
        match self.kind {
            PeerKind::Hangs => {
                self.inbox.clear();
                return Some(());
            }
            PeerKind::Encrypted => {
                // A key of 96 bytes, and padding of a random length
                let noise = 96 + self.rng.below(512);
                if self.inbox.len() >= 96 {
                    self.inbox.clear();
                    let noise = (0..noise).map(|_| self.rng.number() as u8);
                    self.out.extend(noise);
                }
                return Some(());
            }
            _ => {}
        }
        if !self.shaken {
            if self.inbox.len() < HANDSHAKE {
                return Some(());
            }
            let rest = self.inbox.split_off(HANDSHAKE);
            let handshake = std::mem::replace(&mut self.inbox, rest);
            self.shake(&handshake)?;
            self.shaken = true;
        }
        while let Some(len) = self.inbox.first_chunk::<4>() {
            let len = u32::from_be_bytes(*len) as usize;
            if len > LONGEST {
                return self.strange();
            }
            if self.inbox.len() < 4 + len {
                break;
            }
            let rest = self.inbox.split_off(4 + len);
            let message = std::mem::replace(&mut self.inbox, rest);
            match &message[4..] {
                // To keep the connection open
                [] => {}
                [20, 0, body @ ..] => {
                    let doc = bencode::parse(body, &HEAD).ok();
                    let name = doc.and_then(|d| d.root().get(b"m")?.get(b"ut_metadata")?.int());
                    match name.and_then(|n| u8::try_from(n).ok()) {
                        Some(n) => self.theirs = Some(n),
                        None => return self.strange(),
                    }
                }
                [20, id, body @ ..] if *id == self.own_id && self.theirs.is_some() => {
                    let doc = bencode::parse(body, &HEAD).ok();
                    let int = |key| doc.as_ref()?.root().get(key)?.int();
                    match (int(b"msg_type"), int(b"piece")) {
                        (Some(0), Some(piece)) => self.request(piece, manner),
                        _ => return self.strange(),
                    }
                }
                // Real programs pass over what they do not know
                _ => self.note(|d| d.strange += 1),
            }
        }
        Some(())
    }

    fn strange(&self) -> Option<()> {
        self.note(|d| d.strange += 1);
        None
    }

    fn shake(&mut self, handshake: &[u8]) -> Option<()> {
        if !handshake.starts_with(b"\x13BitTorrent protocol") {
            return self.strange();
        }
        let hash = InfoHash(*handshake[28..].first_chunk()?);
        self.note(|d| d.hash = Some(hash));
        // A peer closes on a torrent it does not have
        let torrent = self.dht.map.torrent(&hash)?;
        if self.kind == PeerKind::Closes || !self.dht.map.swarm(torrent).contains(&self.host) {
            return None;
        }
        self.dict = self.dht.map.dict(torrent);
        if !self.kind.serves() && self.kind != PeerKind::Resets {
            // So that nobody can have the dict from it, however patient
            self.dict.iter_mut().for_each(|b| *b ^= 0x20);
        }
        let mut said = hash.0;
        if self.kind == PeerKind::OtherHash {
            said[19] ^= 1;
        }
        let mut reserved = [0, 0, 0, 0, 0, 0x10, 0, 5];
        if self.kind == PeerKind::NoExtensions {
            reserved[5] = 0;
        }
        self.out.extend(b"\x13BitTorrent protocol");
        self.out.extend(reserved);
        self.out.extend(said);
        self.out.extend(b"-XX0100-");
        self.out.extend(self.rng.bytes::<12>());
        // What it has, and that it may be asked: nearly every program begins so
        self.message(5, &[0xff; 40]);
        if self.kind != PeerKind::NoExtensions {
            self.hello();
        }
        self.message(1, &[]);
        match self.kind {
            PeerKind::Talks => self.chatter(),
            PeerKind::Floods => (0..140_000u32).for_each(|n| self.message(4, &n.to_be_bytes())),
            _ => {}
        }
        Some(())
    }

    fn hello(&mut self) {
        let size = match self.kind {
            PeerKind::Oversized => {
                let claims = [(4 << 20) + 1, 17 << 20, 1 << 32, i64::MAX];
                claims[self.rng.below(4) as usize]
            }
            PeerKind::NoSize => -(self.rng.below(2) as i64),
            _ => self.dict.len() as i64,
        };
        let mut names = vec![(&b"ut_pex"[..], Out::Int(21))];
        let mut hello = vec![
            (&b"reqq"[..], Out::Int(250)),
            (b"v", Out::bytes(b"Quokk 1")),
        ];
        if self.kind != PeerKind::NoMetadata {
            names.push((b"ut_metadata", Out::Int(self.own_id.into())));
            hello.push((b"metadata_size", Out::Int(size)));
        }
        let dict = |entries: Vec<(&'static [u8], Out<'static>)>| {
            Out::Dict(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
        };
        hello.push((b"m", dict(names)));
        self.extended(0, &dict(hello).encode());
    }

    /// What a peer may ask and tell, none of which Sift may answer.
    fn chatter(&mut self) {
        self.message(9, &[0x1a, 0xe1]);
        self.message(2, &[]);
        self.message(6, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0]);
        self.message(99, b"mirrel");
        self.out.extend([0; 4]);
        // Its own request for the dict, under the name Sift gives it in every handshake
        let ask = Out::dict([(b"msg_type", Out::Int(0)), (b"piece", Out::Int(0))]);
        self.extended(1, &ask.encode());
        let more = Out::dict([(b"added", Out::bytes(&[80, 1, 2, 3, 0x1a, 0xe1]))]);
        self.extended(2, &more.encode());
    }

    fn message(&mut self, id: u8, body: &[u8]) {
        self.out.extend((1 + body.len() as u32).to_be_bytes());
        self.out.push(id);
        self.out.extend(body);
    }

    fn extended(&mut self, id: u8, body: &[u8]) {
        self.message(20, &[&[id], body].concat());
    }

    fn request(&mut self, piece: i64, manner: &Manner) {
        self.note(|d| d.requests += 1);
        let there = (0..self.dict.len().div_ceil(PIECE) as i64).contains(&piece);
        // Who claims more than there is sends more than there is
        let there = there || self.kind == PeerKind::Oversized;
        if !there || self.kind == PeerKind::Rejects || self.held.len() >= manner.holds {
            self.note(|d| d.rejected += 1);
            let no = Out::dict([(b"msg_type", Out::Int(2)), (b"piece", Out::Int(piece))]);
            self.extended(self.theirs.unwrap_or_default(), &no.encode());
        } else if self.waiting() < manner.at_once {
            self.piece(piece);
        } else {
            self.held.push_back(piece);
        }
    }

    fn piece(&mut self, piece: i64) {
        let start = usize::try_from(piece)
            .unwrap_or_default()
            .saturating_mul(PIECE);
        let end = start.saturating_add(PIECE).min(self.dict.len());
        let mut data = self.dict.get(start..end).unwrap_or(&[0; PIECE]).to_vec();
        let mut said = piece;
        if self.kind == PeerKind::WrongPiece {
            match self.rng.below(3) {
                0 => said = i64::MAX,
                1 => said = -1,
                _ => data.push(0),
            }
        }
        let head = Out::dict([
            (&b"msg_type"[..], Out::Int(1)),
            (b"piece", Out::Int(said)),
            (b"total_size", Out::Int(self.dict.len() as i64)),
        ]);
        let before = self.out.len();
        let body = [head.encode(), data].concat();
        self.extended(self.theirs.unwrap_or_default(), &body);
        if self.kind == PeerKind::Resets {
            self.out.truncate(before + (self.out.len() - before) / 2);
            self.held.clear();
            self.breaks = true;
        }
    }
}
