//! What a stranger behind the tunnel can send: segments of a connection in any order and shape, datagrams, answers of a
//! name server, and packets that are nothing. What is read is what was sent, in its order, once; what leaves goes only to
//! where Sift connected to and holds only what Sift wrote; and a connection Sift is done with ends.
//!
//! Every byte of a connection follows from its place, so an input chooses where the pieces lie and not what is in them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::{
    Input, bounds,
    far::{Far, OWN, SERVER, config, datagram, joined, timed},
    mend, sums_fit,
};
use sift_net::{
    gate::State,
    wireguard::{
        Stream,
        testkit::{Bench, PORT},
    },
};
use sift_wire::{
    addr::Filter,
    dns::{self, Answer, Name},
};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};

const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 6881);
/// The first number of a peer's end. The numbers start over soon after it.
const FIRST: u32 = 0xffff_ff00;
const MTU: usize = 1420;
/// Where the one question for a name came from, and its id.
const ASKED: (u16, u16) = (0xcfff, 0x3132);

const FIN: u8 = 1;
const SYN: u8 = 2;
const ACK: u8 = 16;

/// The byte at this place of a stream, the same in both directions.
fn byte(at: u32) -> u8 {
    (at ^ at >> 8 ^ at >> 16) as u8 ^ 0x5a
}

struct Conn {
    stream: Option<Stream>,
    port: u16,
    /// Sift's first number, and the one after the last it used.
    first: Option<u32>,
    next: u32,
    written: u32,
    shut: bool,
    /// The place of the next byte a peer that keeps to the order would send.
    at: u32,
    /// Behind the last byte that was sent, and every place where the end was said to be.
    most: u32,
    ends: Vec<u32>,
    /// It sent bytes behind its own end, so there is no right order for them any more.
    lies: bool,
    read: u32,
}

struct Run {
    bench: Bench,
    far: Far,
    conns: Vec<Conn>,
    /// Gets the answer to the one question.
    told: oneshot::Receiver<Answer>,
}

fn number(packet: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(packet[at..at + 4].try_into().unwrap())
}

/// A segment to be made.
struct Segment<'a> {
    port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &'a [u8],
    data: usize,
}

impl Run {
    fn connect(&mut self) {
        let port = PORT + 1 + self.conns.len() as u16;
        let to = Filter::new(Vec::new()).allow(PEER).expect("ordinary");
        let stream = self.bench.connect(to, port);
        assert_eq!(stream.is_ok(), self.bench.state() == State::Ready);
        self.conns.push(Conn {
            stream: stream.ok(),
            port,
            first: None,
            next: 0,
            written: 0,
            shut: false,
            at: 0,
            most: 0,
            ends: Vec::new(),
            lies: false,
            read: 0,
        });
    }

    /// Whether the question was answered since it was last looked at.
    fn answered(&mut self) -> bool {
        let answer = self.told.try_recv();
        if let Ok(Answer::Addresses(all)) = &answer {
            assert!(!all.is_empty() && all.len() <= dns::MAX_ADDRESSES);
        }
        answer.is_ok()
    }

    /// Looks at all that left.
    fn left(&mut self) {
        let left = self.bench.left();
        for packet in self.far.hear(&left).1 {
            let (header, end) = bounds(&packet).expect("a whole packet");
            assert!(end <= MTU && sums_fit(&packet) && packet[9] == 6);
            assert!(packet[12..16] == OWN.octets() && packet[16..20] == PEER.ip().octets());
            let tcp = &packet[header..end];
            let port = u16::from_be_bytes([tcp[0], tcp[1]]);
            assert!(tcp[2..4] == PEER.port().to_be_bytes());
            let conn = self.conns.iter_mut().find(|c| c.port == port);
            let conn = conn.expect("a connection of Sift's");
            let (seq, flags) = (number(tcp, 4), tcp[13]);
            let data = &tcp[usize::from(tcp[12] >> 4) * 4..];
            if flags & SYN != 0 {
                assert!(*conn.first.get_or_insert(seq) == seq && data.is_empty());
            }
            let Some(first) = conn.first else {
                // An answer to something that came before Sift's own first segment left
                assert!(data.is_empty() && flags & FIN == 0);
                continue;
            };
            let at = seq.wrapping_sub(first).wrapping_sub(1);
            if !data.is_empty() {
                assert!(at + data.len() as u32 <= conn.written);
                assert!((at..).zip(data).all(|(at, b)| *b == byte(at)));
            }
            assert!(flags & FIN == 0 || conn.shut);
            let used = data.len() as u32 + u32::from(flags & (SYN | FIN) != 0);
            let next = seq.wrapping_add(used);
            if conn.next == 0 || next.wrapping_sub(first) > conn.next.wrapping_sub(first) {
                conn.next = next;
            }
        }
    }

    /// Sends an IP packet into the tunnel. A segment gets the bytes its place calls for.
    fn send(&mut self, packet: &mut [u8]) {
        if let Some((header, end)) = bounds(packet)
            && packet[9] == 6
            && end >= header + 20
        {
            self.fill(&mut packet[header..end]);
        }
        mend(packet);
        let sealed = self.far.seal(packet);
        self.bench.deliver(&sealed);
    }

    fn fill(&mut self, tcp: &mut [u8]) {
        let to = u16::from_be_bytes([tcp[2], tcp[3]]);
        let (flags, data) = (tcp[13], usize::from(tcp[12] >> 4) * 4);
        if flags & SYN != 0 {
            tcp[4..8].copy_from_slice(&FIRST.to_be_bytes());
        }
        // A SYN takes the number before the first byte
        let at = number(tcp, 4).wrapping_sub(FIRST).wrapping_sub(1);
        let at = at.wrapping_add(u32::from(flags & SYN != 0));
        if !(20..=tcp.len()).contains(&data) {
            return;
        }
        let data = &mut tcp[data..];
        for (n, b) in (0..).zip(&mut *data) {
            *b = byte(at.wrapping_add(n));
        }
        let end = at.wrapping_add(data.len() as u32);
        if let Some(conn) = self.conns.iter_mut().find(|c| c.port == to) {
            if end < 1 << 31 {
                conn.most = conn.most.max(end);
            }
            if flags & FIN != 0 {
                conn.ends.push(end);
            }
            conn.lies |= conn.ends.iter().any(|end| *end < conn.most);
        }
    }

    fn segment(&mut self, s: Segment) {
        let options = [s.options, &[0; 3]].concat();
        let options = &options[..options.len() / 4 * 4];
        let len = 40 + options.len() + s.data;
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        (p[8], p[9]) = (64, 6);
        p[12..16].copy_from_slice(&PEER.ip().octets());
        p[16..20].copy_from_slice(&OWN.octets());
        p[20..22].copy_from_slice(&PEER.port().to_be_bytes());
        p[22..24].copy_from_slice(&s.port.to_be_bytes());
        p[24..28].copy_from_slice(&s.seq.to_be_bytes());
        p[28..32].copy_from_slice(&s.ack.to_be_bytes());
        (p[32], p[33]) = (((5 + options.len() / 4) << 4) as u8, s.flags);
        p[34..36].copy_from_slice(&s.window.to_be_bytes());
        p[40..40 + options.len()].copy_from_slice(options);
        self.send(&mut p);
    }

    fn read(conn: &mut Conn, len: usize) {
        let Some(stream) = &mut conn.stream else {
            return;
        };
        let mut bytes = vec![0; len];
        let mut buf = ReadBuf::new(&mut bytes);
        let mut cx = Context::from_waker(Waker::noop());
        let read = Pin::new(stream).poll_read(&mut cx, &mut buf);
        if !matches!(read, Poll::Ready(Ok(()))) {
            return;
        }
        let got = buf.filled();
        if conn.lies {
            return;
        }
        let right = (conn.read..).zip(got).all(|(at, b)| *b == byte(at));
        assert!(right, "other bytes");
        conn.read += got.len() as u32;
        assert!(conn.read <= conn.most);
        if got.is_empty() && len > 0 {
            assert!(conn.ends.contains(&conn.read), "an end nobody sent");
        }
    }

    fn step(&mut self, kind: u8, input: &mut Input) -> Option<()> {
        let which = usize::from(kind >> 4 & 3) % self.conns.len();
        let conn = &mut self.conns[which];
        let mut cx = Context::from_waker(Waker::noop());
        // The next segment of a good peer
        let right = Segment {
            port: conn.port,
            seq: FIRST.wrapping_add(1).wrapping_add(conn.at),
            ack: conn.next,
            flags: ACK,
            window: 0xffff,
            options: &[],
            data: 0,
        };
        match kind & 15 {
            // As it answers, with the window and the options of the input
            0 => {
                let window = input.number()?;
                let options = input.byte()? % 41;
                self.segment(Segment {
                    seq: FIRST,
                    flags: SYN | ACK,
                    window,
                    options: input.take(options.into()),
                    ..right
                });
            }
            1 => {
                let len = input.number()? % 1400;
                conn.at += u32::from(len);
                self.segment(Segment {
                    data: len.into(),
                    ..right
                });
            }
            // Any segment, its numbers near the right ones or not
            2 | 3 => {
                let (flags, how, window) = (input.byte()?, input.byte()?, input.number()?);
                let mut near = |how: u8, right: u32| {
                    Some(right.wrapping_add(match how & 3 {
                        0 => 0,
                        1 => i32::from(input.byte()? as i8) as u32,
                        2 => i32::from(input.number()? as i16) as u32,
                        _ => u32::from(input.number()?) << 16 | u32::from(input.number()?),
                    }))
                };
                let (seq, ack) = (near(how, right.seq)?, near(how >> 2, right.ack)?);
                let options = match how & 16 != 0 {
                    true => input.byte()? % 41,
                    false => 0,
                };
                let options = input.take(options.into());
                let data = match how & 32 != 0 {
                    true => usize::from(input.number()? % 1400),
                    false => 0,
                };
                self.segment(Segment {
                    port: right.port,
                    seq,
                    ack,
                    flags,
                    window,
                    options,
                    data,
                });
            }
            4 | 5 => Self::read(conn, input.number()?.into()),
            6 => {
                let len = input.number()? % 2048;
                let bytes: Vec<u8> = (conn.written..).map(byte).take(len.into()).collect();
                let stream = Pin::new(conn.stream.as_mut()?);
                if let Poll::Ready(Ok(n)) = stream.poll_write(&mut cx, &bytes) {
                    conn.written += n as u32;
                }
            }
            7 => {
                conn.shut = true;
                let _ = Pin::new(conn.stream.as_mut()?).poll_shutdown(&mut cx);
            }
            8 => {
                conn.shut = true;
                conn.stream = None;
            }
            9 if self.conns.len() < 4 => self.connect(),
            // Any packet, with sums that fit
            10 | 11 => {
                let len = input.byte()?;
                let mut packet = input.take(len.into()).to_vec();
                if packet.len() >= 20 {
                    packet[16..20].copy_from_slice(&OWN.octets());
                    self.send(&mut packet);
                    while let Some((_, data)) = self.bench.recv() {
                        assert!(data.len() <= packet.len());
                    }
                }
            }
            12 => {
                let from = SocketAddrV4::new(*PEER.ip(), input.number()?);
                let len = input.number()?;
                let data = input.take(len.into());
                let sealed = datagram(&mut self.far, from, PORT, data);
                self.bench.deliver(&sealed);
                let there = self.bench.state() == State::Ready && data.len() <= 2048;
                let got = self.bench.recv();
                let right = got == there.then(|| (from, data.to_vec()));
                assert!(right, "another datagram");
            }
            13 => {
                let from = if input.byte()? & 1 == 0 { SERVER } else { PEER };
                let len = input.byte()?;
                let data = [&ASKED.1.to_be_bytes(), input.take(len.into())].concat();
                let sealed = datagram(&mut self.far, from, ASKED.0, &data);
                self.answered();
                self.bench.deliver(&sealed);
                assert!(!self.answered() || from == SERVER, "somebody else's answer");
            }
            _ => {}
        }
        Some(())
    }
}

fuzz_target!(|data: &[u8]| {
    timed(async {
        let (bench, far) = joined();
        let name = Name::new("moss.example").expect("a name");
        let mut run = Run {
            told: bench.ask(config().dns[0], &name, ASKED.1, ASKED.0),
            bench,
            far,
            conns: Vec::new(),
        };
        run.connect();
        run.bench.turn();
        run.left();
        let mut input = Input(data);
        for _ in 0..128 {
            let Some(kind) = input.byte() else {
                break;
            };
            run.step(kind, &mut input);
            if kind & 0x40 != 0 {
                let time = u64::from(input.number().unwrap_or(0));
                tokio::time::advance(Duration::from_millis(time)).await;
            }
            // Now and then two things come before Sift does anything
            if kind & 0x80 == 0 {
                run.bench.turn();
                run.left();
            }
        }
        run.answered();
        for conn in &mut run.conns {
            Run::read(conn, 1 << 18);
            conn.shut = true;
            conn.stream = None;
        }
        run.bench.turn();
        run.left();
        // Longer than a connection may take to close, whatever the peer does
        tokio::time::advance(Duration::from_secs(3)).await;
        run.bench.turn();
        run.left();
        assert_eq!(run.bench.connections(), 0);
    });
});
