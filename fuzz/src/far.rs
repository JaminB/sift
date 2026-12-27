//! The other end of a tunnel: boringtun, used without Sift's code. Its clock is the one Sift's end last set.

use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use sift_net::{
    gate::State,
    wireguard::testkit::{Bench, udp},
};
use sift_wire::tunnel::{self, Tunnel};
use std::{
    cell::RefCell,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, LazyLock},
};
use tokio::runtime::{Builder, Runtime};

/// Sift's end inside the tunnel.
pub const OWN: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 2);
/// Its one name server.
pub const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 64, 0, 1), 53);

pub struct Far {
    tunn: Tunn,
    /// The number of its last session. They count from one, in a byte.
    last: u8,
}

/// The upper bytes of what its sessions are called.
const INDEX: u32 = 77;

impl Default for Far {
    fn default() -> Self {
        let public = PublicKey::from(&StaticSecret::from([1; 32]));
        let own = StaticSecret::from([2; 32]);
        // Nobody counts the seconds of a limit here
        let limit = Arc::new(RateLimiter::new(&PublicKey::from(&own), u64::MAX));
        Self {
            tunn: Tunn::new(own, public, None, None, INDEX, Some(limit)),
            last: 0,
        }
    }
}

impl Far {
    /// Takes in what Sift sent: what goes back, and the IP packets that were in it.
    pub fn hear(&mut self, came: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut back, mut inside) = (Vec::new(), Vec::new());
        let mut buf = [0; 2048];
        for datagram in came {
            match self.tunn.decapsulate(None, datagram, &mut buf) {
                TunnResult::WriteToNetwork(m) => {
                    // An answer has a number of its own
                    self.last = self.last.wrapping_add(u8::from(m[0] == 2));
                    back.push(m.to_vec());
                }
                TunnResult::WriteToTunnelV4(packet, _) => inside.push(packet.to_vec()),
                TunnResult::Done => {}
                // This end keeps eight sessions, and Sift may still use one that had to make room
                TunnResult::Err(WireGuardError::WrongIndex) if self.gave_up(datagram) => {}
                _ => panic!("Sift sent what the other end cannot read"),
            }
        }
        (back, inside)
    }

    /// Whether a sealed message is of a session with eight or more after it.
    fn gave_up(&self, message: &[u8]) -> bool {
        let [4, 0, 0, 0, number, index @ ..] = &message[..8] else {
            return false;
        };
        *index == INDEX.to_le_bytes()[..3] && self.last.wrapping_sub(*number) >= 8
    }

    /// Begins a handshake from this end.
    pub fn begin(&mut self) -> Vec<u8> {
        let mut buf = [0; 148];
        self.last = self.last.wrapping_add(1);
        match self.tunn.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(m) => m.to_vec(),
            _ => panic!("no handshake"),
        }
    }

    pub fn seal(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; packet.len() + 148];
        match self.tunn.encapsulate(packet, &mut buf) {
            TunnResult::WriteToNetwork(m) => {
                assert!(m[0] == 4, "no session");
                m.to_vec()
            }
            _ => panic!("no session"),
        }
    }
}

/// Invented keys of one byte each.
pub fn config() -> Tunnel {
    // Kept as text, since a `Tunnel` cannot be copied
    static TEXT: LazyLock<String> = LazyLock::new(|| {
        let public = PublicKey::from(&StaticSecret::from([2; 32]));
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = {OWN}\nDNS = {}\n[Peer]\nPublicKey = {}\n\
             Endpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0\n",
            base64(&[1; 32]),
            SERVER.ip(),
            base64(public.as_bytes()),
        )
    });
    tunnel::parse(TEXT.as_bytes()).expect("a config").0
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bit = |n: usize| bytes.get(n / 8).map_or(0, |b| b >> (7 - n % 8) & 1);
    let six = |at| (at..at + 6).fold(0, |n, i| n << 1 | bit(i));
    let mut out: String = (0..bytes.len() * 8)
        .step_by(6)
        .map(|at| ABC[usize::from(six(at))] as char)
        .collect();
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Both ends after their handshake.
pub fn joined() -> (Bench, Far) {
    let bench = Bench::new(&config());
    let mut far = Far::default();
    bench.turn();
    let (back, _) = far.hear(&bench.left());
    back.iter().for_each(|d| bench.deliver(d));
    assert_eq!(bench.state(), State::Ready);
    // The far end may seal once it had something under the new keys
    assert!(far.hear(&bench.left()).0.is_empty());
    (bench, far)
}

/// A datagram for Sift, sealed.
pub fn datagram(far: &mut Far, from: SocketAddrV4, port: u16, data: &[u8]) -> Vec<u8> {
    far.seal(&udp(from, SocketAddrV4::new(OWN, port), data))
}

/// Runs one input with a clock that only the target moves.
pub fn timed(run: impl Future<Output = ()>) {
    thread_local! {
        static CLOCK: RefCell<Runtime> = RefCell::new(
            Builder::new_current_thread().enable_time().start_paused(true).build().unwrap(),
        );
    }
    CLOCK.with_borrow(|clock| clock.block_on(run));
}
