pub(super) mod far;

use super::*;
use crate::sim::{Rng, run};
use far::{DEAF, ECHO, ENDLESS, FLOOD, Far, GONE, OWN, RESET, Wire, config, flood, join};
use sift_wire::addr::Filter;
use smoltcp::{
    socket::tcp::State as TcpState,
    wire::{IpProtocol, Ipv4Packet, TcpPacket},
};
use std::io::ErrorKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MTU: usize = 1420;
const DNS: &str = "DNS = 10.64.0.1, 10.64.0.2";

/// A tunnel over an outside in memory, with its far end.
struct Pair {
    sift: Arc<Wireguard>,
    wire: Arc<Wire>,
    far: Arc<Mutex<Far>>,
}

impl Pair {
    fn with(config: Tunnel, far: Far) -> Self {
        let wire = Arc::new(Wire::default());
        let far = join(&wire, far);
        let sift = Arc::new(Wireguard::over(Box::new(wire.clone()), config).unwrap());
        Self { sift, wire, far }
    }

    fn new() -> Self {
        Self::with(plain(DNS), Far::new(2, false, MTU))
    }

    async fn ready() -> Self {
        let pair = Self::new();
        pair.until(State::Ready).await;
        pair
    }

    /// Waits for the state, and says how long it took.
    async fn until(&self, state: State) -> Duration {
        let start = Instant::now();
        let mut watch = self.sift.state();
        let there = timeout(seconds(1000), watch.wait_for(|s| *s == state)).await;
        there.expect("the state comes").unwrap();
        start.elapsed()
    }

    fn state(&self) -> State {
        *self.sift.state().borrow()
    }

    fn far(&self) -> MutexGuard<'_, Far> {
        self.far.lock().unwrap()
    }

    async fn connect(&self, port: u16) -> io::Result<Stream> {
        timeout(seconds(20), self.sift.connect(peer(port)))
            .await
            .expect("an answer in time")
    }

    async fn recv(&self) -> Option<Vec<u8>> {
        let got = timeout(seconds(1), self.sift.recv()).await;
        got.ok().map(|(_, data)| data)
    }

    /// How many messages of each kind left, by their first byte.
    fn kinds(&self) -> [usize; 5] {
        let mut out = [0; 5];
        for (_, m) in &self.wire.lines().sent {
            out[usize::from(m[0]).min(4)] += 1;
        }
        out
    }

    /// Whether anything waits for room. An assertion that held the lock itself would hide why it failed.
    fn waits(&self) -> bool {
        self.sift.shared.core().link.waits()
    }

    fn connections(&self) -> usize {
        self.sift.shared.core().tcp.len()
    }
}

fn plain(more: &str) -> Tunnel {
    config(2, "192.0.2.7:51820", more, false)
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn contact(addr: &str) -> Contact {
    let filter = Filter::new(Vec::new());
    filter.allow(addr.parse().unwrap()).unwrap()
}

fn peer(port: u16) -> Contact {
    contact(&format!("9.9.9.9:{port}"))
}

async fn echo(stream: &mut Stream, data: &[u8]) -> io::Result<()> {
    stream.write_all(data).await?;
    let mut back = vec![0; data.len()];
    stream.read_exact(&mut back).await?;
    assert_eq!(back, data);
    Ok(())
}

/// Whether this is a whole WireGuard message, and which.
fn message(m: &[u8]) -> Option<u8> {
    let kind = *m.first()?;
    let fits = match kind {
        1 => m.len() == 148,
        2 => m.len() == 92,
        3 => m.len() == 64,
        4 => (32..=MTU + 32).contains(&m.len()),
        _ => false,
    };
    (fits && m[1..4] == [0; 3]).then_some(kind)
}

// The handshake

#[test]
fn it_is_ready_when_the_handshake_was_answered() {
    run(async {
        let pair = Pair::new();
        assert_eq!(pair.state(), State::Lost);
        assert_eq!(pair.sift.send(peer(1), b"marble"), Err(Lost));
        assert!(pair.until(State::Ready).await < seconds(1));
        assert_eq!(pair.sift.send(peer(1), b"marble"), Ok(()));
        assert_eq!(pair.recv().await.unwrap(), b"marble");
        // Nothing that was opened stays behind
        assert!(pair.sift.shared.core().plain.iter().all(|b| *b == 0));
    });
}

/// The promise of SPEC 6.4: with no handshake, nothing of Sift's leaves, however it is asked.
#[test]
fn without_a_handshake_only_attempts_at_one_leave() {
    run(async {
        let mut config = plain(DNS);
        // Its signs of life must wait too
        config.keepalive = Some(1);
        let pair = Pair::with(config, Far::new(2, false, MTU));
        pair.far().silent = true;
        for _ in 0..1200 {
            sleep(Duration::from_millis(500)).await;
            assert_eq!(pair.sift.send(peer(1), b"marble"), Err(Lost));
            let refused = pair.connect(ECHO).await.err().unwrap();
            assert_eq!(refused.kind(), ErrorKind::NetworkDown);
            assert_eq!(resolve(&pair).await, Err(ErrorKind::NetworkDown));
        }
        let sent = std::mem::take(&mut pair.wire.lines().sent);
        // About one every 5 s, for the whole ten minutes: it never gives up
        assert!((100..=121).contains(&sent.len()), "{}", sent.len());
        for ((before, _), (after, m)) in sent.iter().zip(&sent[1..]) {
            assert_eq!(message(m), Some(1));
            assert!(after.duration_since(*before) >= health::RETRY);
        }
        // And comes back when the endpoint does
        pair.far().silent = false;
        assert!(pair.until(State::Ready).await < seconds(6));
    });
}

#[test]
fn a_wrong_key_never_makes_a_tunnel() {
    run(async {
        // Another endpoint than the config says, and a preshared key that only one of them has
        for (key, theirs, ours) in [(3, false, false), (2, true, false), (2, false, true)] {
            let config = config(2, "192.0.2.7:51820", "", ours);
            let pair = Pair::with(config, Far::new(key, theirs, MTU));
            sleep(seconds(60)).await;
            assert_eq!(pair.state(), State::Lost);
            assert_eq!(pair.kinds()[4], 0);
            assert!(pair.kinds()[1] > 5);
        }
        let config = config(2, "192.0.2.7:51820", "", true);
        let pair = Pair::with(config, Far::new(2, true, MTU));
        assert!(pair.until(State::Ready).await < seconds(1));
    });
}

#[test]
fn the_keys_are_renewed_without_a_gap() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        let mut stream = pair.connect(ECHO).await.unwrap();
        for i in 0..1000u32 {
            sleep(seconds(1)).await;
            echo(&mut stream, &i.to_be_bytes()).await.unwrap();
        }
        assert!(!watch.has_changed().unwrap());
        // Every two minutes
        let handshakes = pair.far().handshakes;
        assert!((8..=10).contains(&handshakes), "{handshakes}");
    });
}

#[test]
fn a_quiet_tunnel_stays() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        sleep(seconds(3000)).await;
        assert!(!watch.has_changed().unwrap());
        assert_eq!(pair.sift.send(peer(1), b"marble"), Ok(()));
        assert_eq!(pair.recv().await.unwrap(), b"marble");
    });
}

/// Handshakes the endpoint once began, as whoever saw them can send them again.
fn begun(how_many: usize) -> Vec<Vec<u8>> {
    let mut other = Far::new(2, false, MTU);
    let one = |_| {
        other.begin = true;
        other.step(Vec::new()).remove(0)
    };
    (0..how_many).map(one).collect()
}

/// Whoever once saw the endpoint begin a handshake can send it again. It neither renews a session nor ends one.
#[test]
fn a_handshake_of_the_other_end_is_not_looked_at() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        let old = begun(5);
        let mut stream = pair.connect(ECHO).await.unwrap();
        for i in 0..500u32 {
            if i % 100 == 60 {
                pair.wire.deliver(old[i as usize / 100].clone());
            }
            sleep(seconds(1)).await;
            echo(&mut stream, &i.to_be_bytes()).await.unwrap();
        }
        assert!(!watch.has_changed().unwrap());
        assert_eq!(pair.kinds()[2], 0);
    });
}

/// Copies of what the endpoint once sent, thousands a second, do not keep the keys from being renewed.
#[test]
fn a_flood_of_old_messages_does_no_harm() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().busy = true;
        pair.until(State::Lost).await;
        pair.far().busy = false;
        pair.until(State::Ready).await;
        pair.sift.send(peer(1), b"marble").unwrap();
        pair.recv().await.unwrap();
        let mut old = Vec::new();
        for kind in [2, 3, 4] {
            let lines = pair.wire.lines();
            let mut all = lines.came.iter().rev();
            old.push(all.find(|m| m[0] == kind).unwrap().clone());
        }
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        // From before the keys are due until after the session would have ended
        sleep(seconds(110)).await;
        for i in 0..80_000 {
            // Without a pause: the one real answer has to come between them
            (0..4).for_each(|_| pair.wire.deliver(old[0].clone()));
            if i % 20 == 0 {
                old[1..].iter().for_each(|m| pair.wire.deliver(m.clone()));
            }
            sleep(Duration::from_millis(1)).await;
        }
        assert!(!watch.has_changed().unwrap());
        pair.sift.send(peer(1), b"marble").unwrap();
        assert_eq!(pair.recv().await.unwrap(), b"marble");
    });
}

/// The endpoint was started again and knows no session: it says nothing until Sift, unanswered, begins a new one.
#[test]
fn an_endpoint_that_was_started_again_is_back_before_a_loss() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        // In use until then. After a quiet time boringtun begins one with the first thing sent
        for _ in 0..30 {
            pair.sift.send(peer(1), b"before").unwrap();
            pair.recv().await.unwrap();
            sleep(Duration::from_millis(200)).await;
        }
        *pair.far() = Far::new(2, false, MTU);
        let start = Instant::now();
        loop {
            pair.sift.send(peer(1), b"marble").unwrap();
            if pair.recv().await.is_some() {
                break;
            }
        }
        let took = start.elapsed();
        assert!((seconds(15)..seconds(17)).contains(&took), "{took:?}");
        assert!(!watch.has_changed().unwrap());
    });
}

/// After a sleep the first thing to run may be someone who sends, and not the driver.
#[test]
fn an_old_session_seals_nothing() {
    run(async {
        let pair = Pair::ready().await;
        pair.sift.driver.abort();
        sleep(seconds(179)).await;
        let sent = || pair.wire.lines().sent.len();
        let before = sent();
        pair.sift.send(peer(1), b"marble").unwrap();
        assert_eq!(sent(), before + 1);
        sleep(seconds(2)).await;
        pair.sift.send(peer(1), b"marble").unwrap();
        assert_eq!(sent(), before + 1);
        assert_eq!(pair.sift.counts().unsent, 1);
    });
}

/// Two runs, or two tunnels, begin their TCP with numbers nobody can work out from the other's.
#[test]
fn sequence_numbers_differ_between_runs() {
    run(async {
        let mut firsts = Vec::new();
        for _ in 0..4 {
            let pair = Pair::ready().await;
            pair.connect(ECHO).await.unwrap();
            let far = pair.far();
            let syn = far.inside.iter().find(|p| p[9] == 6).unwrap();
            let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            firsts.push(tcp.seq_number().0);
        }
        firsts.sort();
        firsts.dedup();
        assert_eq!(firsts.len(), 4);
    });
}

// A loss

#[test]
fn a_silent_endpoint_is_a_loss_and_breaks_streams_for_good() {
    run(async {
        let pair = Pair::ready().await;
        let mut old = pair.connect(ECHO).await.unwrap();
        echo(&mut old, b"marble").await.unwrap();
        // Its answer waits here, unread, and goes with the rest at the loss
        pair.sift.send(peer(1), b"before").unwrap();
        sleep(Duration::from_millis(100)).await;

        pair.far().silent = true;
        pair.sift.send(peer(1), b"asked").unwrap();
        let waited = pair.until(State::Lost).await;
        // From the last thing it left unanswered, a moment before
        assert!((24..26).contains(&waited.as_secs()), "{waited:?}");
        let last = pair.wire.lines().sent.len();
        for broken in [
            old.write(b"x").await.err(),
            old.read(&mut [0; 9]).await.err(),
            old.flush().await.err(),
            old.shutdown().await.err(),
        ] {
            assert_eq!(broken.unwrap().kind(), ErrorKind::NetworkDown);
        }
        sleep(seconds(30)).await;
        let later = pair.wire.lines().sent.split_off(last);
        assert!(!later.is_empty());
        assert!(later.iter().all(|(_, m)| message(m) == Some(1)));

        pair.far().silent = false;
        assert!(pair.until(State::Ready).await < seconds(6));
        let kind = old.write(b"x").await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::NetworkDown);
        assert_eq!(pair.recv().await, None);
        let mut new = pair.connect(ECHO).await.unwrap();
        drop(old);
        echo(&mut new, b"marble").await.unwrap();
    });
}

#[test]
fn what_waited_at_a_loss_is_never_sent() {
    run(async {
        let pair = Pair::ready().await;
        pair.wire.lines().full = true;
        pair.sift.send(peer(1), &[1; 1000]).unwrap();
        pair.until(State::Lost).await;
        // Long enough for more handshakes than are kept
        sleep(seconds(300)).await;
        let before = pair.wire.lines().sent.len();
        pair.wire.has_room();
        // The last of them is one the endpoint can answer
        assert!(pair.until(State::Ready).await < Duration::from_millis(100));
        sleep(seconds(5)).await;
        let sent = pair.wire.lines().sent.split_off(before);
        let handshakes = sent.iter().filter(|(_, m)| m[0] == 1).count();
        assert_eq!(handshakes, 1);
        assert!(sent.iter().all(|(_, m)| m.len() < 1000));
    });
}

/// What left since, after which nothing did but attempts at a handshake, each 5 s after the one before.
fn only_attempts(pair: &Pair, before: usize) -> usize {
    let sent = pair.wire.lines().sent.split_off(before);
    let kinds: Vec<_> = sent.iter().map(|(_, m)| message(m)).collect();
    assert!(kinds.iter().all(|k| *k == Some(1)), "{kinds:?}");
    for ((one, _), (next, _)) in sent.iter().zip(&sent[1..]) {
        let between = next.duration_since(*one);
        assert!(between >= health::RETRY, "{between:?}");
    }
    sent.len()
}

/// The endpoint may be told that Sift is there only while the tunnel is.
#[test]
fn signs_of_life_that_waited_at_a_loss_do_not_leave() {
    run(async {
        let mut config = plain("");
        config.keepalive = Some(1);
        let pair = Pair::with(config, Far::new(2, false, MTU));
        pair.until(State::Ready).await;
        pair.far().silent = true;
        pair.wire.lines().full = true;
        pair.sift.send(peer(1), b"marble").unwrap();
        sleep(seconds(3)).await;
        assert!(pair.waits());
        pair.until(State::Lost).await;
        let before = pair.wire.lines().sent.len();
        pair.wire.has_room();
        sleep(seconds(400)).await;
        assert!(only_attempts(&pair, before) > 70);
    });
}

/// Nor one that is due, or waits, in the very moment in which the loss is noticed: by the clock, or by something that
/// comes.
#[test]
fn a_loss_is_noticed_before_anything_leaves() {
    run(async {
        for waits in [false, true] {
            let mut config = plain("");
            config.keepalive = Some(1);
            let pair = Pair::with(config, Far::new(2, false, MTU));
            pair.until(State::Ready).await;
            pair.far().silent = true;
            pair.wire.lines().full = waits;
            sleep(seconds(3)).await;
            assert_eq!(pair.waits(), waits);
            pair.wire.lines().fails = Some(ErrorKind::ConnectionRefused);
            pair.sift.send(peer(1), b"marble").unwrap();
            pair.wire.lines().fails = None;
            pair.wire.lines().full = false;
            if waits {
                pair.wire.deliver(vec![9]);
            }
            let before = pair.wire.lines().sent.len();
            // As when the machine slept: nothing ran in between
            tokio::time::advance(seconds(9)).await;
            pair.until(State::Lost).await;
            sleep(seconds(1)).await;
            assert_eq!(only_attempts(&pair, before), 1);
        }
    });
}

/// With the room, and not with the tunnel's next tick.
#[test]
fn what_waited_for_room_leaves_at_once() {
    run(async {
        let mut config = plain("");
        config.keepalive = Some(1);
        let pair = Pair::with(config, Far::new(2, false, MTU));
        // First a handshake waits, then a sign of life
        for kind in [1, 4] {
            pair.wire.lines().full = true;
            pair.wire.lines().sent.clear();
            sleep(Duration::from_millis(2_100)).await;
            assert!(pair.wire.lines().sent.is_empty());
            pair.wire.has_room();
            sleep(Duration::from_millis(1)).await;
            let sent = pair.wire.lines().sent.first().map(|(_, m)| m[0]);
            assert_eq!(sent, Some(kind));
            pair.until(State::Ready).await;
        }
    });
}

/// A socket that takes nothing for a while makes no burst of handshakes, and none comes too soon after a late one.
#[test]
fn handshakes_keep_their_distance_behind_a_full_socket() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().silent = true;
        pair.sift.send(peer(1), b"marble").unwrap();
        pair.until(State::Lost).await;
        let before = pair.wire.lines().sent.len();
        for n in 0..40 {
            pair.wire.lines().full = true;
            sleep(Duration::from_millis(12_000 + 330 * n)).await;
            pair.wire.has_room();
            sleep(seconds(17)).await;
        }
        assert!(only_attempts(&pair, before) > 100);
    });
}

/// Nor do they keep a tunnel that is gone, or bring one back.
#[test]
fn a_handshake_of_the_other_end_is_no_sign_of_life() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().silent = true;
        pair.sift.send(peer(1), b"x").unwrap();
        let start = Instant::now();
        for old in begun(40) {
            pair.wire.deliver(old);
            sleep(Duration::from_millis(990)).await;
            let there = start.elapsed() < health::SILENT;
            assert_eq!(pair.state() == State::Ready, there, "{:?}", start.elapsed());
        }
        assert_eq!(pair.kinds()[2], 0);
    });
}

/// Anyone who saw a handshake can make a cookie for it.
#[test]
fn a_cookie_is_no_sign_of_life() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().busy = true;
        pair.sift.send(peer(1), b"x").unwrap();
        let waited = pair.until(State::Lost).await;
        assert!(waited < seconds(26), "{waited:?}");
        assert!(pair.wire.lines().came.iter().any(|m| message(m) == Some(3)));
        pair.far().busy = false;
        assert!(pair.until(State::Ready).await < seconds(6));
    });
}

#[test]
fn signs_of_life_leave_when_the_config_asks_for_them() {
    run(async {
        for (every, least) in [(None, 0), (Some(10), 9)] {
            let mut config = plain("");
            config.keepalive = every;
            let pair = Pair::with(config, Far::new(2, false, MTU));
            pair.until(State::Ready).await;
            sleep(seconds(1)).await;
            pair.wire.lines().sent.clear();
            sleep(seconds(100)).await;
            let empty = pair
                .wire
                .lines()
                .sent
                .iter()
                .filter(|(_, m)| m.len() == 32)
                .count();
            assert!((least..=least + 2).contains(&empty), "{every:?}: {empty}");
        }
    });
}

#[test]
fn whoever_waits_hears_of_the_loss() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        let mut full = pair.connect(DEAF).await.unwrap();
        pair.far().silent = true;
        let reading = tokio::spawn(async move { stream.read(&mut [0; 9]).await });
        let writing = tokio::spawn(async move { full.write_all(&vec![1; 1 << 20]).await });
        let sift = pair.sift.clone();
        let connecting = tokio::spawn(async move { sift.connect(peer(GONE)).await.map(drop) });
        let sift = pair.sift.clone();
        let name = Name::new("start.example").unwrap();
        // Asked shortly before the loss, or its own time would run out first
        let resolving = tokio::spawn(async move {
            sleep(seconds(24)).await;
            let start = Instant::now();
            let lost = sift.resolve(&name).await.map(drop);
            assert!(start.elapsed() < DNS_TIMEOUT, "it hears of it at once");
            lost
        });
        for lost in [
            reading.await.unwrap().map(drop),
            writing.await.unwrap(),
            connecting.await.unwrap(),
            resolving.await.unwrap(),
        ] {
            assert_eq!(lost.unwrap_err().kind(), ErrorKind::NetworkDown);
        }
        assert_eq!(pair.state(), State::Lost);
    });
}

#[test]
fn one_error_of_the_socket_is_no_loss_and_lasting_ones_are() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        let fail = |kind| {
            let mut lines = pair.wire.lines();
            lines.fails = kind;
            lines.wake();
        };
        fail(Some(ErrorKind::ConnectionReset));
        sleep(Duration::from_millis(500)).await;
        fail(None);
        // A handshake finds out that all is well
        sleep(seconds(30)).await;
        assert!(!watch.has_changed().unwrap());

        fail(Some(ErrorKind::NetworkUnreachable));
        let waited = pair.until(State::Lost).await;
        assert!((seconds(8)..seconds(9)).contains(&waited), "{waited:?}");
        sleep(seconds(60)).await;
        fail(None);
        assert!(pair.until(State::Ready).await < seconds(6));
    });
}

/// This machine left one network and joined another after a while. The socket is still tied to the old address.
#[test]
fn it_comes_back_with_another_address_of_this_machine() {
    run(async {
        let pair = Pair::ready().await;
        sleep(seconds(100)).await;
        assert_eq!(pair.sift.outage(), None);
        {
            let mut lines = pair.wire.lines();
            (lines.moved, lines.unplugged) = (true, true);
        }
        pair.sift.send(peer(1), b"x").unwrap();
        assert!(pair.until(State::Lost).await < seconds(9));
        sleep(seconds(300)).await;
        let outage = pair.sift.outage().unwrap();
        assert!((299..=301).contains(&outage.lasts.as_secs()));
        assert_eq!(outage.socket, Some(ErrorKind::NetworkUnreachable));
        assert_eq!(pair.wire.lines().renewed, []);
        pair.wire.lines().unplugged = false;
        let back = pair.until(State::Ready).await;
        assert!(back < health::RENEW + health::RETRY, "{back:?}");
        assert_eq!(pair.sift.outage(), None);
        // Not again while it works
        sleep(seconds(1000)).await;
        assert_eq!(pair.wire.lines().renewed.len(), 1);
    });
}

/// In the sandbox on Linux the socket cannot be connected anew. As long as the address is the same, nothing needs that.
#[test]
fn a_silent_endpoint_comes_back_to_a_socket_that_stays_as_it_is() {
    run(async {
        let pair = Pair::ready().await;
        pair.wire.lines().forbidden = true;
        pair.far().silent = true;
        pair.sift.send(peer(1), b"x").unwrap();
        pair.until(State::Lost).await;
        let before = pair.kinds()[1];
        sleep(seconds(300)).await;
        let outage = pair.sift.outage().unwrap();
        assert_eq!((outage.socket, outage.fixed), (None, true));
        assert_eq!(pair.wire.lines().refused, 1);
        // Every handshake left all the same
        assert!(pair.kinds()[1] - before >= 50, "{:?}", pair.kinds());
        pair.far().silent = false;
        assert!(pair.until(State::Ready).await < seconds(6));
        assert_eq!(pair.sift.outage(), None);
    });
}

/// Here only a new crawler helps, and whoever can start one has to hear of it.
#[test]
fn a_new_address_is_told_when_the_socket_cannot_take_it() {
    run(async {
        let pair = Pair::ready().await;
        {
            let mut lines = pair.wire.lines();
            (lines.moved, lines.forbidden) = (true, true);
        }
        pair.sift.send(peer(1), b"x").unwrap();
        pair.until(State::Lost).await;
        sleep(seconds(30)).await;
        for _ in 0..10 {
            let outage = pair.sift.outage().unwrap();
            let unreachable = Some(ErrorKind::NetworkUnreachable);
            assert_eq!((outage.socket, outage.fixed), (unreachable, true));
            sleep(seconds(30)).await;
        }
        assert_eq!(pair.wire.lines().refused, 1);
        assert_eq!(pair.state(), State::Lost);
    });
}

/// A busy endpoint answers with a cookie that is worth something from the same source port alone.
#[test]
fn the_source_port_stays_for_a_few_handshakes() {
    run(async {
        let pair = Pair::new();
        pair.far().silent = true;
        sleep(seconds(300)).await;
        let lines = pair.wire.lines();
        for (before, after) in lines.renewed.iter().zip(&lines.renewed[1..]) {
            let between = |(at, _): &&(Instant, Vec<u8>)| (before..after).contains(&at);
            assert!((3..=5).contains(&lines.sent.iter().filter(between).count()));
        }
        assert!(lines.renewed.len() >= 10);
        drop(lines);
        let outage = pair.sift.outage().unwrap();
        assert_eq!((outage.lasts.as_secs(), outage.socket), (300, None));
    });
}

/// The answer to one thing Sift sent was lost, and then nothing passes for 16 s.
#[test]
fn a_gap_of_sixteen_seconds_is_no_loss() {
    run(async {
        let pair = Pair::ready().await;
        let mut watch = pair.sift.state();
        watch.mark_unchanged();
        pair.far().silent = true;
        pair.sift.send(peer(1), b"x").unwrap();
        sleep(seconds(16)).await;
        pair.far().silent = false;
        sleep(seconds(100)).await;
        assert!(!watch.has_changed().unwrap());
    });
}

/// The driver may be in the middle of a turn when the tunnel is dropped.
#[test]
fn a_turn_after_the_end_does_not_open_the_gate_again() {
    run(async {
        let pair = Pair::ready().await;
        let (shared, state) = (pair.sift.shared.clone(), pair.sift.state());
        pair.sift.send(peer(1), b"x").unwrap();
        // The answer, which the driver has just read
        let answer = loop {
            sleep(Duration::from_millis(1)).await;
            let mut lines = pair.wire.lines();
            if lines.came.last().is_some_and(|m| m[0] == 4) {
                break lines.to_sift.pop_back().or(lines.came.pop()).unwrap();
            }
        };
        let before = pair.wire.lines().sent.len();
        let Pair { sift, wire, .. } = pair;
        drop(sift);
        sleep(seconds(30)).await;
        shared.turn();
        assert_eq!(*state.borrow(), State::Lost);
        shared.received(Ok(&answer));
        assert_eq!(*state.borrow(), State::Lost);
        assert_eq!(wire.lines().sent.len(), before);
    });
}

#[test]
fn dropping_it_ends_everything() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        let state = pair.sift.state();
        let Pair { sift, wire, far } = pair;
        drop(sift);
        assert_eq!(*state.borrow(), State::Lost);
        let kind = stream.read(&mut [0; 9]).await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::NetworkDown);
        let before = wire.lines().sent.len();
        sleep(seconds(600)).await;
        assert_eq!(wire.lines().sent.len(), before);
        drop(far);
    });
}

/// Also when nobody reads.
#[test]
fn every_datagram_is_inspected_and_one_can_end_all_sending() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let all = seen.clone();
        pair.sift.inspect(Box::new(move |from, packet| {
            all.lock().unwrap().push((from, packet.to_vec()));
            packet == b"bad"
        }));
        pair.far().answers = Box::new(|to, data| vec![(to, data.to_vec())]);
        for packet in [&b"fine"[..], b"bad"] {
            assert_eq!(pair.state(), State::Ready);
            pair.sift.send(peer(1), packet).unwrap();
            sleep(seconds(1)).await;
        }
        let want = [&b"fine"[..], b"bad"].map(|p| (peer(1).addr(), p.to_vec()));
        assert_eq!(*seen.lock().unwrap(), want);
        assert_eq!(pair.state(), State::Lost);
        assert!(stream.write(b"x").await.is_err());
        let before = pair.wire.lines().sent.len();
        sleep(seconds(600)).await;
        assert_eq!(pair.state(), State::Lost);
        assert_eq!(pair.wire.lines().sent.len(), before);
    });
}

/// By the guard of `egress.forbid`. The driver goes on, and the endpoint would answer.
#[test]
fn a_stopped_tunnel_sends_nothing_more_and_does_not_come_back() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        pair.sift.stop();
        assert_eq!(*pair.sift.state().borrow(), State::Lost);
        let before = pair.wire.lines().sent.len();
        let kind = stream.write(b"x").await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::NetworkDown);
        for _ in 0..60 {
            sleep(seconds(10)).await;
            assert!(pair.sift.send(peer(1), b"x").is_err());
        }
        assert!(pair.connect(ECHO).await.is_err());
        assert_eq!(*pair.sift.state().borrow(), State::Lost);
        assert_eq!(pair.wire.lines().sent.len(), before);
    });
}

// What leaves

/// Everything handed to the outer socket is a WireGuard message, and everything inside is Sift's own: from its address,
/// UDP from its one port or to a name server, or TCP to a peer it asked for.
#[test]
fn nothing_goes_out_beside_the_tunnel() {
    run(async {
        let pair = Pair::ready().await;
        let mark = b"a marble nobody may see outside";
        for i in 0..50 {
            let to = contact(&format!("8.8.8.{i}:{}", 1000 + i));
            pair.sift.send(to, mark).unwrap();
        }
        let mut stream = pair.connect(ECHO).await.unwrap();
        for _ in 0..50 {
            echo(&mut stream, mark).await.unwrap();
        }
        drop(stream);
        assert!(pair.connect(6999).await.is_err());
        pair.far().answers = Box::new(|_, _| Vec::new());
        assert_eq!(resolve(&pair).await, Err(ErrorKind::TimedOut));
        pair.far().silent = true;
        pair.sift.send(peer(1), mark).unwrap();
        sleep(seconds(40)).await;
        pair.far().silent = false;
        sleep(seconds(200)).await;

        let lines = pair.wire.lines();
        assert!(lines.sent.len() > 100);
        for (_, m) in &lines.sent {
            // Sift answers no handshake and gives no cookie, so SPEC 6.2 lists neither
            assert!(matches!(message(m), Some(1 | 4)), "{:?}", &m[..4]);
            for secret in [&mark[..], b"start", b"example"] {
                assert!(!m.windows(secret.len()).any(|w| w == secret));
            }
        }
        drop(lines);
        let port = pair.sift.shared.core().own.port();
        let far = pair.far();
        let mut dns = 0;
        for p in &far.inside {
            let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
            assert_eq!(ip.src_addr(), OWN);
            let to = ip.dst_addr();
            match packet::read(p, to) {
                Inner::Udp {
                    from,
                    port: 53,
                    data,
                } => {
                    assert_ne!(from.port(), port);
                    let name = Name::new("start.example").unwrap();
                    assert_eq!(data[2..], dns::question(0, &name)[2..]);
                    assert!(["10.64.0.1", "10.64.0.2"].contains(&&*to.to_string()));
                    dns += 1;
                }
                Inner::Udp { from, .. } => assert_eq!((from.port(), to.octets()[0]), (port, 8)),
                Inner::Tcp { port, .. } => {
                    assert_eq!(to, Ipv4Addr::new(9, 9, 9, 9));
                    assert!([ECHO, 6999].contains(&port));
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(dns, 4);
    });
}

/// Strangers inside the tunnel get no word out of Sift, not even a refusal.
#[test]
fn nothing_answers_a_stranger() {
    run(async {
        let pair = Pair::ready().await;
        let stream = pair.connect(ECHO).await.unwrap();
        sleep(seconds(1)).await;
        let (own, used) = {
            let core = pair.sift.shared.core();
            (core.own, core.tcp.ports()[0])
        };
        let from: SocketAddrV4 = "8.8.8.8:4000".parse().unwrap();
        let to = |port| SocketAddrV4::new(OWN, port);
        let changed = |at: usize, value: u8, mut p: Vec<u8>| {
            p[at] = value;
            Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
            p
        };
        let segment = |from: SocketAddrV4, port, flags: u8| {
            let mut p = changed(9, 6, packet::udp(from, to(port), &[0; 12]));
            p[24..40].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 1, 0, 0, 0, 0, 0]);
            let (src, dst) = ((*from.ip()).into(), OWN.into());
            TcpPacket::new_unchecked(&mut p[20..]).fill_checksum(&src, &dst);
            p
        };
        let elsewhere = SocketAddrV4::new(Ipv4Addr::new(10, 64, 1, 3), own.port());
        let before = pair.far().inside.len();
        pair.far().inject = vec![
            // A port nobody uses, a ping, a piece, another machine's, an IPv6 packet
            packet::udp(from, to(1000), b"x"),
            changed(9, 1, packet::udp(from, own, &[8, 0, 0, 0])),
            changed(6, 0x20, packet::udp(from, own, b"x")),
            packet::udp(from, elsewhere, b"x"),
            [&[0x60, 0, 0, 0, 0, 0, 59, 1][..], &[0; 32]].concat(),
            // Connections nobody asked for, to a free port and to one in use
            segment(from, 1000, 2),
            segment(from, 1000, 0x10),
            segment(from, used, 2),
            segment("9.9.9.9:6880".parse().unwrap(), used, 0x10),
        ];
        sleep(seconds(5)).await;
        assert_eq!(pair.far().inside.len(), before);
        assert_eq!(pair.recv().await, None);
        assert_eq!(pair.sift.counts().fragments, 1);
        // What is injected does arrive, or none of this would prove anything
        pair.far().inject = vec![packet::udp(from, own, b"marble")];
        assert_eq!(pair.recv().await.unwrap(), b"marble");
        drop(stream);
    });
}

#[test]
fn a_small_mtu_is_kept_both_ways() {
    run(async {
        let pair = Pair::with(plain("MTU = 580"), Far::new(2, false, 1420));
        pair.until(State::Ready).await;
        // Too long for this tunnel: dropped, not cut up
        pair.sift.send(peer(1), &[1; 553]).unwrap();
        assert_eq!(pair.recv().await, None);
        assert_eq!(pair.sift.counts().unsent, 1);
        pair.sift.send(peer(1), &[1; 552]).unwrap();
        assert_eq!(pair.recv().await.unwrap(), [1; 552]);
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, &[7; 3000]).await.unwrap();
        let lines = pair.wire.lines();
        let sent = lines.sent.iter().map(|(_, m)| m.len()).max();
        let came = lines.came.iter().map(Vec::len).max();
        // The peer keeps to it because the handshake of the connection said so
        assert_eq!((sent, came), (Some(580 + 32), Some(580 + 32)));
    });
}

#[test]
fn lengths_are_rounded_up_as_wireguard_does() {
    run(async {
        let pair = Pair::ready().await;
        sleep(seconds(1)).await;
        pair.wire.lines().sent.clear();
        let lengths = [0, 1, 4, 5, 1200];
        for n in lengths {
            pair.sift.send(peer(1), &vec![1; n]).unwrap();
        }
        let lines = std::mem::take(&mut pair.wire.lines().sent);
        let outside: Vec<_> = lines.iter().map(|(_, m)| m.len()).collect();
        assert_eq!(outside, [32, 32, 32, 48, 1232].map(|n| n + 32));
        for n in lengths {
            assert_eq!(pair.recv().await.unwrap().len(), n);
        }
    });
}

#[test]
#[should_panic(expected = "Sift sends nothing this long")]
fn too_long_a_datagram_is_a_mistake() {
    run(async {
        let pair = Pair::ready().await;
        let _ = pair.sift.send(peer(1), &[0; MAX_SENT + 1]);
    });
}

// Datagrams

#[test]
fn datagrams_come_from_one_port_and_say_where_from() {
    run(async {
        let pair = Pair::ready().await;
        let claimed: SocketAddrV4 = "10.0.0.1:7".parse().unwrap();
        pair.far().answers = Box::new(move |to, _| vec![(to, vec![1]), (claimed, vec![2])]);
        pair.sift.send(peer(5), b"x").unwrap();
        assert_eq!(pair.sift.recv().await, (peer(5).addr(), vec![1]));
        // As the network gives it, private or not: the caller has to filter
        assert_eq!(pair.sift.recv().await, (claimed, vec![2]));
        let port = pair.sift.shared.core().own.port();
        // Another run, another port: one is the same by chance once in 16,384 times, four never
        let others: Vec<_> = (0..4).map(|_| Pair::new()).collect();
        let same = |p: &Pair| p.sift.shared.core().own.port() == port;
        assert!(!others.iter().all(same));
        let free = |p: &Pair| p.sift.shared.core().own.port() >= 49152;
        assert!(free(&pair) && others.iter().all(free));
    });
}

#[test]
fn a_dropped_recv_loses_nothing() {
    run(async {
        let pair = Pair::ready().await;
        for _ in 0..20 {
            let short = timeout(Duration::from_millis(1), pair.sift.recv()).await;
            assert!(short.is_err());
        }
        for i in 0..20 {
            pair.sift.send(peer(1), &[i]).unwrap();
        }
        let mut got = Vec::new();
        while got.len() < 20 {
            if let Ok((_, data)) = timeout(Duration::from_millis(1), pair.sift.recv()).await {
                got.extend(data);
            }
        }
        assert_eq!(got, (0..20).collect::<Vec<u8>>());
    });
}

#[test]
fn giant_datagrams_and_too_many_are_dropped() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().answers = Box::new(|to, data| match data {
            [n] => vec![(to, vec![0; MAX_DATAGRAM + usize::from(*n)])],
            _ => vec![(to, vec![0]); INBOX + 7],
        });
        pair.sift.send(peer(1), &[0]).unwrap();
        assert_eq!(pair.recv().await.unwrap().len(), MAX_DATAGRAM);
        pair.sift.send(peer(1), &[1]).unwrap();
        assert_eq!(pair.recv().await, None);
        assert_eq!(pair.sift.counts().unread, 1);
        pair.sift.send(peer(1), b"many").unwrap();
        sleep(seconds(1)).await;
        let mut n = 0;
        while pair.recv().await.is_some() {
            n += 1;
        }
        assert_eq!((n, pair.sift.counts().unread), (INBOX, 8));
    });
}

#[test]
fn two_hundred_a_second_for_five_minutes() {
    run(async {
        let pair = Pair::ready().await;
        let (sift, total) = (pair.sift.clone(), 60_000u32);
        let reading = tokio::spawn(async move {
            for i in 0..total {
                assert_eq!(sift.recv().await.1, i.to_be_bytes());
            }
        });
        for i in 0..total {
            pair.sift.send(peer(1), &i.to_be_bytes()).unwrap();
            sleep(Duration::from_millis(5)).await;
            // Only the record of the test
            if i % 1000 == 0 {
                pair.wire.lines().sent.clear();
                pair.wire.lines().came.clear();
                pair.far().inside.clear();
            }
        }
        timeout(seconds(5), reading).await.unwrap().unwrap();
        assert_eq!(pair.sift.counts(), Counts::default());
        assert_eq!(pair.state(), State::Ready);
    });
}

#[test]
fn a_socket_without_room_holds_little_and_costs_datagrams() {
    run(async {
        let pair = Pair::ready().await;
        // Nothing of these comes back
        pair.far().answers = Box::new(|to, data| match data.len() {
            1000 => vec![(to, vec![1])],
            _ => Vec::new(),
        });
        let mut stream = pair.connect(DEAF).await.unwrap();
        sleep(seconds(1)).await;
        pair.wire.lines().full = true;
        let writing = tokio::spawn(async move { stream.write_all(&[1; 100_000]).await });
        sleep(seconds(1)).await;
        for _ in 0..1000 {
            // Without a word
            pair.sift.send(peer(1), &[0; 1000]).unwrap();
        }
        let waiting = 1000 - pair.sift.counts().unsent as usize;
        let places = link::QUEUE - link::TCP_QUEUE..=link::QUEUE;
        assert!(places.contains(&waiting), "{waiting}");
        pair.wire.has_room();
        let mut got = 0;
        while pair.recv().await.is_some() {
            got += 1;
        }
        assert_eq!(got, waiting);
        assert!(!writing.is_finished());
    });
}

/// TCP waits for room and leaves the datagrams theirs.
/// TCP always has something due while the line is full, but only room helps.
#[test]
fn a_full_socket_does_not_keep_the_driver_busy() {
    run(async {
        let pair = Pair::ready().await;
        let mut streams = Vec::new();
        for _ in 0..200 {
            streams.push(pair.connect(ECHO).await.unwrap());
        }
        pair.wire.lines().full = true;
        for s in &mut streams {
            s.write_all(&[1; 1000]).await.unwrap();
        }
        sleep(seconds(1)).await;
        assert!(!pair.sift.shared.core().link.room());
        let before = pair.wire.lines().polls;
        sleep(seconds(5)).await;
        let polls = pair.wire.lines().polls - before;
        // The tunnel's own ticks, 4 a second
        assert!(polls < 100, "{polls}");
    });
}

/// The peer stopped because nobody read. It hears of the room at once, and not with the tunnel's next tick.
#[test]
fn room_that_reading_makes_is_told_at_once() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ENDLESS).await.unwrap();
        let mut buf = vec![0; 128 * 1024];
        for _ in 0..10 {
            sleep(seconds(1)).await;
            stream.read_exact(&mut buf).await.unwrap();
            let start = Instant::now();
            stream.read_exact(&mut buf[..1]).await.unwrap();
            let took = start.elapsed();
            assert!(took < Duration::from_millis(30), "{took:?}");
        }
    });
}

#[test]
fn connections_wait_for_room() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        pair.wire.lines().full = true;
        for _ in 0..200 {
            pair.sift.send(peer(1), b"x").unwrap();
        }
        stream.write_all(b"marble").await.unwrap();
        // Not at a turn the driver takes anyway
        sleep(Duration::from_millis(3100)).await;
        // It took no place of theirs
        for _ in 200..link::QUEUE {
            pair.sift.send(peer(1), b"x").unwrap();
        }
        assert_eq!(pair.sift.counts().unsent, 0);
        // The driver is done with these before there is room, so that room alone wakes it
        sleep(Duration::from_millis(10)).await;
        pair.wire.has_room();
        let mut back = [0; 6];
        let read = timeout(Duration::from_millis(100), stream.read_exact(&mut back)).await;
        read.expect("sent as soon as there is room").unwrap();
        assert_eq!(&back, b"marble");
    });
}

// Hostile bytes from outside

#[test]
fn a_message_that_comes_twice_counts_once() {
    run(async {
        let pair = Pair::ready().await;
        for i in 0..5 {
            pair.sift.send(peer(1), &[i]).unwrap();
        }
        for i in 0..5 {
            assert_eq!(pair.recv().await.unwrap(), [i]);
        }
        let came = pair.wire.lines().came.clone();
        let before = pair.kinds();
        for m in came.iter().chain(came.iter().rev()) {
            pair.wire.deliver(m.clone());
        }
        // Its own come back to it
        let sent = pair.wire.lines().sent.clone();
        sent.into_iter().for_each(|(_, m)| pair.wire.deliver(m));
        assert_eq!(pair.recv().await, None);
        assert_eq!(pair.kinds(), before);
        assert_eq!(pair.state(), State::Ready);
    });
}

#[test]
fn noise_from_outside_does_no_harm_and_is_no_sign_of_life() {
    run(async {
        let pair = Pair::ready().await;
        pair.sift.send(peer(1), b"x").unwrap();
        assert!(pair.recv().await.is_some());
        let mut rng = Rng::new(3);
        let mut noise = vec![Vec::new(), vec![0], vec![4], vec![4, 0, 0, 0]];
        for len in [31, 32, 64, 92, 148, 1500, 65_000, 65_507, OUTSIDE] {
            for kind in 0..6 {
                let mut m: Vec<u8> = (0..len).map(|_| rng.number() as u8).collect();
                m[..4].copy_from_slice(&[kind, 0, 0, 0]);
                noise.push(m);
            }
        }
        // Real ones with one bit wrong, and cut short
        for m in pair.wire.lines().came.clone() {
            for _ in 0..50 {
                let mut bad = m.clone();
                bad[rng.below(m.len() as u64) as usize] ^= 1 << rng.below(8);
                noise.push(bad);
            }
            noise.push(m[..m.len() - 1].to_vec());
        }
        let before = pair.kinds();
        noise.iter().for_each(|m| pair.wire.deliver(m.clone()));
        assert_eq!(pair.recv().await, None);
        assert_eq!(pair.kinds()[2..4], before[2..4]);
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();

        pair.far().silent = true;
        pair.sift.send(peer(1), b"x").unwrap();
        for _ in 0..26 {
            noise.iter().for_each(|m| pair.wire.deliver(m.clone()));
            sleep(seconds(1)).await;
        }
        assert_eq!(pair.state(), State::Lost);
    });
}

/// Whoever runs the endpoint, or a peer behind it, can put any packet into the tunnel.
#[test]
fn hostile_packets_inside_do_no_harm() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();
        let used = pair.sift.shared.core().tcp.ports()[0];
        let own = pair.sift.shared.core().own;
        // From the last segment Sift sent
        let word = |at: usize| {
            let far = pair.far();
            let last = far.inside.iter().rfind(|p| p[9] == 6).unwrap();
            u32::from_be_bytes(last[at..at + 4].try_into().unwrap())
        };
        let (acked, expected) = (word(24), word(28));
        let mut rng = Rng::new(8);
        for _ in 0..200 {
            let mut packets = Vec::new();
            for _ in 0..50 {
                // To the connection, from its peer: half of them where it waits for something, all with flags,
                // options and bytes left to chance. No reset: one that fits is the peer's right
                let len = 12 + rng.below(60) as usize;
                let from = peer(ECHO).addr();
                let mut p = packet::udp(from, SocketAddrV4::new(OWN, used), &vec![0; len]);
                p[9] = 6;
                p[24..].iter_mut().for_each(|b| *b = rng.number() as u8);
                p[32] = 0x50 + 0x10 * rng.below(4) as u8;
                p[33] &= !4;
                if rng.below(2) == 0 {
                    let near = expected.wrapping_add(rng.below(3000) as u32);
                    p[24..28].copy_from_slice(&near.wrapping_sub(500).to_be_bytes());
                    p[28..32].copy_from_slice(&acked.to_be_bytes());
                }
                Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
                let (src, dst) = ((*from.ip()).into(), OWN.into());
                TcpPacket::new_unchecked(&mut p[20..]).fill_checksum(&src, &dst);
                packets.push(p);
                // Any bytes at all, and a datagram whose header has one byte wrong
                packets.push((0..rng.below(99)).map(|_| rng.number() as u8).collect());
                let mut p = packet::udp(peer(1).addr(), own, b"x");
                p[rng.below(28) as usize] = rng.number() as u8;
                // The library cannot count over a header longer than the packet: that one goes as it is
                if usize::from(p[0] & 15) * 4 <= p.len() {
                    Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
                }
                packets.push(p);
            }
            pair.far().inject = packets;
            sleep(Duration::from_millis(20)).await;
            while timeout(Duration::from_millis(1), pair.sift.recv())
                .await
                .is_ok()
            {}
        }
        assert_eq!(pair.state(), State::Ready);
        drop(stream);
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();
    });
}

// Connections

#[test]
fn a_stream_ends_as_the_other_side_ends_it() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        stream.flush().await.unwrap();
        stream.write_all(b"last").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"last");
        let kind = stream.write(b"x").await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::BrokenPipe);

        let refused = pair.connect(6999).await.err().unwrap();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);

        let mut stream = pair.connect(RESET).await.unwrap();
        stream.write_all(b"x").await.unwrap();
        let kind = stream.read(&mut [0; 9]).await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::ConnectionReset);
        let kind = stream.write(b"x").await.unwrap_err().kind();
        assert_eq!(kind, ErrorKind::ConnectionReset);
    });
}

/// The next message does not wait until the other side has confirmed the one before.
#[test]
fn a_short_message_leaves_at_once() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        sleep(seconds(1)).await;
        let wire = pair.wire.clone();
        wire.lines().sent.clear();
        for byte in 0..3 {
            stream.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert_eq!(wire.lines().sent.len(), 3);
    });
}

#[test]
fn a_long_answer_arrives_whole_through_loss_and_disorder() {
    run(async {
        for (lossy, shuffles) in [(0, false), (0, true), (20, true)] {
            let pair = Pair::ready().await;
            pair.far().lossy = lossy;
            pair.far().shuffles = shuffles;
            let mut stream = pair.connect(FLOOD).await.unwrap();
            let mut got = Vec::new();
            let all = timeout(seconds(900), stream.read_to_end(&mut got)).await;
            all.expect("in time").unwrap();
            assert!(got == flood(), "{lossy} {shuffles}: {}", got.len());
            assert_eq!(pair.state(), State::Ready);
        }
    });
}

#[test]
fn a_peer_that_does_not_read_stops_the_writer() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(DEAF).await.unwrap();
        let mut written = 0;
        while let Ok(n) = timeout(seconds(5), stream.write(&[1; 5000])).await {
            written += n.unwrap();
        }
        // What fits into the memory of both ends
        assert_eq!(written, 32 * 1024 + 4 * 1024);
    });
}

/// A peer that sends without end fills one connection's memory and no more.
#[test]
fn a_reader_that_does_not_read_stops_the_peer() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ENDLESS).await.unwrap();
        sleep(seconds(30)).await;
        let came = || pair.wire.lines().came.iter().map(Vec::len).sum::<usize>();
        let before = came();
        assert!((100 * 1024..200 * 1024).contains(&before), "{before}");
        // And goes on when there is room again
        stream.read_exact(&mut vec![0; 100 * 1024]).await.unwrap();
        sleep(seconds(5)).await;
        assert!(came() > before + 90 * 1024);
    });
}

#[test]
fn a_connection_closes_in_good_order_or_with_a_reset() {
    run(async {
        let pair = Pair::ready().await;
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();
        drop(stream);
        sleep(seconds(1)).await;
        assert_eq!(pair.far().states(ECHO), [TcpState::Closed]);
        assert_eq!(pair.connections(), 0);

        // Something came that nobody read, or still comes
        for port in [FLOOD, ENDLESS] {
            let stream = pair.connect(port).await.unwrap();
            sleep(Duration::from_millis(200)).await;
            drop(stream);
            sleep(Duration::from_millis(200)).await;
            assert_eq!(pair.far().states(port), [TcpState::Closed]);
            assert_eq!(pair.connections(), 0);
        }

        // A peer that never closes is reset after a while
        let stream = pair.connect(DEAF).await.unwrap();
        sleep(Duration::from_millis(100)).await;
        drop(stream);
        sleep(seconds(1)).await;
        assert_eq!(pair.far().states(DEAF), [TcpState::CloseWait]);
        assert_eq!(pair.connections(), 1);
        sleep(Duration::from_millis(1500)).await;
        assert_eq!(pair.far().states(DEAF), [TcpState::Closed]);
        assert_eq!(pair.connections(), 0);
    });
}

#[test]
fn an_attempt_given_up_leaves_nothing() {
    run(async {
        let pair = Pair::ready().await;
        let gave_up = timeout(seconds(2), pair.sift.connect(peer(GONE))).await;
        assert!(gave_up.is_err());
        assert_eq!(pair.connections(), 0);
        // SPEC 6.4: a dead peer costs two of these within the 2 s
        let far = pair.far();
        let tcp = |p: &&Vec<u8>| p[9] == u8::from(IpProtocol::Tcp);
        assert_eq!(far.inside.iter().filter(tcp).count(), 2);
    });
}

#[test]
fn five_hundred_and_twelve_connections_at_once() {
    many_connections(0);
}

#[test]
fn five_hundred_and_twelve_connections_at_once_with_loss() {
    many_connections(50);
}

fn many_connections(lossy: u64) {
    run(async move {
        let pair = Pair::ready().await;
        pair.far().lossy = lossy;
        let all_there = Arc::new(tokio::sync::Barrier::new(MAX_CONNECTIONS + 1));
        let done = Arc::new(tokio::sync::Barrier::new(MAX_CONNECTIONS + 1));
        let mut tasks = Vec::new();
        for i in 0..MAX_CONNECTIONS {
            let (sift, all_there, done) = (pair.sift.clone(), all_there.clone(), done.clone());
            tasks.push(tokio::spawn(async move {
                let to = contact(&format!("9.9.{}.{}:{ECHO}", i / 256, i % 256));
                let mut stream = sift.connect(to).await.unwrap();
                all_there.wait().await;
                for round in 0..5 {
                    let data: Vec<u8> = (0..4000).map(|n| (n * 7 + i + round) as u8).collect();
                    echo(&mut stream, &data).await.unwrap();
                }
                done.wait().await;
            }));
        }
        timeout(seconds(200), all_there.wait()).await.unwrap();
        assert_eq!(pair.connections(), MAX_CONNECTIONS);
        let one_more = pair.connect(ECHO).await.err().unwrap();
        assert_eq!(one_more.kind(), ErrorKind::QuotaExceeded);
        timeout(seconds(200), done.wait()).await.unwrap();
        for t in tasks {
            t.await.unwrap();
        }
        // Those that are only being closed make way
        let mut stream = pair.connect(ECHO).await.unwrap();
        echo(&mut stream, b"marble").await.unwrap();
        sleep(seconds(3)).await;
        assert_eq!(pair.connections(), 1);
        assert_eq!(pair.state(), State::Ready);
    });
}

// Names

/// Answers a question with one address.
fn dns_reply(question: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut out = question.to_vec();
    (out[2], out[3]) = (0x81, 0x80);
    out[7] = 1;
    out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    out.extend(ip);
    out
}

async fn resolve(pair: &Pair) -> Result<Vec<Ipv4Addr>, ErrorKind> {
    let name = Name::new("start.example").unwrap();
    pair.sift.resolve(&name).await.map_err(|e| e.kind())
}

#[test]
fn names_are_looked_up_at_the_owners_servers() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().answers = Box::new(|to, data| {
            assert_eq!(to.to_string(), "10.64.0.1:53");
            vec![(to, dns_reply(data, [192, 0, 2, 1]))]
        });
        assert_eq!(resolve(&pair).await, Ok(vec![Ipv4Addr::new(192, 0, 2, 1)]));

        // No such name: the next server is not asked
        pair.far().answers = Box::new(|to, data| {
            assert_eq!(to.to_string(), "10.64.0.1:53");
            let mut no = dns_reply(data, [0; 4]);
            no[3] = 0x83;
            vec![(to, no)]
        });
        assert_eq!(resolve(&pair).await, Err(ErrorKind::NotFound));

        // The first cannot say
        pair.far().answers = Box::new(|to, data| {
            let mut reply = dns_reply(data, [192, 0, 2, 2]);
            if to.ip().octets()[3] == 1 {
                reply[3] = 0x82;
            }
            vec![(to, reply)]
        });
        assert_eq!(resolve(&pair).await, Ok(vec![Ipv4Addr::new(192, 0, 2, 2)]));

        // None answers: two servers, twice, 2 s each
        pair.far().answers = Box::new(|_, _| Vec::new());
        let start = Instant::now();
        assert_eq!(resolve(&pair).await, Err(ErrorKind::TimedOut));
        assert_eq!(start.elapsed().as_secs(), 8);
        assert!(pair.sift.shared.core().asks.is_empty());
        // None of it is a datagram for `recv`
        assert_eq!(pair.recv().await, None);
    });
}

/// An answer sets its port free. Whoever asks next may get the same one before the first has read its answer.
#[test]
fn one_question_does_not_take_back_another() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().answers = Box::new(|to, data| vec![(to, dns_reply(data, [192, 0, 2, 1]))]);
        let name = Name::new("start.example").unwrap();
        let mut first = Box::pin(pair.sift.ask(pair.sift.dns[0], &name));
        assert!(timeout(Duration::ZERO, &mut first).await.is_err());
        let taken = {
            let core = pair.sift.shared.core();
            *core.asks.first_key_value().unwrap().0
        };
        sleep(seconds(1)).await;
        assert!(pair.sift.shared.core().asks.is_empty());
        let (tell, mut told) = oneshot::channel();
        let second = Ask {
            nth: 2,
            id: 0,
            name: name.clone(),
            server: pair.sift.dns[0].addr(),
            tell,
        };
        pair.sift.shared.core().asks.insert(taken, second);
        let found = vec![Ipv4Addr::new(192, 0, 2, 1)];
        assert_eq!(first.await.unwrap(), Answer::Addresses(found));
        assert!(pair.sift.shared.core().asks.contains_key(&taken));
        assert_eq!(told.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        // Each has a number of its own
        assert_eq!(pair.sift.shared.core().asked, 1);
        resolve(&pair).await.unwrap();
        assert_eq!(pair.sift.shared.core().asked, 2);
    });
}

#[test]
fn a_made_up_answer_does_not_stand_in_the_way() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().answers = Box::new(|to, data| {
            let bad = dns_reply(data, [6, 6, 6, 6]);
            let mut other_id = bad.clone();
            other_id[0] ^= 1;
            let other_place = SocketAddrV4::new(Ipv4Addr::new(6, 6, 6, 6), 53);
            let other_port = SocketAddrV4::new(*to.ip(), 54);
            vec![
                (to, other_id),
                (to, vec![0; 3]),
                (other_place, bad.clone()),
                (other_port, bad),
                (to, dns_reply(data, [192, 0, 2, 1])),
            ]
        });
        assert_eq!(resolve(&pair).await, Ok(vec![Ipv4Addr::new(192, 0, 2, 1)]));
    });
}

#[test]
fn only_so_many_names_at_once_and_none_without_a_server() {
    run(async {
        let pair = Pair::ready().await;
        pair.far().answers = Box::new(|_, _| Vec::new());
        let asking: Vec<_> = (0..ASKS)
            .map(|_| {
                let sift = pair.sift.clone();
                tokio::spawn(async move { sift.resolve(&Name::new("a.example").unwrap()).await })
            })
            .collect();
        sleep(seconds(1)).await;
        assert_eq!(resolve(&pair).await, Err(ErrorKind::QuotaExceeded));
        // Given up, they leave nothing
        asking.iter().for_each(JoinHandle::abort);
        sleep(Duration::from_millis(10)).await;
        assert!(pair.sift.shared.core().asks.is_empty());

        let pair = Pair::with(plain(""), Far::new(2, false, MTU));
        pair.until(State::Ready).await;
        let before = pair.far().inside.len();
        assert_eq!(resolve(&pair).await, Err(ErrorKind::Unsupported));
        assert_eq!(pair.far().inside.len(), before);
    });
}
