//! The `socks5` way out (SPEC 6.4): one proxy of the owner's. Datagrams go through its relay (UDP ASSOCIATE), connections
//! through CONNECT, and nothing goes anywhere else: every socket here is told the proxy's address or the relay's, and the
//! relay is at the proxy's address (`sift_wire::socks`).
//!
//! Ready means that the proxy has set up a relay and holds the connection it was asked on, which RFC 1928 ties the relay
//! to. When that connection ends, or nothing comes back from the relay for 20 s, all sending stops and Sift asks for
//! a new relay, with growing pauses. No packet is sent to find out whether the proxy is still there.
//!
//! What reaches the proxy is not encrypted, the user name and password included.

use crate::{
    gate::{Lost, Outage, State},
    guard::{Guarded, KEPT},
    system::{Stream, System},
    transport::{Inspect, Transport},
};
use sift_wire::{
    addr::Contact,
    dns::Name,
    socks::{self, Bad, Follows, Login, Proxy, Refusal, Relay, To},
};
use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddrV4,
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};

/// Waiting times. A test has shorter ones, since it runs on the system's clock.
#[derive(Clone, Copy)]
struct Times {
    /// How long the relay may give nothing back after it was given something. Of 200 nodes a second some always answer.
    silence: Duration,
    /// For everything from the first packet to the proxy to its relay.
    setup: Duration,
    /// Before the first new try.
    pause: Duration,
    /// After a no a relay has to stand this long before the pauses begin anew.
    steady: Duration,
}

const TIMES: Times = Times {
    silence: Duration::from_secs(20),
    setup: Duration::from_secs(10),
    pause: Duration::from_secs(1),
    steady: LONGEST_AFTER_NO,
};
/// The longest pauses there are. An answer that was a no will most likely stay one, and some proxies lock an account after a
/// few wrong passwords.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_AFTER_NO: Duration = Duration::from_secs(600);

/// What is wrong with the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// No connection to it. [`Socks::outage`] has what the system says.
    Unreachable,
    /// It took too long to set up the relay, or the relay gives nothing back.
    Silent,
    /// It ended the connection that the relay hangs on.
    Closed,
    /// It does not take the user name and password, or wants one and there is none.
    Login,
    /// It does not relay datagrams.
    NoDatagrams,
    /// It gave no relay for datagrams, and no reason that would last.
    Refused,
    /// It wants the datagrams at another address than its own.
    Relay,
    /// It does not speak SOCKS5.
    Nonsense,
}

impl Trouble {
    /// Whether the proxy said no, or something that amounts to it.
    fn is_no(self) -> bool {
        use Trouble::*;
        matches!(self, Login | NoDatagrams | Relay | Nonsense)
    }
}

/// How long to wait before the next try, after `failed` in a row that came to nothing.
fn pause(first: Duration, failed: u32, trouble: Trouble) -> Duration {
    let longest = match trouble.is_no() {
        true => LONGEST_AFTER_NO,
        false => LONGEST_PAUSE,
    };
    let longer = 1u32.checked_shl(failed).unwrap_or(u32::MAX);
    first.saturating_mul(longer).min(longest)
}

/// The tries that came to nothing, or to a relay that did not last.
#[derive(Default)]
struct Tries {
    failed: u32,
    /// One of them ended with a no.
    refused: bool,
}

impl Tries {
    /// How long to wait after this one. `worked` is how long its relay stood, if there was one and it gave something back.
    ///
    /// Such a relay lets the pauses begin anew. Not so after a no, its own or one before: a proxy that takes the login for
    /// the relay and refuses it for the peers would else get it every second. Then it has to have stood for `steady`.
    fn pause(&mut self, times: &Times, worked: Option<Duration>, trouble: Trouble) -> Duration {
        let refused = self.refused || trouble.is_no();
        if worked.is_some_and(|stood| !refused || stood >= times.steady) {
            *self = Self::default();
        }
        let pause = pause(times.pause, self.failed, trouble);
        self.failed = self.failed.saturating_add(1);
        self.refused |= trouble.is_no();
        pause
    }
}

/// Dropping it ends everything.
///
/// Somebody has to call `recv` all the time: an answer that nobody reads is neither shown to the guard nor heard as a sign
/// of the relay, which then counts as silent.
pub struct Socks {
    shared: Arc<Shared>,
    driver: JoinHandle<()>,
}

struct Shared {
    system: Arc<System>,
    times: Times,
    proxy: Proxy,
    login: Option<Login>,
    relayed: Arc<Relayed>,
    trouble: watch::Sender<Option<Trouble>>,
    /// Locked before everything else, and while a relay is taken into use or given up for a refused login.
    turn: Mutex<Turn>,
    look: Notify,
    /// Held by the one connection that tries the login, until the proxy took it from one.
    first: tokio::sync::Mutex<()>,
}

/// Which relay it is.
#[derive(Default)]
struct Turn {
    /// How many there have been.
    number: u64,
    /// The proxy did not take the login on some connection since. So it is wrong by now, and must not be sent again and
    /// again.
    rejected: bool,
    /// It took the login on one.
    taken: bool,
}

/// What goes through the relay, and what is known of it.
#[derive(Default)]
struct Relayed {
    now: Mutex<Now>,
    guard: OnceLock<Inspect>,
}

#[derive(Default)]
struct Now {
    /// The last one there was, also during a loss: what still comes from it has to be inspected.
    relay: Option<Relay>,
    /// Those before it, and when each was replaced. For [`KEPT`] an answer through them is still shown to the guard, which
    /// believes it as long, but it is no sign of the relay in use.
    before: Vec<(Relay, Instant)>,
    /// When the first datagram was sent since the last one came.
    waits: Option<Instant>,
    /// Whether this relay ever gave something back.
    works: bool,
}

impl Now {
    fn replace(&mut self, relay: Relay) {
        let mut before = std::mem::take(&mut self.before);
        before.retain(|(_, at)| at.elapsed() < KEPT);
        before.extend(self.relay.map(|old| (old, Instant::now())));
        *self = Self {
            relay: Some(relay),
            before,
            ..Self::default()
        };
    }

    fn open<'a>(&self, from: SocketAddrV4, packet: &'a [u8]) -> Option<(SocketAddrV4, &'a [u8])> {
        (self.relay?.addr() == from).then(|| socks::open(packet))?
    }
}

impl Relayed {
    /// Held only for a moment, and nothing but the gate is locked meanwhile.
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().expect("no panic while it was held")
    }

    /// Sends something to the relay. Until that is done no other relay takes its place, and no answer to something earlier
    /// stops the clock that starts here.
    fn send(&self, send: impl FnOnce(Relay) -> Result<(), Lost>) -> Result<(), Lost> {
        let mut now = self.now();
        let relay = now.relay.ok_or(Lost)?;
        now.waits.get_or_insert_with(Instant::now);
        send(relay)
    }

    /// What the relay passes on, and from whom as it says. Nothing that came from another address.
    fn open<'a>(&self, from: SocketAddrV4, packet: &'a [u8]) -> Option<(SocketAddrV4, &'a [u8])> {
        self.now().open(from, packet)
    }

    /// Sees each datagram as it arrives, also one that nobody else gets to see. True ends all sending.
    fn sees(&self, from: SocketAddrV4, packet: &[u8]) -> bool {
        let mut now = self.now();
        let (source, data) = if let Some(opened) = now.open(from, packet) {
            now.waits = None;
            now.works = true;
            opened
        } else {
            let mut before = now.before.iter();
            let late = before.any(|(relay, at)| relay.addr() == from && at.elapsed() < KEPT);
            let Some(opened) = late.then(|| socks::open(packet)).flatten() else {
                return false;
            };
            opened
        };
        drop(now);
        self.guard.get().is_some_and(|look| look(source, data))
    }
}

/// Why something that was asked of the proxy did not come about.
#[derive(Debug)]
enum Failed {
    Io(io::Error),
    Bad(Bad),
}

impl From<io::Error> for Failed {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Bad> for Failed {
    fn from(bad: Bad) -> Self {
        Self::Bad(bad)
    }
}

impl From<Failed> for Trouble {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Io(_) => Trouble::Closed,
            Failed::Bad(Bad::Nonsense) => Trouble::Nonsense,
            Failed::Bad(Bad::Login) => Trouble::Login,
            Failed::Bad(Bad::Refused(Refusal::Rules | Refusal::Unsupported)) => {
                Trouble::NoDatagrams
            }
            // A general failure among them: the proxy may be busy
            Failed::Bad(Bad::Refused(_)) => Trouble::Refused,
        }
    }
}

/// For whoever wanted a connection. Without an address.
impl From<Failed> for io::Error {
    fn from(failed: Failed) -> Self {
        use io::ErrorKind::*;
        let bad = match failed {
            Failed::Io(e) => return e,
            Failed::Bad(bad) => bad,
        };
        let kind = match bad {
            Bad::Nonsense => InvalidData,
            Bad::Login => PermissionDenied,
            Bad::Refused(why) => match why {
                Refusal::Rules => PermissionDenied,
                Refusal::NoNetwork => NetworkUnreachable,
                Refusal::NoHost => HostUnreachable,
                Refusal::Connection => ConnectionRefused,
                Refusal::TimedOut => TimedOut,
                Refusal::Unsupported => Unsupported,
                Refusal::Other => Other,
            },
        };
        kind.into()
    }
}

impl Socks {
    /// Opens the socket for datagrams and begins to ask the proxy for its relay. Lost until there is one.
    pub async fn open(proxy: Proxy, login: Option<Login>) -> io::Result<Self> {
        Self::over(proxy, login, TIMES).await
    }

    async fn over(proxy: Proxy, login: Option<Login>, times: Times) -> io::Result<Self> {
        let system = Arc::new(System::open().await?);
        let relayed = Arc::new(Relayed::default());
        let sees = relayed.clone();
        system.inspect(Box::new(move |from, packet| sees.sees(from, packet)));
        let shared = Arc::new(Shared {
            system,
            times,
            proxy,
            login,
            relayed,
            trouble: watch::Sender::new(None),
            turn: Mutex::default(),
            look: Notify::new(),
            first: tokio::sync::Mutex::default(),
        });
        let driver = tokio::spawn(shared.clone().drive());
        Ok(Self { shared, driver })
    }

    /// Whose it is, for the filter of addresses: nobody who names nodes or peers may have Sift send to it.
    pub fn proxy(&self) -> Proxy {
        self.shared.proxy
    }

    /// What is wrong, as long as the way out is lost for it; it is there before the state says so. None before the first try
    /// has ended.
    pub fn trouble(&self) -> watch::Receiver<Option<Trouble>> {
        self.shared.trouble.subscribe()
    }

    /// How long this way out has been lost, and what the system says of the last try to reach the proxy. `None` while it is
    /// there.
    pub fn outage(&self) -> Option<Outage> {
        self.shared.system.outage()
    }

    /// Opens a connection to a host of the owner's config, whose name the proxy looks up (SPEC 6.5).
    pub async fn connect_name(&self, to: &Name, port: u16) -> io::Result<Stream> {
        self.shared.connect(To::Name(to, port)).await
    }

    fn send_to(&self, to: To, packet: &[u8]) -> Result<(), Lost> {
        let (system, front) = (&self.shared.system, socks::front(to));
        let relayed = &self.shared.relayed;
        relayed.send(|relay| system.send_behind(relay.addr(), &front, packet))
    }
}

impl Guarded<Socks> {
    /// Asks a node of the owner's config by its name, which the proxy looks up (SPEC 6.5). Its answer says from which address
    /// it comes: a stranger's claim, like every address.
    pub fn send_name(&self, to: &Name, port: u16, packet: &[u8]) -> Result<(), Lost> {
        self.ask(None, packet, |way| way.send_to(To::Name(to, port), packet))
    }
}

impl Shared {
    fn turn(&self) -> MutexGuard<'_, Turn> {
        self.turn.lock().expect("no panic while it was held")
    }

    /// Runs until all sending is ended for good.
    async fn drive(self: Arc<Self>) {
        let mut tries = Tries::default();
        loop {
            let asked = timeout(self.times.setup, self.associate()).await;
            let mut worked = None;
            let (trouble, why) = match asked {
                Ok(Ok((mut control, relay))) => {
                    self.begin(relay);
                    let begun = Instant::now();
                    let trouble = self.hold(&mut control).await;
                    self.lose(trouble, None);
                    worked = self.relayed.now().works.then(|| begun.elapsed());
                    (trouble, None)
                }
                Ok(Err(e)) => e,
                Err(_) => (Trouble::Silent, None),
            };
            self.lose(trouble, why);
            if self.system.stopped() {
                return;
            }
            sleep(tries.pause(&self.times, worked, trouble)).await;
        }
    }

    /// Asks for a relay. The connection has to be kept for as long as it is used.
    async fn associate(&self) -> Result<(Stream, Relay), (Trouble, Option<io::ErrorKind>)> {
        let control = self.system.control(self.proxy.addr()).await;
        let mut control = control.map_err(|e| (Trouble::Unreachable, Some(e.kind())))?;
        let asked = async {
            self.greet(&mut control).await?;
            write_all(&mut control, &socks::ASSOCIATE).await?;
            answer(&mut control).await
        };
        let bound = asked.await.map_err(|failed| (failed.into(), None))?;
        let relay = bound.and_then(|bound| self.proxy.relay(bound));
        Ok((control, relay.ok_or((Trouble::Relay, None))?))
    }

    /// Up to the point where something can be asked for.
    async fn greet(&self, stream: &mut Stream) -> Result<(), Failed> {
        write_all(stream, socks::greeting(self.login.is_some())).await?;
        let wants = socks::wants_login(read(stream).await?, self.login.is_some())?;
        if let Some(login) = self.login.as_ref().filter(|_| wants) {
            write_all(stream, login.message()).await?;
            socks::logged_in(read(stream).await?)?;
        }
        Ok(())
    }

    fn begin(&self, relay: Relay) {
        let mut turn = self.turn();
        // What the last relay sent belongs to questions from before the loss
        self.system.forget();
        self.relayed.now().replace(relay);
        *turn = Turn {
            number: turn.number + 1,
            ..Turn::default()
        };
        self.trouble.send_replace(None);
        self.system.ready();
    }

    fn lose(&self, trouble: Trouble, why: Option<io::ErrorKind>) {
        if !self.system.stopped() {
            let news = |t: &mut Option<Trouble>| t.replace(trouble) != Some(trouble);
            self.trouble.send_if_modified(news);
        }
        self.system.lose(why);
    }

    /// The login was refused on a connection that was begun with the relay of this number. When this returns nothing is sent
    /// any more. It says nothing of a later relay, for which the proxy took the login again.
    fn refused(&self, number: u64) {
        let mut turn = self.turn();
        if turn.number == number {
            turn.rejected = true;
            self.lose(Trouble::Login, None);
            self.look.notify_one();
        }
    }

    /// Waits until something is wrong.
    async fn hold(&self, control: &mut Stream) -> Trouble {
        loop {
            let since = self.relayed.now().waits;
            let due = since.unwrap_or_else(Instant::now) + self.times.silence;
            let (mut due, mut look) = (pin!(sleep_until(due)), pin!(self.look.notified()));
            let news = poll_fn(|cx| {
                let mut byte = [0];
                let mut into = ReadBuf::new(&mut byte);
                if let Poll::Ready(got) = Pin::new(&mut *control).poll_read(cx, &mut into) {
                    // Nothing more is to come here (RFC 1928)
                    let said_something = got.is_ok() && !into.filled().is_empty();
                    return Poll::Ready(Some(match said_something {
                        true => Trouble::Nonsense,
                        false => Trouble::Closed,
                    }));
                }
                match look.as_mut().poll(cx).is_ready() || due.as_mut().poll(cx).is_ready() {
                    true => Poll::Ready(None),
                    false => Poll::Pending,
                }
            });
            if let Some(trouble) = news.await {
                return trouble;
            }
            if self.turn().rejected {
                return Trouble::Login;
            }
            let waits = self.relayed.now().waits;
            if waits.is_some_and(|since| since.elapsed() >= self.times.silence) {
                return Trouble::Silent;
            }
        }
    }

    /// None if the proxy took the login from a peer's connection since there is this relay, or there is no login. Else this
    /// connection is the only one that tries it, for as long as what comes back is held.
    async fn alone(&self) -> io::Result<Option<tokio::sync::MutexGuard<'_, ()>>> {
        let number = {
            let turn = self.turn();
            if self.login.is_none() || turn.taken {
                return Ok(None);
            }
            turn.number
        };
        let first = self.first.lock().await;
        let turn = self.turn();
        // A loss while it waited closes this one like all others
        match turn.number == number {
            true => Ok((!turn.taken).then_some(first)),
            false => Err(Lost.into()),
        }
    }

    async fn connect(&self, to: To<'_>) -> io::Result<Stream> {
        let alone = self.alone().await?;
        let mut stream = self.system.connect(self.proxy.addr()).await.map_err(|e| {
            // Else it would look as if the peer had refused
            match e.kind() {
                io::ErrorKind::ConnectionRefused => io::ErrorKind::NetworkUnreachable.into(),
                _ => e,
            }
        })?;
        // Of the relay in use now. A loss from here on breaks the connection, so what is read on it is about this one
        let number = self.turn().number;
        let asked = async {
            self.greet(&mut stream).await?;
            {
                let mut turn = self.turn();
                turn.taken |= turn.number == number;
            }
            drop(alone);
            write_all(&mut stream, &socks::connect(to)).await?;
            answer(&mut stream).await
        };
        let asked = asked.await;
        if matches!(asked, Err(Failed::Bad(Bad::Login))) {
            self.refused(number);
        }
        asked?;
        Ok(stream)
    }
}

/// Reads an answer to its last byte and not further: what follows belongs to the other end. Gives the address in it, if it
/// is one Sift can use.
async fn answer(stream: &mut Stream) -> Result<Option<SocketAddrV4>, Failed> {
    let rest = match socks::answer(read(stream).await?)? {
        Follows::Address => return Ok(Some(socks::bound(read(stream).await?))),
        Follows::Other(n) => n,
        Follows::Name => {
            let [n] = read(stream).await?;
            usize::from(n) + 2
        }
    };
    read_exact(stream, &mut [0; 257][..rest]).await?;
    Ok(None)
}

async fn read<const N: usize>(stream: &mut Stream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    read_exact(stream, &mut bytes).await?;
    Ok(bytes)
}

async fn read_exact(stream: &mut Stream, bytes: &mut [u8]) -> io::Result<()> {
    let mut into = ReadBuf::new(bytes);
    while into.remaining() > 0 {
        let before = into.filled().len();
        poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, &mut into)).await?;
        if into.filled().len() == before {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(())
}

async fn write_all(stream: &mut Stream, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, bytes)).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

impl Transport for Socks {
    type Stream = Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.send_to(To::Address { of: to }, packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        loop {
            let (from, packet) = self.shared.system.recv().await;
            if let Some((source, data)) = self.shared.relayed.open(from, &packet) {
                return (source, data.to_vec());
            }
        }
    }

    async fn connect(&self, to: Contact) -> io::Result<Stream> {
        self.shared.connect(To::Address { of: to }).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.shared.system.state()
    }

    fn stop(&self) {
        self.shared.system.stop();
    }

    fn inspect(&self, by: Inspect) {
        let set = self.shared.relayed.guard.set(by);
        assert!(set.is_ok(), "there is one already");
    }
}

impl Drop for Socks {
    fn drop(&mut self) {
        self.driver.abort();
        self.shared.system.stop();
    }
}

#[cfg(test)]
pub(crate) mod tests;
