//! Gets one file from a web server that the program names, through the way out (SPEC 6.2, rows 8 and 9; 6.7).
//!
//! ```text
//! fetch -> Named (the name is looked up inside the way out) -> Secure (TLS, by rustls) -> sift_wire::http
//! ```
//!
//! TLS keeps others from seeing which file it is, and from handing out another one unnoticed. It does not say that a file
//! may be used: only its signature does, and that is looked at in the other process.
//!
//! No connection knows of an earlier one: no cookie, no ticket, no session, no mark that the host gave. Nothing here reads
//! the environment, so no proxy but the owner's is ever used, and no key is written down for a debugger.

use crate::{
    direct::Direct, gate::State, guard::Guarded, socks::Socks, transport::Transport,
    wireguard::Wireguard,
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore,
    client::Resumption,
    crypto::{
        CryptoProvider,
        ring::kx_group::{SECP256R1, SECP384R1, X25519},
    },
    pki_types::{ServerName, UnixTime},
    time_provider::TimeProvider,
    version::{TLS12, TLS13},
};
use sift_wire::{
    addr::{Contact, Filter},
    dns::Name,
    http::{self, Answer, Bad, Day, Step, Target},
};
use std::{
    fmt,
    future::{Future, poll_fn},
    io::{self, Read, Write},
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::timeout,
};

/// How long nothing may happen: until a connection is there, and between one piece and the next, in either direction.
pub const STALL: Duration = Duration::from_secs(10);
/// How often a host may send Sift on. That of the releases does it once (2026-12-27).
pub const MOVES: usize = 3;
/// Addresses of one name that are tried.
pub const ADDRESSES: usize = 3;
/// What is read at once.
const PIECE: usize = 16 << 10;

/// A web server that the program names. A redirect can choose one of these and make none.
#[derive(Clone, PartialEq, Eq)]
pub struct Host {
    pub name: Name,
    pub port: u16,
}

/// A file that the program names. Nothing else is ever asked for.
pub struct File {
    /// The first is asked, and may send Sift on to any of them.
    pub hosts: Vec<Host>,
    pub target: Target,
    /// Its longest length.
    pub most: usize,
    /// For everything together, redirects included.
    pub time: Duration,
}

#[derive(PartialEq, Eq)]
pub enum Got {
    /// Bytes that anybody can have written, until their signature was checked.
    File(Vec<u8>),
    /// It is no newer than the day that was asked with.
    NotNewer,
}

impl fmt::Debug for Got {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Got::File(_) => "File",
            Got::NotNewer => "NotNewer",
        })
    }
}

/// Why there is no file. None of these has room for what a host said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// The way out was not there, or was lost on the way, however short.
    Lost,
    /// The name has no address that may be asked, or nobody said.
    NoAddress,
    /// There was no connection to it.
    Unreachable,
    /// Nothing happened for [`STALL`], or all of it took too long.
    Slow,
    /// The certificate is not for this host, not valid now, or from nobody Sift knows.
    Certificate,
    /// No TLS of 1.2 or later came about, or it broke.
    Tls,
    /// The answer is no HTTP that has one meaning, or has too much around the file.
    Nonsense,
    TooLarge,
    /// The host does not give it.
    Refused,
    /// The connection ended before the file did.
    Cut,
    /// It was sent on to a place that is not among the file's hosts, or not by HTTPS.
    Elsewhere,
    /// It was sent on more than [`MOVES`] times.
    TooOften,
}

impl From<Bad> for Failed {
    fn from(bad: Bad) -> Self {
        match bad {
            Bad::Nonsense | Bad::LongHead => Failed::Nonsense,
            Bad::TooLarge => Failed::TooLarge,
            Bad::Refused => Failed::Refused,
            Bad::Cut => Failed::Cut,
        }
    }
}

/// `else_` unless the way out is what failed.
fn or_lost(e: &io::Error, else_: Failed) -> Failed {
    match e.kind() {
        io::ErrorKind::NetworkDown => Failed::Lost,
        _ => else_,
    }
}

/// A way out that can connect to a host by its name. No name is looked up beside the way out (SPEC 6.5).
pub trait Named: Transport {
    /// `filter` sees every address that Sift itself connects to. Behind a proxy there is none.
    fn open(
        &self,
        host: &Host,
        filter: &Filter,
    ) -> impl Future<Output = Result<Self::Stream, Failed>> + Send;
}

/// Tries the addresses that a lookup gave, one after the other.
pub(crate) async fn first<T: Transport>(
    way: &T,
    found: io::Result<Vec<Contact>>,
) -> Result<T::Stream, Failed> {
    let found = found.map_err(|e| or_lost(&e, Failed::NoAddress))?;
    let mut failed = Failed::NoAddress;
    for contact in found.into_iter().take(ADDRESSES) {
        failed = match connected(way.connect(contact)).await {
            Ok(stream) => return Ok(stream),
            Err(Failed::Lost) => return Err(Failed::Lost),
            Err(other) => other,
        }
    }
    Err(failed)
}

async fn connected<S>(connecting: impl Future<Output = io::Result<S>>) -> Result<S, Failed> {
    let tried = timeout(STALL, connecting).await.map_err(|_| Failed::Slow)?;
    tried.map_err(|e| or_lost(&e, Failed::Unreachable))
}

impl Named for Direct {
    async fn open(&self, host: &Host, filter: &Filter) -> Result<Self::Stream, Failed> {
        let found = self.resolve(&host.name, host.port, filter).await;
        first(self, found).await
    }
}

impl Named for Wireguard {
    async fn open(&self, host: &Host, filter: &Filter) -> Result<Self::Stream, Failed> {
        let found = self.resolve(&host.name, host.port, filter).await;
        first(self, found).await
    }
}

impl Named for Socks {
    /// The proxy looks the name up.
    async fn open(&self, host: &Host, _: &Filter) -> Result<Self::Stream, Failed> {
        connected(self.connect_name(&host.name, host.port)).await
    }
}

/// The second guard has ended all sending in the way out itself, once it has.
impl<T: Named> Named for Guarded<T> {
    async fn open(&self, host: &Host, filter: &Filter) -> Result<Self::Stream, Failed> {
        self.way().open(host, filter).await
    }
}

/// The time by which certificates are judged.
#[derive(Debug)]
struct At(UnixTime);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(self.0)
    }
}

/// The algorithms of `ring`, which Sift has already.
#[expect(
    deprecated,
    reason = "it warns of a key exchange that a quantum computer could open one day: what is fetched is public, and the \
              other provider would bring a second library of cryptography, in C"
)]
pub(crate) fn ring() -> CryptoProvider {
    CryptoProvider {
        // The order is the library's to change, and a watcher sees it. The first is the one a key is sent for
        kx_groups: vec![X25519, SECP256R1, SECP384R1],
        ..rustls::crypto::ring::default_provider()
    }
}

/// How Sift speaks TLS, for one fetch.
pub struct Tls(Arc<ClientConfig>);

impl Tls {
    /// Believes the authorities of Mozilla's list, which is built in, at the time `now`. Nobody is asked whether a
    /// certificate was taken back: that would be one more packet, to one more party.
    pub fn new(now: SystemTime) -> Self {
        let roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();
        Self::with(RootCertStore { roots }, now)
    }

    /// For tests, whose authority is made anew each time. The program is built without it.
    #[cfg(any(test, feature = "sim"))]
    pub fn trusting(roots: RootCertStore, now: SystemTime) -> Self {
        Self::with(roots, now)
    }

    fn with(roots: RootCertStore, now: SystemTime) -> Self {
        let since = now.duration_since(SystemTime::UNIX_EPOCH);
        // A clock from before 1970 fits no certificate, and that is what is said then
        let now = UnixTime::since_unix_epoch(since.unwrap_or_default());
        let provider = Arc::new(ring());
        let config = ClientConfig::builder_with_details(provider, Arc::new(At(now)))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .expect("ring has suites for both");
        let mut config = config.with_root_certificates(roots).with_no_client_auth();
        // Else the host could tell that two fetches are of one Sift
        config.resumption = Resumption::disabled();
        Self(Arc::new(config))
    }
}

/// Asks for `file`, if it is newer than a day if one is given. A loss of the way out ends it, and nothing is tried again
/// or in another way.
pub async fn fetch<T: Named>(
    way: &T,
    tls: &Tls,
    file: &File,
    newer_than: Option<Day>,
    filter: &Filter,
) -> Result<Got, Failed> {
    let mut state = way.state();
    if *state.borrow_and_update() == State::Lost {
        return Err(Failed::Lost);
    }
    let mut asking = pin!(timeout(
        file.time,
        follow(way, tls, file, newer_than, filter)
    ));
    // Also one that is over by the next look: the next connection would come from another address
    let mut lost = pin!(state.changed());
    poll_fn(|cx| {
        if lost.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Failed::Lost));
        }
        let done = asking.as_mut().poll(cx);
        done.map(|in_time| in_time.unwrap_or(Err(Failed::Slow)))
    })
    .await
}

async fn follow<T: Named>(
    way: &T,
    tls: &Tls,
    file: &File,
    newer_than: Option<Day>,
    filter: &Filter,
) -> Result<Got, Failed> {
    let mut host = file.hosts.first().ok_or(Failed::Elsewhere)?;
    let mut target = file.target.clone();
    for _ in 0..=MOVES {
        let stream = way.open(host, filter).await?;
        let request = http::get(&host.name, host.port, &target, newer_than);
        let mut answer = Answer::new(file.most as u64, newer_than.is_some());
        let (step, bytes) = Secure::over(stream, tls, host)?
            .ask(&request, &mut answer)
            .await?;
        let to = match step {
            Step::Moved(to) => to,
            Step::NotNewer => return Ok(Got::NotNewer),
            Step::More | Step::Whole => return Ok(Got::File(bytes)),
        };
        (host, target) = moved(&to, host, &file.hosts).ok_or(Failed::Elsewhere)?;
    }
    Err(Failed::TooOften)
}

/// Where a redirect from `host` leads, if that is one of `hosts`.
fn moved<'a>(to: &[u8], host: &'a Host, hosts: &'a [Host]) -> Option<(&'a Host, Target)> {
    let (other, target) = http::location(to)?;
    let host = match other {
        None => host,
        Some((name, port)) => hosts.iter().find(|h| h.name == name && h.port == port)?,
    };
    Some((host, target))
}

/// A connection with TLS on it. Dropping it closes it, without a word to the host.
struct Secure<S> {
    tls: ClientConnection,
    stream: S,
    buffer: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Secure<S> {
    fn over(stream: S, tls: &Tls, host: &Host) -> Result<Self, Failed> {
        let name = ServerName::try_from(host.name.text()).map_err(|_| Failed::Certificate)?;
        let tls = ClientConnection::new(tls.0.clone(), name).map_err(|_| Failed::Tls)?;
        Ok(Self {
            tls,
            stream,
            buffer: vec![0; PIECE],
        })
    }

    /// Sends the request once the host has proved who it is, and reads until `answer` has what it needs.
    async fn ask(mut self, request: &[u8], answer: &mut Answer) -> Result<(Step, Vec<u8>), Failed> {
        let (mut plain, mut file) = (Vec::new(), Vec::new());
        self.push().await?;
        while self.tls.is_handshaking() {
            if self.pull(&mut plain).await? {
                return Err(Failed::Cut);
            }
            self.push().await?;
        }
        let taken = self.tls.writer().write_all(request);
        taken.map_err(|_| Failed::Tls)?;
        loop {
            self.push().await?;
            let closed = self.pull(&mut plain).await?;
            let step = answer.read(&plain, &mut file)?;
            plain.clear();
            if step != Step::More {
                return Ok((step, file));
            }
            if closed {
                answer.end()?;
                return Ok((Step::Whole, file));
            }
        }
    }

    /// Sends what TLS has to send.
    async fn push(&mut self) -> Result<(), Failed> {
        while self.tls.wants_write() {
            let mut bytes = Vec::new();
            let written = self.tls.write_tls(&mut bytes);
            written.map_err(|_| Failed::Tls)?;
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let write = poll_fn(|cx| Pin::new(&mut self.stream).poll_write(cx, rest));
                match in_time(write).await? {
                    0 => return Err(Failed::Cut),
                    n => rest = &rest[n..],
                }
            }
        }
        in_time(poll_fn(|cx| Pin::new(&mut self.stream).poll_flush(cx))).await
    }

    /// Waits for something from the host and puts what TLS makes of it behind `plain`. True once the host has closed the
    /// way TLS has for it: without that word anybody could have cut the connection.
    async fn pull(&mut self, plain: &mut Vec<u8>) -> Result<bool, Failed> {
        let mut into = ReadBuf::new(&mut self.buffer);
        in_time(poll_fn(|cx| {
            Pin::new(&mut self.stream).poll_read(cx, &mut into)
        }))
        .await?;
        let mut bytes = into.filled();
        if bytes.is_empty() {
            return Err(Failed::Cut);
        }
        while !bytes.is_empty() {
            // Takes a part at a time, and nothing while what it opened is not read
            let taken = self.tls.read_tls(&mut bytes).map_err(|_| Failed::Tls)?;
            self.tls.process_new_packets().map_err(why)?;
            if opened(&mut self.tls, plain)? {
                return Ok(true);
            }
            if taken == 0 {
                return Err(Failed::Tls);
            }
        }
        Ok(false)
    }
}

/// Puts what was opened behind `plain`. True if the host has closed.
fn opened(tls: &mut ClientConnection, plain: &mut Vec<u8>) -> Result<bool, Failed> {
    match tls.reader().read_to_end(plain) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(_) => Err(Failed::Tls),
    }
}

/// Without the certificate, which `rustls` puts into some of its errors.
fn why(e: rustls::Error) -> Failed {
    match e {
        rustls::Error::InvalidCertificate(_) => Failed::Certificate,
        _ => Failed::Tls,
    }
}

async fn in_time<T>(doing: impl Future<Output = io::Result<T>>) -> Result<T, Failed> {
    let done = timeout(STALL, doing).await.map_err(|_| Failed::Slow)?;
    done.map_err(|e| or_lost(&e, Failed::Cut))
}

#[cfg(test)]
mod tests;
