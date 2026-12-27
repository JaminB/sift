//! A web server for tests, over any connection, with an authority and certificates that are made anew each time: no key is
//! ever in the repository. TLS is `rustls` here too, but nothing of the code under test is used.
//!
//! It holds each request against the table (SPEC 6.2, rows 8 and 9), and fails the test when it does not fit. It reads to the
//! end of the connection, since one request is all that Sift may say on it, also behind the answer.

use super::{
    Rng,
    emission::{Rule, tls},
};
use crate::https;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, SupportedProtocolVersion,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    version::{TLS12, TLS13},
};
use std::{
    io::{self, Read, Write},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{sleep, timeout},
};

/// When the tests are, by the certificates: 2026-12-27, 12:00.
pub fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(20_814 * 86_400 + 43_200)
}

/// From when until when a certificate is good.
pub type Good = [&'static str; 2];
/// Around [`now`].
pub const NOW: Good = ["261201000000Z", "270201000000Z"];

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let length = body.len() as u16;
    let [hi, lo] = length.to_be_bytes();
    let length: &[u8] = match length {
        0..128 => &[lo],
        128..256 => &[0x81, lo],
        _ => &[0x82, hi, lo],
    };
    [&[tag], length, &body].concat()
}

const SEQUENCE: u8 = 0x30;
/// ecdsa-with-SHA256
const SIGNED: &[u8] = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
/// id-ecPublicKey, prime256v1
const P256: &[u8] =
    b"\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

/// A distinguished name with a common name only.
fn called(name: &str) -> Vec<u8> {
    let one = der(
        SEQUENCE,
        &[b"\x06\x03\x55\x04\x03", &der(0x0c, &[name.as_bytes()])],
    );
    der(SEQUENCE, &[&der(0x31, &[&one])])
}

struct Key {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
}

impl Key {
    fn new() -> Self {
        let random = SystemRandom::new();
        let made = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random);
        let pkcs8 = made.expect("a key").as_ref().to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &random);
        let pair = pair.expect("its own key");
        Self { pair, pkcs8 }
    }

    /// A certificate for `key` that this one signs.
    fn sign(&self, by: &str, name: &str, key: &Key, good: Good, extension: &[u8]) -> Vec<u8> {
        let bits = |bytes: &[u8]| der(3, &[&[0], bytes]);
        let good = good.map(|time| der(0x17, &[time.as_bytes()]));
        let inside = der(
            SEQUENCE,
            &[
                b"\xa0\x03\x02\x01\x02\x02\x01\x07",
                SIGNED,
                &called(by),
                &der(SEQUENCE, &[&good[0], &good[1]]),
                &called(name),
                &der(SEQUENCE, &[P256, &bits(key.pair.public_key().as_ref())]),
                &der(0xa3, &[&der(SEQUENCE, &[&der(SEQUENCE, &[extension])])]),
            ],
        );
        let signature = self.pair.sign(&SystemRandom::new(), &inside);
        let signature = bits(signature.expect("a signature").as_ref());
        der(SEQUENCE, &[&inside, SIGNED, &signature])
    }
}

const AUTHORITY: &str = "Invented Authority";

/// Who signs certificates.
pub struct Authority {
    key: Key,
    own: CertificateDer<'static>,
}

impl Default for Authority {
    fn default() -> Self {
        let key = Key::new();
        // It may sign others (basicConstraints)
        let may = b"\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x05\x30\x03\x01\x01\xff";
        let own = key.sign(AUTHORITY, AUTHORITY, &key, NOW, may).into();
        Self { key, own }
    }
}

impl Authority {
    /// Who trusts this one and nobody else.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.own.clone()).expect("a good certificate");
        roots
    }

    /// The certificate of a host with this name, and its key.
    fn host(&self, name: &str, good: Good) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = Key::new();
        let names = der(SEQUENCE, &[&der(0x82, &[name.as_bytes()])]);
        let extension = [b"\x06\x03\x55\x1d\x11", &der(4, &[&names])[..]].concat();
        let made = self.key.sign(AUTHORITY, name, &key, good, &extension);
        (made.into(), PrivatePkcs8KeyDer::from(key.pkcs8).into())
    }
}

/// What the server does, one after the other, once it has read a request.
#[derive(Debug, Clone)]
pub enum Act {
    Say(Vec<u8>),
    Wait(Duration),
    /// Ends the connection as TLS does. Without it, it just ends.
    Close,
}

/// How it speaks TLS.
#[derive(Debug, Clone, Copy)]
pub struct Manner {
    pub good: Good,
    /// Only TLS 1.2.
    pub old: bool,
    /// Wants a key of another kind than the first message has.
    pub picky: bool,
    /// After this many bytes of its own nothing more comes, and the connection stays.
    pub mute_after: usize,
    /// After this many it ends.
    pub gone_after: usize,
}

impl Default for Manner {
    fn default() -> Self {
        Self {
            good: NOW,
            old: false,
            picky: false,
            mute_after: usize::MAX,
            gone_after: usize::MAX,
        }
    }
}

type Script = Box<dyn FnMut(&str) -> Vec<Act> + Send>;

/// One host.
pub struct Web {
    config: Arc<ServerConfig>,
    manner: Manner,
    /// As it stands in `Host:`.
    host: String,
    inside: Mutex<Inside>,
}

struct Inside {
    script: Script,
    /// The paths Sift may ask for: the one of the program, and those it was sent to.
    paths: Vec<String>,
    asked: Vec<String>,
    connections: usize,
    /// How many of them are over.
    over: usize,
    wrong: Option<Rule>,
}

impl Web {
    /// The host `name:port`, whose certificate is for `certified`. `script` gets each request as text.
    pub fn new(
        by: &Authority,
        (name, port): (&str, u16),
        certified: &str,
        manner: Manner,
        paths: &[&str],
        script: impl FnMut(&str) -> Vec<Act> + Send + 'static,
    ) -> Arc<Self> {
        let mut provider = https::ring();
        if manner.picky {
            provider.kx_groups.remove(0);
        }
        let versions: &[&'static SupportedProtocolVersion] = match manner.old {
            true => &[&TLS12],
            false => &[&TLS12, &TLS13],
        };
        let (certificate, key) = by.host(certified, manner.good);
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("ring has suites for both")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("the key of the certificate");
        let host = match port {
            443 => name.to_owned(),
            _ => format!("{name}:{port}"),
        };
        Arc::new(Self {
            config: Arc::new(config),
            manner,
            host,
            inside: Mutex::new(Inside {
                script: Box::new(script),
                paths: paths.iter().map(|&p| p.to_owned()).collect(),
                asked: Vec::new(),
                connections: 0,
                over: 0,
                wrong: None,
            }),
        })
    }

    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.inside.lock().expect("no panic while it was held")
    }

    /// Every request so far.
    pub fn asked(&self) -> Vec<String> {
        self.inside().asked.clone()
    }

    pub fn connections(&self) -> usize {
        self.inside().connections
    }

    /// Whether a request did not fit the table. Asked for by itself when the server goes.
    pub fn wrong(&self) -> Option<Rule> {
        self.inside().wrong.take()
    }

    /// Serves one connection to its end.
    pub async fn serve(self: Arc<Self>, stream: impl AsyncRead + AsyncWrite + Unpin) {
        self.inside().connections += 1;
        // Whatever Sift does to the connection is its good right
        let _ = self.speak(stream).await;
        self.inside().over += 1;
    }

    /// Returns when every connection so far has been read to its end. Before that [`Web::wrong`] knows only a part.
    pub async fn over(&self) {
        while {
            let inside = self.inside();
            inside.over < inside.connections
        } {
            sleep(Duration::from_millis(1)).await;
        }
    }

    async fn speak(&self, mut stream: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
        let mut tls = ServerConnection::new(self.config.clone()).map_err(io::Error::other)?;
        if let Some(acts) = self.hear(&mut tls, &mut stream).await? {
            // Sift may have gone in the middle of it. What it said before that counts all the same
            let _ = self.act(acts, &mut tls, &mut stream).await;
            self.nothing_more(&mut tls, &mut stream).await?;
        }
        Ok(())
    }

    /// What to do about the request, once it is whole. None if Sift has closed before.
    async fn hear(
        &self,
        tls: &mut ServerConnection,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<Option<Vec<Act>>> {
        let (mut said, mut left) = (Vec::new(), 0);
        while !self.fits(&said) {
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Ok(None);
            }
            let mut bytes = &buffer[..n];
            while !bytes.is_empty() {
                tls.read_tls(&mut bytes)?;
                let read = tls.process_new_packets();
                // Also when it says why it wants no more
                self.write(tls, stream, &mut left).await?;
                if read.map_err(io::Error::other)?.peer_has_closed() {
                    self.inside().wrong = Some(Rule::TlsRecord);
                }
                match tls.reader().read_to_end(&mut said) {
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
                    _ => {}
                }
            }
        }
        let said = String::from_utf8(said).expect("it fits the form");
        let mut inside = self.inside();
        inside.asked.push(said.clone());
        Ok(Some((inside.script)(&said)))
    }

    async fn act(
        &self,
        acts: Vec<Act>,
        tls: &mut ServerConnection,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<()> {
        // The handshake is over, so nothing of [`Manner`] is left to do
        let mut left = 0;
        for act in acts {
            match act {
                Act::Say(bytes) => {
                    for piece in bytes.chunks(8 << 10) {
                        tls.writer().write_all(piece)?;
                        self.write(tls, stream, &mut left).await?;
                    }
                }
                // Less if Sift does not wait for it
                Act::Wait(long) => {
                    if let Ok(end) = timeout(long, self.nothing_more(tls, stream)).await {
                        return end;
                    }
                }
                Act::Close => {
                    tls.send_close_notify();
                    self.write(tls, stream, &mut left).await?;
                }
            }
        }
        // Leaves the end to Sift where that is possible, so that nothing under way is lost
        stream.flush().await?;
        stream.shutdown().await
    }

    /// Reads until Sift has closed. Whatever it says is one thing too many, and so is a goodbye.
    async fn nothing_more(
        &self,
        tls: &mut ServerConnection,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<()> {
        let mut buffer = [0; 4096];
        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Ok(());
            }
            let mut bytes = &buffer[..n];
            while !bytes.is_empty() {
                tls.read_tls(&mut bytes)?;
                let read = tls.process_new_packets().map_err(io::Error::other)?;
                let mut said = Vec::new();
                let _ = tls.reader().read_to_end(&mut said);
                if !said.is_empty() {
                    self.inside().wrong = Some(Rule::HostRequest);
                } else if read.peer_has_closed() {
                    self.inside().wrong = Some(Rule::TlsRecord);
                }
            }
        }
    }

    /// Whether the request is whole. One that is none stays the first one that is told.
    fn fits(&self, said: &[u8]) -> bool {
        let mut inside = self.inside();
        let host = &self.host;
        let fits: Vec<_> = inside
            .paths
            .iter()
            .map(|p| tls::request(said, host, p))
            .collect();
        if fits.contains(&Ok(true)) {
            return true;
        }
        if !said.is_empty() && !fits.contains(&Ok(false)) {
            inside.wrong = Some(Rule::HostRequest);
        }
        false
    }

    async fn write(
        &self,
        tls: &mut ServerConnection,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        left: &mut usize,
    ) -> io::Result<()> {
        while tls.wants_write() {
            let mut bytes = Vec::new();
            tls.write_tls(&mut bytes)?;
            let (mute, gone) = (self.manner.mute_after, self.manner.gone_after);
            let here = bytes.len().min(mute.min(gone).saturating_sub(*left));
            stream.write_all(&bytes[..here]).await?;
            *left += here;
            if *left >= gone {
                stream.shutdown().await?;
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if *left >= mute {
                stream.flush().await?;
                // Until Sift has had enough of it
                return Err(match stream.read_to_end(&mut Vec::new()).await {
                    Ok(_) => io::ErrorKind::BrokenPipe.into(),
                    Err(e) => e,
                });
            }
        }
        stream.flush().await
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Ok(inside) = self.inside.get_mut()
            && let Some(rule) = inside.wrong
        {
            panic!("Sift sent {rule}");
        }
    }
}

/// An answer of HTTP with a file whose length is said.
pub fn file(bytes: &[u8]) -> Vec<Act> {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len());
    vec![Act::Say([head.as_bytes(), bytes].concat()), Act::Close]
}

/// One that sends Sift on.
pub fn moved(to: &str) -> Vec<Act> {
    let head = format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
    vec![Act::Say(head.into_bytes()), Act::Close]
}

/// Bytes that look like nothing.
pub fn noise(length: usize) -> Vec<u8> {
    let mut rng = Rng::new(11);
    (0..length).map(|_| rng.number() as u8).collect()
}
