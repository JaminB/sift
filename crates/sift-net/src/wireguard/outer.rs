//! The one socket of the tunnel: all that this machine's own network sees of Sift (SPEC 6.4).

use sift_wire::tunnel::Endpoint;
use socket2::SockRef;
use std::{
    io,
    net::Ipv4Addr,
    task::{Context, Poll},
};
use tokio::{io::ReadBuf, net::UdpSocket};

/// Carries sealed datagrams to the endpoint and back. It has no way to name an address.
pub(super) trait Outer: Send + Sync + 'static {
    /// Does not wait: [`io::ErrorKind::WouldBlock`] when there is no room.
    fn send(&self, datagram: &[u8]) -> io::Result<()>;
    /// `buf` is never too short for a datagram.
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    /// Ready when `send` may work again.
    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()>;
}

/// Asked of the system for what arrived and was not read yet: more than one connection may send at once, or every burst
/// would lose packets, which TCP is slow to make up for. Windows gives 64 KiB unasked. Linux gives less than this when
/// its `net.core.rmem_max` says so.
const RECEIVE_BUFFER: usize = 2 << 20;

/// Connected to the endpoint, so the system lets nothing else in and sends nothing elsewhere. The system chooses the
/// source port, a new one per run.
pub(super) struct Socket(UdpSocket);

impl Socket {
    pub async fn open(endpoint: Endpoint) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        // A smaller one costs speed and nothing else
        let _ = SockRef::from(&socket).set_recv_buffer_size(RECEIVE_BUFFER);
        socket.connect(endpoint.addr()).await?;
        Ok(Self(socket))
    }
}

impl Outer for Socket {
    fn send(&self, datagram: &[u8]) -> io::Result<()> {
        self.0.try_send(datagram).map(drop)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        self.0
            .poll_recv(cx, &mut buf)
            .map_ok(|()| buf.filled().len())
    }

    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        // An error shows itself at the next send
        self.0.poll_send_ready(cx).map(drop)
    }
}

#[cfg(test)]
mod tests;
