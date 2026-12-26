//! The one socket of the tunnel: all that this machine's own network sees of Sift (SPEC 6.4).

use sift_wire::tunnel::Endpoint;
use socket2::SockRef;
use std::{
    io,
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    task::{Context, Poll},
};
use tokio::{io::ReadBuf, net::UdpSocket};

/// Carries sealed datagrams to the endpoint and back. It has no way to name an address.
pub(super) trait Outer: Send + Sync + 'static {
    /// Does not wait: [`io::ErrorKind::WouldBlock`] when there is no room.
    fn send(&self, datagram: &[u8]) -> io::Result<()>;
    /// `buf` is never too short for a datagram.
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    /// Ties the socket to the address this machine has now, which may not be the one it had. While that fails nothing
    /// leaves, but for [`io::ErrorKind::PermissionDenied`]: the sandbox does not let it (SPEC 3), and all is as before.
    fn renew(&self) -> io::Result<()>;
    /// Ready when `send` may work again.
    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()>;
}

/// Asked of the system for what arrived and was not read yet: more than one connection may send at once, or every burst
/// would lose packets, which TCP is slow to make up for. Windows gives 64 KiB unasked. Linux gives less than this when
/// its `net.core.rmem_max` says so.
const RECEIVE_BUFFER: usize = 2 << 20;

/// Connected to the endpoint, so the system lets nothing else in and sends nothing elsewhere. The system chooses the
/// source port, a new one per run, and on Linux also whenever the socket is connected anew.
pub(super) struct Socket {
    socket: UdpSocket,
    endpoint: Endpoint,
    /// Not so after it could not be connected anew, for want of a network.
    connected: AtomicBool,
}

impl Socket {
    pub async fn open(endpoint: Endpoint) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        // A smaller one costs speed and nothing else
        let _ = SockRef::from(&socket).set_recv_buffer_size(RECEIVE_BUFFER);
        let socket = Self {
            socket,
            endpoint,
            connected: AtomicBool::new(false),
        };
        socket.connect()?;
        Ok(socket)
    }

    /// Sends nothing, and is done at once. Never told another address, however often it is asked.
    fn connect(&self) -> io::Result<()> {
        let done = SockRef::from(&self.socket).connect(&self.endpoint.addr().into());
        self.connected.store(done.is_ok(), Relaxed);
        done
    }
}

impl Outer for Socket {
    fn send(&self, datagram: &[u8]) -> io::Result<()> {
        if !self.connected.load(Relaxed) {
            // The system would say only that it was given no address
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        self.socket.try_send(datagram).map(drop)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        self.socket
            .poll_recv(cx, &mut buf)
            .map_ok(|()| buf.filled().len())
    }

    fn renew(&self) -> io::Result<()> {
        // Elsewhere connecting again is enough
        #[cfg(target_os = "linux")]
        sift_sys::udp::disconnect(std::os::fd::AsFd::as_fd(&self.socket))?;
        self.connect()
    }

    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        // An error shows itself at the next send
        self.socket.poll_send_ready(cx).map(drop)
    }
}

#[cfg(test)]
mod tests;
