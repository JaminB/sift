//! The one door to the network (SPEC 3).

use crate::gate::{Lost, State};
use sift_wire::addr::Contact;
use std::{future::Future, io, net::SocketAddrV4};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};

/// The longest datagram accepted (SPEC 13). A longer one is dropped whole.
pub const MAX_DATAGRAM: usize = 2048;

/// A way out. All of Sift's traffic with nodes and peers goes through one of these, and a node or peer can only be named
/// by a [`Contact`], so its address has been through the filter.
///
/// Once the state is [`State::Lost`] nothing more is sent, and streams that were open are broken for good, also after the
/// way out has come back: the other end saw them from an address that may have changed.
pub trait Transport: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Hands one datagram to the network. Like any datagram it may never arrive; only a lost way out is an error.
    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost>;

    /// The next datagram, and the address it came from as the network gives it: a stranger's claim, which is why it is no
    /// `Contact`. Waits through a lost way out. For one caller at a time.
    fn recv(&self) -> impl Future<Output = (SocketAddrV4, Vec<u8>)> + Send;

    /// Opens a connection. Time limits are the caller's: dropping the future gives the attempt up.
    fn connect(&self, to: Contact) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    fn state(&self) -> watch::Receiver<State>;
}
