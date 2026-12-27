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

/// The longest datagram Sift sends. Its queries are far shorter; a longer one would be cut into fragments on the way.
pub const MAX_SENT: usize = 1200;

/// Is shown a datagram that arrived and the address it came from. True ends all sending for good.
///
/// The way out calls it with its own locks held, so it must not call the way out.
pub type Inspect = Box<dyn Fn(SocketAddrV4, &[u8]) -> bool + Send + Sync>;

/// A way out. All of Sift's traffic with nodes and peers goes through one of these, and a node or peer can only be named
/// by a [`Contact`], so its address has been through the filter.
///
/// Once the state is [`State::Lost`] Sift hands nothing more to the way out. What the way out does of its own is not
/// covered: a tunnel's handshake to come back, or what the system still holds of a connection. Streams that were open are
/// broken for good, also after the way out has come back: the other end saw them from an address that may have changed.
pub trait Transport: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Hands one datagram of at most [`MAX_SENT`] bytes to the network. It may never arrive, and it is dropped without a
    /// word when a queue on this machine is full. Only a lost way out is an error.
    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost>;

    /// The next datagram, and the address it came from as the network gives it: a stranger's claim, which is why it is no
    /// `Contact`. Waits through a lost way out. For one caller at a time. Dropping the future loses no datagram.
    fn recv(&self) -> impl Future<Output = (SocketAddrV4, Vec<u8>)> + Send;

    /// Opens a connection. Time limits are the caller's: dropping the future gives the attempt up. An attempt during
    /// which the way out was lost fails, however short the loss.
    fn connect(&self, to: Contact) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// A short loss can be over before anyone looks: every change seen here means that there was one, whatever the value.
    fn state(&self) -> watch::Receiver<State>;

    /// Ends all sending for good: a loss that never ends. When it returns nothing is being sent.
    fn stop(&self);

    /// Has every datagram shown to `by` before anything else is done with it, also one that comes in during a loss or is
    /// thrown away unread at one. Once, before the first is sent.
    fn inspect(&self, by: Inspect);
}
