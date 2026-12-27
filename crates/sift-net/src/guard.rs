//! The second guard of SPEC 6.4: a node that says it sees Sift at an address of `egress.forbid` ends all sending.
//!
//! It costs no packet, and it comes late: the node has seen the address by then. It believes whoever says so. A stranger
//! who knows the owner's address can stop Sift with it, which is the better mistake of the two.

use crate::{
    gate::{Lost, State},
    transport::Transport,
};
use sift_wire::{addr::Contact, egress::Prefix4, krpc::seen_by};
use std::{
    io,
    net::SocketAddrV4,
    sync::atomic::{AtomicBool, Ordering::SeqCst},
};
use tokio::sync::watch;

/// A way out behind the guard. It looks at each datagram in [`Transport::recv`], before anybody else does.
pub struct Guarded<T> {
    way: T,
    forbid: Vec<Prefix4>,
    hit: AtomicBool,
}

impl<T: Transport> Guarded<T> {
    pub fn new(way: T, forbid: Vec<Prefix4>) -> Self {
        Self {
            way,
            forbid,
            hit: AtomicBool::new(false),
        }
    }

    pub fn way(&self) -> &T {
        &self.way
    }

    /// Whether the guard is why the way out is lost. Set before the state changes.
    pub fn hit(&self) -> bool {
        self.hit.load(SeqCst)
    }

    fn forbidden(&self, packet: &[u8]) -> bool {
        !self.forbid.is_empty()
            && seen_by(packet).is_some_and(|seen| self.forbid.iter().any(|p| p.contains(seen.0)))
    }
}

impl<T: Transport> Transport for Guarded<T> {
    type Stream = T::Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.way.send(to, packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        loop {
            let (from, packet) = self.way.recv().await;
            if !self.forbidden(&packet) {
                return (from, packet);
            }
            self.hit.store(true, SeqCst);
            self.way.stop();
        }
    }

    async fn connect(&self, to: Contact) -> io::Result<T::Stream> {
        self.way.connect(to).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.way.state()
    }

    fn stop(&self) {
        self.way.stop();
    }
}

#[cfg(test)]
mod tests;
