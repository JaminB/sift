//! What leaves: packets sealed for the endpoint, waiting for room in the socket.

use super::{
    health::Health,
    noise::{Control, Heard, Noise},
    outer::Outer,
};
use crate::gate::State;
use std::{collections::VecDeque, io};
use tokio::time::Instant;

/// The most sealed packets that wait. A datagram beyond them is dropped.
pub(super) const QUEUE: usize = 256;
/// TCP waits when this many do, so that it leaves room for datagrams: it can wait and they cannot.
pub(super) const TCP_QUEUE: usize = 128;
/// Messages about the tunnel itself that wait. The oldest makes way for one more.
const CONTROL: usize = 8;

pub(super) struct Link {
    noise: Noise,
    pub health: Health,
    mtu: usize,
    data: VecDeque<Vec<u8>>,
    control: VecDeque<Control>,
    /// Packets that found no room, or no session.
    pub dropped: u64,
}

impl Link {
    pub fn new(noise: Noise, mtu: usize, now: Instant) -> Self {
        Self {
            noise,
            health: Health::new(now),
            mtu,
            data: VecDeque::new(),
            control: VecDeque::new(),
            dropped: 0,
        }
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Whether TCP may put in another packet.
    pub fn room(&self) -> bool {
        self.data.len() < TCP_QUEUE
    }

    /// Whether something waits for the socket.
    pub fn waits(&self) -> bool {
        !self.data.is_empty() || !self.control.is_empty()
    }

    /// Seals an IP packet and puts it in line, or drops it. Only called inside `Gate::pass`.
    pub fn put(&mut self, packet: &[u8], now: Instant) {
        let sealed = match packet.len() <= self.mtu && self.data.len() < QUEUE {
            true => self.noise.seal(packet, self.mtu),
            false => None,
        };
        match sealed {
            Some(sealed) => {
                self.data.push_back(sealed);
                self.health.sent_data(now);
            }
            None => self.dropped += 1,
        }
    }

    /// The tunnel's own upkeep. Goes on while it is lost: this is how it comes back.
    pub fn tick(&mut self, outer: &dyn Outer, now: Instant) {
        let own = self.noise.tick();
        self.put_control(own, now);
        if self.health.handshake_due(now, self.noise.age()) {
            let begun = self.noise.begin();
            self.put_control(begun, now);
        }
        if self.health.socket_due(now)
            && let Err(e) = outer.renew()
        {
            match e.kind() {
                io::ErrorKind::PermissionDenied => self.health.socket_fixed(),
                why => self.health.socket_failed(now, why),
            }
        }
    }

    pub fn open(&mut self, datagram: &[u8], plain: &mut [u8], now: Instant) -> Heard {
        let (heard, reply) = self.noise.open(datagram, plain);
        self.put_control(reply, now);
        match heard {
            Heard::Nothing => {}
            Heard::Answer => self.health.answered_handshake(),
            Heard::Alive | Heard::Packet(_) => self.health.heard(),
        }
        heard
    }

    fn put_control(&mut self, message: Option<Control>, now: Instant) {
        let Some(message) = message else { return };
        if message.begins_handshake() {
            self.health.began_handshake(now);
        }
        // Only the last handshake begun can still be answered
        if self.control.len() == CONTROL {
            self.control.pop_front();
        }
        self.control.push_back(message);
    }

    pub fn judge(&mut self, now: Instant) -> State {
        self.health.judge(now, self.noise.age())
    }

    /// What was sealed before a loss does not leave after it.
    pub fn forget(&mut self) {
        self.data.clear();
    }

    pub fn flush_control(&mut self, outer: &dyn Outer, now: Instant) {
        while let Some(Control(message)) = self.control.front() {
            if !handed_over(outer, message, &mut self.health, now) {
                return;
            }
            self.control.pop_front();
        }
    }

    /// Only called inside `Gate::pass`.
    pub fn flush_data(&mut self, outer: &dyn Outer, now: Instant) {
        while let Some(packet) = self.data.front() {
            if !handed_over(outer, packet, &mut self.health, now) {
                return;
            }
            self.data.pop_front();
        }
    }
}

/// False when the socket has no room. A packet it fails on is gone, as if lost on the way.
fn handed_over(outer: &dyn Outer, datagram: &[u8], health: &mut Health, now: Instant) -> bool {
    match outer.send(datagram) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Err(e) => {
            health.socket_failed(now, e.kind());
            true
        }
    }
}
