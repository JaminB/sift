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

pub(super) struct Link {
    noise: Noise,
    pub health: Health,
    mtu: usize,
    data: VecDeque<Vec<u8>>,
    /// The last handshake begun, while the socket has no room. The ones before it are not kept: they would leave all at
    /// once when there is room, and the endpoint would answer the last.
    begin: Option<Control>,
    /// A sign of life that waits. One is enough.
    alive: Option<Control>,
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
            begin: None,
            alive: None,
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
        !self.data.is_empty() || self.begin.is_some() || self.alive.is_some()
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
        // boringtun counts from when it made the last one, which may have left later. One it makes too early is not sent;
        // it still takes the answer to the one before
        if self.health.rested(now) || !own.as_ref().is_some_and(Control::begins_handshake) {
            self.put_control(own, now);
        }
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
            self.begin = Some(message);
        } else {
            self.alive = Some(message);
        }
    }

    pub fn judge(&mut self, now: Instant) -> State {
        self.health.judge(now, self.noise.age())
    }

    /// What was sealed before a loss does not leave after it, signs of life included.
    pub fn forget(&mut self) {
        self.data.clear();
        self.alive = None;
    }

    /// Only called after [`Link::judge`], and after [`Link::forget`] where that says lost: then nothing but a handshake is
    /// left here.
    pub fn flush_control(&mut self, outer: &dyn Outer, now: Instant) {
        if let Some(Control(message)) = &self.begin
            && handed_over(outer, message, &mut self.health, now)
        {
            self.begin = None;
            self.health.handshake_left(now);
        }
        if let Some(Control(message)) = &self.alive
            && handed_over(outer, message, &mut self.health, now)
        {
            self.alive = None;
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
