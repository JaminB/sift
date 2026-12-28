//! The questions that wait for their answer. Whatever a stranger sends counts for nothing unless it answers one of these:
//! it came from the address asked, with the transaction id sent there, and in time (SPEC 12).

use crate::pace::{Pace, TIMEOUT, Ticket};
use sift_wire::{
    addr::{Contact, Filter},
    id::{InfoHash, NodeId},
    krpc::{self, Message, Query, Response, Seen, Tx},
};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    net::SocketAddrV4,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

/// All questions of one run, whoever asks them: a run has one node id (SPEC 6.6). `T` is what the asker wants back with
/// the answer. The send rate bounds them: at most 800 leave in [`TIMEOUT`].
pub struct Open<T> {
    own: NodeId,
    waiting: HashMap<Tx, Waiting<T>>,
    /// The first sent is over first. Some of these were answered since.
    order: VecDeque<(Duration, Tx)>,
    /// Questions to nodes that only a proxy knows the address of, and until when.
    named: Vec<(Duration, Tx, Ticket)>,
    alive: Alive,
}

/// How often anybody answered, which shows that the way out is there. While that stands still, a silence says nothing about
/// who is silent. The fetch workers cannot be made without the one of [`Open::alive`], which counts by itself, so nobody has
/// to think of telling them.
#[derive(Clone)]
pub struct Alive(Arc<AtomicU64>);

impl Alive {
    pub(crate) fn count(&self) -> u64 {
        self.0.load(Relaxed)
    }

    /// Somebody answered.
    pub(crate) fn note(&self) {
        self.0.fetch_add(1, Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn alone() -> Self {
        Self(Arc::default())
    }
}

struct Waiting<T> {
    until: Duration,
    asked: Asked<T>,
    ticket: Ticket,
}

/// A question that was sent.
#[derive(Debug)]
pub struct Asked<T> {
    /// When.
    pub at: Duration,
    pub to: Contact,
    pub what: Query,
    pub tag: T,
}

impl<T> Asked<T> {
    /// The same question under another tag: the stages share one [`Open`], and each knows only its own.
    pub fn tagged<U>(self, tag: impl FnOnce(T) -> U) -> Asked<U> {
        let Self {
            at,
            to,
            what,
            tag: own,
        } = self;
        Asked {
            at,
            to,
            what,
            tag: tag(own),
        }
    }
}

/// What came of a packet.
#[derive(Debug)]
pub enum Heard<T> {
    /// The answer to this question, or none when the node said that it refuses. With either it can say from which address it
    /// was asked: when that is one of `egress.forbid`, stop sending at once (SPEC 6.4). Nobody else is believed about
    /// that, or a stranger could stop Sift.
    Answer(Asked<T>, Option<Response>, Option<Seen>),
    /// Somebody asked Sift about this torrent. There is no way to answer (SPEC 6.8).
    Question(InfoHash),
    /// The answer of a node that was asked by its name: the nodes it knows. From where it came nobody can check.
    Named(Vec<Contact>),
    /// Nothing that may be used.
    Nothing,
}

impl<T> Open<T> {
    /// `own` is random, made for this run, and never changes in it.
    pub fn new(own: NodeId) -> Self {
        Self {
            own,
            waiting: HashMap::new(),
            order: VecDeque::new(),
            named: Vec::new(),
            alive: Alive(Arc::default()),
        }
    }

    /// For [`Crew::new`](crate::dicts::Crew::new).
    pub fn alive(&self) -> Alive {
        self.alive.clone()
    }

    /// Counts a question that [`Queries::ask`](crate::queries::Queries::ask) allowed, and gives the packet, which has to be
    /// sent at once. `random` is from the system's generator, new each time.
    pub fn ask(
        &mut self,
        asked: Asked<T>,
        ticket: Ticket,
        now: Duration,
        mut random: impl FnMut() -> u64,
    ) -> Vec<u8> {
        loop {
            let tx = Tx((random() as u32).to_le_bytes());
            if self.named.iter().any(|(_, n, _)| *n == tx) {
                continue;
            }
            if let Entry::Vacant(free) = self.waiting.entry(tx) {
                let packet = asked.what.encode(&self.own, tx);
                let until = now.saturating_add(TIMEOUT);
                free.insert(Waiting {
                    until,
                    asked,
                    ticket,
                });
                self.order.push_back((until, tx));
                return packet;
            }
        }
    }

    /// The same for a node of the bootstrap list whose name a proxy looks up (SPEC 6.5). It is asked for nodes, and whoever
    /// has the transaction id is believed.
    pub fn ask_named(
        &mut self,
        ticket: Ticket,
        now: Duration,
        mut random: impl FnMut() -> u64,
    ) -> Vec<u8> {
        let mut target = [0; 20];
        for part in target.chunks_mut(8) {
            part.copy_from_slice(&random().to_le_bytes()[..part.len()]);
        }
        loop {
            let tx = Tx((random() as u32).to_le_bytes());
            if !self.waiting.contains_key(&tx) && self.named.iter().all(|(_, n, _)| *n != tx) {
                let target = NodeId(target);
                self.named.push((now.saturating_add(TIMEOUT), tx, ticket));
                return Query::FindNode { target }.encode(&self.own, tx);
            }
        }
    }

    /// Whether a node asked by its name can still answer.
    pub fn named(&self) -> bool {
        !self.named.is_empty()
    }

    /// Reads a packet. `from` is where it says it comes from. Call [`late`](Self::late) first, so that no answer comes too
    /// late.
    pub fn hear(
        &mut self,
        from: SocketAddrV4,
        packet: &[u8],
        filter: &Filter,
        pace: &mut Pace,
    ) -> Heard<T> {
        let packet = krpc::parse(packet, filter);
        let (tx, answer) = match packet.message {
            Ok(Message::Response(tx, r)) => (tx, Some(r)),
            Ok(Message::Error(tx, _)) => (tx, None),
            Ok(Message::Query(Some(hash))) => return Heard::Question(hash),
            Ok(Message::Query(None)) | Err(_) => return Heard::Nothing,
        };
        let Entry::Occupied(w) = self.waiting.entry(tx) else {
            return match (self.named.iter().position(|(_, n, _)| *n == tx), answer) {
                (Some(at), Some(answer)) => {
                    let (.., ticket) = self.named.remove(at);
                    pace.answered(ticket);
                    self.alive.note();
                    Heard::Named(answer.nodes.iter().map(|n| n.contact).collect())
                }
                _ => Heard::Nothing,
            };
        };
        // From anywhere else it leaves the question open, or a stranger could end it
        if w.get().asked.to.addr() != from {
            return Heard::Nothing;
        }
        let Waiting { asked, ticket, .. } = w.remove();
        pace.answered(ticket);
        self.alive.note();
        Heard::Answer(asked, answer, packet.seen_as)
    }

    /// A question whose time is over, one with each call.
    pub fn late(&mut self, now: Duration) -> Option<Asked<T>> {
        self.named.retain(|(until, ..)| *until > now);
        while self.order.front().is_some_and(|(until, _)| *until <= now) {
            let (_, tx) = self.order.pop_front()?;
            // The id can have been given to a later question since this one was answered
            if let Entry::Occupied(w) = self.waiting.entry(tx)
                && w.get().until <= now
            {
                return Some(w.remove().asked);
            }
        }
        None
    }

    /// When the next one is over.
    pub fn next(&self) -> Option<Duration> {
        let first = self.order.front().map(|(until, _)| *until);
        let named = self.named.iter().map(|(until, ..)| *until);
        named.chain(first).min()
    }

    /// The way out was lost: no answer comes any more, and that says nothing about the nodes.
    pub fn clear(&mut self) {
        self.waiting.clear();
        self.order.clear();
        self.named.clear();
    }
}

#[cfg(test)]
mod tests;
