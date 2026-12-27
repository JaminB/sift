//! The one question to put before anything is sent to a node: may I, now? It joins the rate, which is a budget, with
//! what each node is owed.

use crate::{
    budget::Budgets,
    courtesy::Nodes,
    pace::{Pace, Ticket},
};
use sift_core::{
    mark::InstallKey,
    nodes::{Cache, Interval},
};
use sift_wire::{addr::Contact, krpc::Query};
use std::time::Duration;

pub struct Queries {
    pub pace: Pace,
    nodes: Nodes,
}

/// Why a question has to wait, and until when at least.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// All questions.
    Pace(Duration),
    /// Those to this node. Another one may be asked.
    Node(Duration),
    /// Every request for samples to a node that is not in the table of intervals, which is full (SPEC 6.5).
    Full(Duration),
}

impl Queries {
    /// `key` is that of the install: the times of the nodes are kept across restarts under it.
    pub fn new(b: &Budgets, key: &InstallKey) -> Self {
        Self {
            pace: Pace::new(b),
            nodes: Nodes::new(key),
        }
    }

    /// Takes over from `nodes.bin` when each node may be asked for samples again. Call it once, first of all, also without a
    /// file: `wall` is the time of the day's clock at the start of the crawler, since 1970.
    pub fn resume(&mut self, before: Option<&Cache>, wall: Duration) {
        let before = before.into_iter().flat_map(|c| c.intervals());
        self.nodes.resume(before, wall);
    }

    /// Says what the day's clock says now: every few minutes, since that of a run can stand still while the machine sleeps.
    pub fn clock(&mut self, now: Duration, wall: Duration) {
        self.nodes.clock(now, wall);
    }

    /// When each node may be asked for samples again, for the next `nodes.bin`. `wall` is what the day's clock says now.
    pub fn intervals(
        &self,
        now: Duration,
        wall: Duration,
    ) -> impl ExactSizeIterator<Item = Interval> {
        self.nodes.intervals(now, wall)
    }

    /// Whether this address has answered a request for samples from this port in this run, as far as it is still known: for
    /// `known` of [`ask`](Self::ask).
    pub fn knows(&self, node: Contact) -> bool {
        self.nodes.knows(node)
    }

    /// Whether it ever has, also before a restart.
    pub fn met(&self, node: Contact) -> bool {
        self.nodes.met(node)
    }

    /// Whether this node may not be asked for samples yet, so that there is no use in keeping its address.
    pub fn rests(&self, node: Contact, now: Duration) -> bool {
        self.nodes.rests(node, now)
    }

    /// Whether this question may be sent to this node. If so, it is counted, and has to be sent at once. A refusal counts
    /// nothing. `known` says that this address has answered from this port in this run; `random` is from the system's
    /// generator, new each time.
    pub fn ask(
        &mut self,
        to: Contact,
        what: &Query,
        known: bool,
        now: Duration,
        random: u64,
    ) -> Result<Ticket, Wait> {
        if let Some(until) = self.pace.wait(now) {
            return Err(Wait::Pace(until));
        }
        let sample = matches!(what, Query::SampleInfohashes { .. });
        if let Some(until) = self.nodes.wait(to, sample, known, now) {
            return Err(match sample && self.nodes.full(to) {
                true => Wait::Full(until),
                false => Wait::Node(until),
            });
        }
        let [a, b] = [random as u32, (random >> 32) as u32];
        self.nodes.asked(to, sample, known, now, a);
        Ok(self.pace.sent(known, now, b))
    }

    /// The interval in a node's answer to a request for samples.
    pub fn sampled(&mut self, from: Contact, interval: u32, now: Duration, random: u32) {
        self.nodes.sampled(from, interval, now, random);
    }
}

#[cfg(test)]
mod tests;
