//! The one question to put before anything is sent to a node: may I, now? It joins the rate, which is a budget, with
//! what each node is owed.

use crate::{
    budget::Budgets,
    courtesy::Nodes,
    pace::{Pace, Ticket},
};
use sift_core::mark::InstallKey;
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
}

impl Queries {
    /// `key` is that of the install: the times of the nodes are kept across restarts under it.
    pub fn new(b: &Budgets, key: &InstallKey) -> Self {
        Self {
            pace: Pace::new(b),
            nodes: Nodes::new(key),
        }
    }

    /// Whether this question may be sent to this node. If so, it is counted, and has to be sent at once. A refusal counts
    /// nothing. `known` says that this address has answered from this port in this run; `random` is from the system's generator, new
    /// each time.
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
            return Err(Wait::Node(until));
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
