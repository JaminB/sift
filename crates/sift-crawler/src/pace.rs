//! How many questions a second the way out carries (H4, SPEC 8.3): found by asking, and never over the budget.
//!
//! A router that is asked to carry too much drops the rest without a word, and so does one whose table of connections is
//! full. What shows is that fewer questions are answered. But most nodes never answer anyway, and how many do changes
//! with who is asked. So the share that answers says nothing; what says something is that it falls when Sift goes faster
//! and comes back when it goes slower:
//!
//! * Questions are counted in rounds of one rate. A round ends with enough of them, and is judged when the
//!   last has had its time.
//! * Every so often a round is slower, by [`LESS`], and shows the share to expect: one for nodes that have answered
//!   before and one for new ones. If it were learnt from all rounds, a path a little too full would soon pass for nodes
//!   that answer a little less, and a lot too full after that.
//! * As many answers as expected: [`STEP`] faster, if the rate was used at all.
//! * Clearly fewer, twice in a row: the rate goes down, by [`LESS`]. Once is not enough, or a way out that fails for 2 s
//!   now and then would hold Sift at a third of what it carries. If the next round is no better, the rate was not the reason. The
//!   nodes are other ones now, and their share is the one to expect from here on.
//! * Next to none, twice in a row: nothing can be learnt, and it goes down to [`LEAST`] until somebody answers.

use crate::{budget::Budgets, courtesy::share, window::Window};
use std::time::Duration;

/// Questions a second at the start, and the least.
const START: f64 = 25.0;
const LEAST: f64 = 5.0;
/// Faster by this many a second.
const STEP: f64 = 5.0;
/// Slower by this factor.
const LESS: f64 = 0.7;

/// A round lasts at least so long and has at least so many questions and answers, unless it gets too long. It is the
/// answers that make it certain: chance moves the number of 200 by 7% at most, two times out of three.
const SHORTEST: Duration = Duration::from_secs(3);
const LONGEST: Duration = Duration::from_secs(30);
const ENOUGH: u32 = 300;
const ANSWERS: u32 = 200;
/// So many questions are enough with any number of answers: a path may have died.
const MANY: u32 = 2000;
/// From one slower round to the next there are so many, drawn anew each time: at a fixed distance they would be a mark to
/// know Sift by.
const PROBE: std::ops::RangeInclusive<u32> = 5..=11;
/// With fewer, a round says nothing.
const FEW: u32 = 50;
/// How long an answer may take (SPEC 13).
pub(crate) const TIMEOUT: Duration = Duration::from_secs(2);

/// Fewer than this share of what was expected is a loss, once chance is allowed for.
const LOSS: f64 = 0.92;
/// A slower round is better when it got this much closer to what was expected. If the way out is the limit it gets
/// 1 / 0.7 = 1.43 times as close.
const BETTER: f64 = 1.2;
/// With fewer than 1 answer to 50 questions the way out is taken for dead.
const DEAD: f64 = 0.02;

/// What a sender that woke up late may catch up on. A machine that slept for an hour gets no more.
const LATE: Duration = Duration::from_millis(50);

/// Every time is the time since the crawler started, from a clock that never goes back.
pub struct Pace {
    most: f64,
    rate: f64,
    /// When the next question may leave.
    next: Duration,
    recent: Window,
    round: Round,
    /// The share to expect of new nodes, and of those that have answered before.
    expect: [Option<f64>; 2],
    /// After a loss: how much of the expected came then.
    lost: Option<f64>,
    /// Bad rounds in a row, not counting the slower ones in between.
    bad: u32,
    /// Rounds until the next slower one, which is this one at 0.
    probe: u32,
    /// Of the numbers that came with the questions, for the next distance between slower rounds.
    random: u32,
}

#[derive(Default)]
struct Round {
    number: u64,
    began: Duration,
    /// No more questions are counted from here on.
    ended: Option<Duration>,
    asked: [u32; 2],
    answered: [u32; 2],
}

/// Goes with a question, and comes back with its answer.
#[derive(Debug)]
#[must_use = "bring it back when the answer comes"]
pub struct Ticket {
    /// Of a question that is not counted, none.
    round: Option<u64>,
    known: bool,
}

#[cfg(test)]
impl Ticket {
    pub fn is_known(&self) -> bool {
        self.known
    }
}

impl Pace {
    pub fn new(b: &Budgets) -> Self {
        let most = b.queries().into();
        Self {
            most,
            rate: START.min(most),
            next: Duration::ZERO,
            recent: Window::new(b.queries()),
            round: Round::default(),
            expect: [None; 2],
            lost: None,
            bad: 0,
            probe: 1,
            random: 0,
        }
    }

    /// Questions a second, for now.
    pub fn rate(&self) -> f64 {
        match self.probe {
            0 => self.rate * LESS,
            _ => self.rate,
        }
    }

    /// When a question may be sent, if none may be sent now.
    pub fn wait(&mut self, now: Duration) -> Option<Duration> {
        self.look(now);
        let next = (now < self.next).then_some(self.next);
        next.max(self.recent.full(now))
    }

    /// Counts a question that is about to be sent. `known` says that its node has answered before in this run. The pause
    /// after it is anything from none to twice the mean: evenly spaced questions would be a mark to know Sift by.
    pub fn sent(&mut self, known: bool, now: Duration, random: u32) -> Ticket {
        let pause = share(Duration::from_secs_f64(2.0 / self.rate()), random);
        self.next = self
            .next
            .max(now.saturating_sub(LATE))
            .saturating_add(pause);
        self.recent.add(now);
        self.random = self.random.rotate_left(7) ^ random;
        let counts = self.round.ended.is_none();
        if counts {
            self.round.asked[usize::from(known)] += 1;
        }
        Ticket {
            round: counts.then_some(self.round.number),
            known,
        }
    }

    /// An answer came in time, from the node asked. An error is one too: the way there and back was open. A question
    /// without an answer needs no word.
    pub fn answered(&mut self, ticket: Ticket) {
        if ticket.round == Some(self.round.number) {
            self.round.answered[usize::from(ticket.known)] += 1;
        }
    }

    /// The way out was lost. What comes back may be another one, so everything starts over.
    pub fn lost(&mut self, now: Duration) {
        self.rate = START.min(self.most);
        self.expect = [None; 2];
        self.lost = None;
        self.bad = 0;
        self.probe = 1;
        self.next_round(now);
    }

    fn next_round(&mut self, now: Duration) {
        self.round = Round {
            number: self.round.number + 1,
            began: now,
            ..Round::default()
        };
    }

    fn look(&mut self, now: Duration) {
        let r = &mut self.round;
        match r.ended {
            None => {
                let long = now.saturating_sub(r.began);
                let asked = r.asked[0] + r.asked[1];
                let answered = r.answered[0] + r.answered[1];
                let enough = asked >= MANY || asked >= ENOUGH && answered >= ANSWERS;
                if long >= LONGEST || long >= SHORTEST && enough {
                    r.ended = Some(now);
                }
            }
            Some(ended) if now >= ended.saturating_add(TIMEOUT) => {
                let long = ended.saturating_sub(r.began).as_secs_f64();
                let (asked, answered) = (r.asked.map(f64::from), r.answered.map(f64::from));
                match self.probe {
                    0 => self.learn(asked, answered, true),
                    _ => self.judge(asked, answered, long),
                }
                self.probe = self.probe.checked_sub(1).unwrap_or_else(|| {
                    let more = self.random % (PROBE.end() - PROBE.start() + 1);
                    PROBE.start() + more - 1
                });
                self.next_round(now);
            }
            Some(_) => {}
        }
    }

    fn judge(&mut self, asked: [f64; 2], answered: [f64; 2], seconds: f64) {
        let all = asked[0] + asked[1];
        if all < FEW.into() {
            return;
        }
        if answered[0] + answered[1] < DEAD * all {
            self.lost = None;
            self.slower();
            return;
        }
        // Expected answers, those that came, and how far chance takes the two apart
        let (mut due, mut came, mut spread) = (0.0, 0.0, 0.0);
        for k in 0..2 {
            if let Some(share) = self.expect[k] {
                due += asked[k] * share;
                came += answered[k];
                spread += asked[k] * share * (1.0 - share);
            }
        }
        let loss = came < LOSS * due - 2.0 * spread.sqrt();
        let part = if due > 0.0 { came / due } else { 1.0 };
        if !loss {
            self.bad = 0;
            // After a loss, this round was as slow as a probe. Otherwise only what is not known at all is learnt from it
            let slow = self.lost.take().is_some();
            self.learn(asked, answered, slow);
            if all > 0.8 * self.rate * seconds {
                self.rate = (self.rate + STEP).min(self.most);
            }
        } else if self.lost.is_some_and(|before| part < before * BETTER) {
            self.lost = None;
            self.bad = 0;
            self.expect = [0, 1].map(|k| match asked[k] >= FEW.into() {
                true => Some(answered[k] / asked[k]),
                false => self.expect[k].map(|share| share * part),
            });
        } else {
            // At the same rate as before, this round is nothing to compare the next one to
            self.lost = self.slower().then_some(part);
        }
    }

    /// After a bad round, if it was not the first. Says whether it did.
    fn slower(&mut self) -> bool {
        self.bad = self.bad.saturating_add(1);
        let again = self.bad > 1;
        if again {
            self.rate = (self.rate * LESS).max(LEAST.min(self.most));
        }
        again
    }

    /// What to expect, from a slow round. A share that is higher by more than chance is believed at once: what was expected before came
    /// from a path that was too full.
    fn learn(&mut self, asked: [f64; 2], answered: [f64; 2], slow: bool) {
        for k in 0..2 {
            let now = answered[k] / asked[k];
            if asked[k] < FEW.into() || now < DEAD || !slow && self.expect[k].is_some() {
                continue;
            }
            self.expect[k] = Some(match self.expect[k] {
                Some(share) if now < share + 2.0 * (share * (1.0 - share) / asked[k]).sqrt() => {
                    share + (now - share) / 4.0
                }
                _ => now,
            });
        }
    }
}

#[cfg(test)]
mod tests;
