use super::*;
use sift_core::pipe::Budget;
use sift_net::sim::Rng;
use std::{collections::VecDeque, fmt::Write};

const SEC: Duration = Duration::from_secs(1);

fn budgets(queries: u32) -> Budgets {
    let b = Budget {
        queries,
        ..Budget::default()
    };
    Budgets::new(&b).unwrap()
}

/// What a way out does with a question that is sent through it.
trait Path {
    fn carries(&mut self, now: Duration, rng: &mut Rng) -> bool;
}

impl<F: FnMut(Duration, &mut Rng) -> bool> Path for F {
    fn carries(&mut self, now: Duration, rng: &mut Rng) -> bool {
        self(now, rng)
    }
}

/// Carries so many in each second of the clock and drops the rest, as the simulator's router does.
fn router(limit: impl Fn(Duration) -> u32) -> impl Path {
    let (mut second, mut count) = (0, 0);
    move |now: Duration, _: &mut Rng| {
        if second != now.as_secs() {
            (second, count) = (now.as_secs(), 0);
        }
        count += 1;
        count <= limit(now)
    }
}

/// Remembers every question for a while and has room for so many. Once full it drops what is new.
fn table(room: usize, keeps: Duration) -> impl Path {
    let mut known = VecDeque::new();
    move |now: Duration, _: &mut Rng| {
        while known.front().is_some_and(|t| *t + keeps <= now) {
            known.pop_front();
        }
        let ok = known.len() < room;
        if ok {
            known.push_back(now);
        }
        ok
    }
}

/// Whoever goes over the limit is cut off altogether for a while.
fn guard(limit: u32, off: Duration) -> impl Path {
    let mut router = router(move |_| limit);
    let mut until = Duration::ZERO;
    move |now: Duration, rng: &mut Rng| {
        if !router.carries(now, rng) && now >= until {
            until = now + off;
        }
        now >= until
    }
}

struct Run {
    pace: Pace,
    rng: Rng,
    now: Duration,
    late: VecDeque<(Duration, Ticket)>,
    /// Of new nodes, and of known ones, how many of 1,000 answer; and how many of 1,000 are known.
    answer: [u64; 2],
    known: u64,
    /// For each second: sent, and carried.
    seconds: Vec<(u32, u32)>,
}

impl Run {
    fn new(most: u32, answer: u64, seed: u64) -> Self {
        Self {
            pace: Pace::new(&budgets(most)),
            rng: Rng::new(seed),
            now: Duration::ZERO,
            late: VecDeque::new(),
            answer: [answer; 2],
            known: 0,
            seconds: Vec::new(),
        }
    }

    /// Asks as fast as it may.
    fn go(&mut self, path: &mut impl Path, until: Duration) {
        while self.now < until {
            if let Some(next) = self.pace.wait(self.now) {
                assert!(next > self.now);
                self.now = next;
                while self.late.front().is_some_and(|(at, _)| *at <= self.now) {
                    let (_, ticket) = self.late.pop_front().unwrap();
                    self.pace.answered(ticket);
                }
                continue;
            }
            let known = self.rng.below(1000) < self.known;
            let ticket = self.pace.sent(known, self.now, self.rng.number() as u32);
            let carried = path.carries(self.now, &mut self.rng);
            let second = self.now.as_secs() as usize;
            if self.seconds.len() <= second {
                self.seconds.resize(second + 1, (0, 0));
            }
            self.seconds[second].0 += 1;
            self.seconds[second].1 += u32::from(carried);
            if carried && self.rng.below(1000) < self.answer[usize::from(known)] {
                self.late.push_back((self.now + SEC / 5, ticket));
            }
        }
    }

    /// Sent a second, and the share of it that was lost on the way, over a stretch of the run.
    fn over(&self, from: usize, to: usize) -> (f64, f64) {
        let part = &self.seconds[from.min(self.seconds.len())..to.min(self.seconds.len())];
        let sum = |f: fn(&(u32, u32)) -> u32| f64::from(part.iter().map(f).sum::<u32>());
        let sent = sum(|s| s.0);
        (
            sent / (to - from) as f64,
            1.0 - sum(|s| s.1) / sent.max(1.0),
        )
    }

    /// Sent a second in each half minute, for people to read: `cargo test -p sift-crawler curve -- --nocapture`.
    fn curve(&self, name: &str) {
        let mut line = String::new();
        for n in 0..self.seconds.len() / 30 {
            write!(line, " {:.0}", self.over(n * 30, n * 30 + 30).0).unwrap();
        }
        println!("{name}:{line}");
    }
}

const MINUTE: usize = 60;

fn minutes(n: usize) -> Duration {
    SEC * (n * MINUTE) as u32
}

fn clear() -> impl Path {
    |_: Duration, _: &mut Rng| true
}

#[test]
fn curve_of_a_clear_path() {
    // However few answer, the budget is reached: slowly at first, and with few answers slower
    for (answer, seed, by) in [(900, 1, 6), (500, 2, 8), (150, 3, 16), (50, 4, 45)] {
        for seed in seed..seed + 5 {
            let mut run = Run::new(200, answer, seed);
            run.go(&mut clear(), minutes(60));
            run.curve(&format!("clear, {answer} of 1,000 answer"));
            assert!(run.over(0, 30).0 < 30.0);
            assert!(run.over(0, 60).0 < 45.0);
            let (rate, _) = run.over(by * MINUTE, 60 * MINUTE);
            let least = if answer > 100 { 170.0 } else { 100.0 };
            assert!(rate > least, "{answer}: {rate}");
        }
    }
}

#[test]
fn curve_of_a_router_with_a_limit() {
    for (limit, answer) in [
        (100, 500),
        (100, 150),
        (60, 900),
        (150, 300),
        (300, 500),
        (15, 500),
    ] {
        for seed in 5..10 {
            let mut run = Run::new(400, answer, seed);
            run.go(&mut router(move |_| limit), minutes(40));
            run.curve(&format!("router with {limit}, {answer} of 1,000 answer"));
            let (all, gone) = run.over(10 * MINUTE, 30 * MINUTE);
            println!("mean {all:.1}, dropped {:.1}%", 100.0 * gone);
            let (rate, dropped) = run.over(15 * MINUTE, 40 * MINUTE);
            let of = rate / f64::from(limit);
            // One step of 5 is a third of the smallest limit
            let (over, lost) = if limit < 20 { (1.5, 0.35) } else { (1.2, 0.15) };
            assert!((0.8..over).contains(&of), "{limit}, {answer}: {rate}");
            assert!(dropped < lost, "{limit}, {answer}: {dropped}");
            // No half minute far from the limit
            let most = if limit < 20 { 3.0 } else { 2.2 };
            for n in 30..80 {
                let of = run.over(n * 30, n * 30 + 30).0 / f64::from(limit);
                assert!((0.35..most).contains(&of), "{limit}, {answer}: {of} at {n}");
            }
        }
    }
}

#[test]
fn curve_of_a_full_table() {
    for seed in 5..10 {
        // Room for 100 a second
        let mut run = Run::new(400, 500, seed);
        run.go(&mut table(3000, 30 * SEC), minutes(40));
        run.curve("a table of 3,000 for 30 s");
        let (rate, dropped) = run.over(10 * MINUTE, 40 * MINUTE);
        assert!((85.0..115.0).contains(&rate), "{rate}");
        println!("mean {rate:.1}, dropped {:.1}%", 100.0 * dropped);
        assert!(dropped < 0.18, "{dropped}");
        // It cuts Sift off for 20 s each time, which no rate can tell from a dead path. It comes back every time
        let mut run = Run::new(400, 500, seed);
        run.go(&mut guard(100, 20 * SEC), minutes(40));
        run.curve("cut off for 20 s when over 100");
        let (rate, gone) = run.over(10 * MINUTE, 40 * MINUTE);
        println!("mean {rate:.1}, dropped {:.1}%", 100.0 * gone);
        assert!((40.0..100.0).contains(&rate), "{rate}");
    }
}

#[test]
fn curve_of_a_path_that_changes() {
    for seed in 5..10 {
        let mut run = Run::new(400, 500, seed);
        let limit = |now: Duration| match now.as_secs() {
            900..1800 => 40,
            _ => 150,
        };
        run.go(&mut router(limit), minutes(50));
        run.curve("a limit of 150, then 40, then 150");
        let rate = |from, to| run.over(from * MINUTE, to * MINUTE).0;
        assert!((120.0..180.0).contains(&rate(10, 15)));
        assert!((30.0..60.0).contains(&rate(22, 30)), "{}", rate(22, 30));
        assert!((120.0..180.0).contains(&rate(40, 50)), "{}", rate(40, 50));

        // Ten minutes in which nothing comes back, and nobody says so
        let mut run = Run::new(200, 500, seed);
        let limit = |now: Duration| match now.as_secs() {
            900..1500 => 0,
            _ => 1000,
        };
        run.go(&mut router(limit), minutes(50));
        run.curve("nothing for 10 minutes");
        let rate = |from, to| run.over(from * MINUTE, to * MINUTE).0;
        assert!(rate(20, 25) < 7.0, "{}", rate(20, 25));
        assert!(rate(35, 50) > 170.0, "{}", rate(35, 50));
    }
}

#[test]
fn curve_of_short_outages() {
    for seed in 5..10 {
        // For 2 s of every 30 nothing gets through
        let mut run = Run::new(200, 500, seed);
        let limit = |now: Duration| u32::from(now.as_secs() % 30 > 1) * 1000;
        run.go(&mut router(limit), minutes(40));
        run.curve("2 s of every 30 without a way out");
        let (rate, _) = run.over(15 * MINUTE, 40 * MINUTE);
        println!("mean {rate:.0}");
        assert!(rate > 150.0, "{rate}");
    }
}

/// What SPEC 12 says of nodes that know which rounds are the slower ones, and answer in no other.
#[test]
fn curve_of_nodes_that_answer_in_slower_rounds_only() {
    for seed in 5..10 {
        let mut run = Run::new(200, 500, seed);
        while run.now < minutes(40) {
            run.answer = [if run.pace.probe == 0 { 900 } else { 300 }; 2];
            run.go(&mut clear(), run.now + SEC / 10);
        }
        run.curve("900 of 1,000 answer in slower rounds, 300 in others");
        let (rate, _) = run.over(15 * MINUTE, 40 * MINUTE);
        println!("mean {rate:.0}");
        assert!((40.0..80.0).contains(&rate), "{rate}");
    }
}

#[test]
fn curve_of_other_nodes() {
    for seed in 5..10 {
        let mut run = Run::new(200, 600, seed);
        run.go(&mut clear(), minutes(10));
        run.answer = [250; 2];
        run.go(&mut clear(), minutes(30));
        run.curve("600 of 1,000 answer, then 250");
        let worst = (20..58).map(|n| run.over(n * 30, n * 30 + 30).0);
        assert!(worst.fold(200.0, f64::min) > 60.0);
        assert!(run.over(20 * MINUTE, 30 * MINUTE).0 > 150.0);

        // Who is asked changes all the time, and with it how many answer in all: from 455 to 840 of 1,000
        let mut run = Run::new(200, 400, seed);
        run.answer = [400, 950];
        for n in 0..60 {
            run.known = [100, 800][n / 5 % 2];
            run.go(&mut clear(), SEC * 30 * (n as u32 + 1));
        }
        run.curve("more known nodes, and fewer, by turns");
        let (rate, _) = run.over(10 * MINUTE, 30 * MINUTE);
        assert!(rate > 170.0, "{rate}");
    }
}

#[test]
fn a_lost_way_out_starts_over() {
    let mut run = Run::new(200, 500, 1);
    run.go(&mut clear(), minutes(10));
    assert!(run.pace.rate() > 130.0);
    let old = run.pace.sent(false, run.now, 0);
    run.pace.lost(run.now);
    assert_eq!(run.pace.rate(), START);
    // An answer to a question from before counts for nothing
    run.pace.answered(old);
    assert_eq!(run.pace.round.answered, [0, 0]);
    run.go(&mut clear(), minutes(20));
    assert!((run.over(10 * MINUTE, 11 * MINUTE).0) < 45.0);
    assert!(run.over(18 * MINUTE, 20 * MINUTE).0 > 170.0);
}

#[test]
fn it_starts_slowly_and_no_budget_is_exceeded() {
    for (most, start) in [(1, 1.0), (24, 24.0), (25, 25.0), (26, 25.0), (400, 25.0)] {
        assert_eq!(Pace::new(&budgets(most)).rate(), start);
    }
    for most in [1, 3, 10, 200, 400] {
        let mut run = Run::new(most, 900, 9);
        run.pace.rate = most.into();
        let mut times = Vec::new();
        let mut path = |now: Duration, _: &mut Rng| {
            times.push(now);
            true
        };
        run.go(&mut path, minutes(20));
        // In any second, wherever it begins
        for w in times.windows(most as usize + 1) {
            assert!(w[most as usize] - w[0] >= SEC, "{most}");
        }
        let mean = times.len() as f64 / 1200.0;
        assert!(mean > 0.6 * f64::from(most), "{most}: {mean}");
    }
}

#[test]
fn an_unused_rate_does_not_rise() {
    let mut run = Run::new(400, 900, 2);
    // Ten a second, though 25 may be asked
    for n in 1..6000 {
        run.go(&mut clear(), run.now);
        let now = SEC / 10 * n;
        if run.pace.wait(now).is_none() {
            let ticket = run.pace.sent(false, now, 0);
            run.pace.answered(ticket);
        }
    }
    run.pace.probe = 1;
    assert_eq!(run.pace.rate(), START);
}

#[test]
fn a_long_sleep_brings_no_burst() {
    let mut pace = Pace::new(&budgets(400));
    pace.rate = 400.0;
    let mut now = SEC;
    for sleep in [SEC, 3600 * SEC, 86_400 * 365 * SEC] {
        now += sleep;
        let mut count = 0;
        while pace.wait(now).is_none() {
            let _ = pace.sent(true, now, u32::MAX / 2);
            count += 1;
        }
        // What 50 ms allow, and the one that is due, give or take a rounding. Nobody answers here, so the rate may fall
        assert!((1..=22).contains(&count), "{sleep:?}: {count}");
    }
    // A clock that goes back lets nothing out
    assert!(pace.wait(SEC).is_some());
}

#[test]
fn the_pauses_are_no_clock() {
    let mut run = Run::new(100, 900, 3);
    run.pace.rate = 100.0;
    let mut times = Vec::new();
    let mut path = |now: Duration, _: &mut Rng| {
        times.push(now.as_secs_f64());
        true
    };
    run.go(&mut path, minutes(5));
    let pauses: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    let n = pauses.len() as f64;
    let mean = pauses.iter().sum::<f64>() / n;
    let spread = (pauses.iter().map(|p| (p - mean).powi(2)).sum::<f64>() / n).sqrt();
    // 0.58 for an even spread from none to twice the mean; a clock has 0
    assert!(spread / mean > 0.5, "{}", spread / mean);
    // And one pause says nothing about the next
    let echo = echo(&pauses, 1);
    assert!(echo.abs() < 0.1, "{echo}");
}

#[test]
fn few_questions_say_nothing_and_one_answer_counts_once() {
    let mut pace = Pace::new(&budgets(400));
    for (asked, rate) in [(49, 25.0), (49, 25.0), (50, 25.0), (50, 17.5)] {
        pace.judge([asked.into(), 0.0], [0.0, 0.0], 1.0);
        assert_eq!(pace.rate, rate, "{asked}");
    }
    // One in 50 is just alive, and with nothing to compare it to it may go on
    pace.judge([500.0, 0.0], [9.0, 0.0], 1.0);
    assert_eq!(pace.rate, 17.5 * LESS);
    pace.judge([500.0, 0.0], [10.0, 0.0], 1.0);
    assert_eq!(pace.rate, 17.5 * LESS + STEP);
    // Which also starts the count anew
    pace.judge([500.0, 0.0], [9.0, 0.0], 1.0);
    assert_eq!(pace.rate, 17.5 * LESS + STEP);
    for _ in 0..50 {
        pace.judge([500.0, 0.0], [0.0, 0.0], 1.0);
    }
    assert_eq!(pace.rate, LEAST);
}

/// Of 1,000 questions 500 answers are expected, chance is worth 32 and [`LOSS`] 40: under 429 is a bad round.
#[test]
fn only_the_second_bad_round_in_a_row_slows_down() {
    let start = || {
        let mut pace = Pace::new(&budgets(400));
        pace.rate = 100.0;
        pace.expect = [Some(0.5), None];
        pace
    };
    let judge = |pace: &mut Pace, answers: &[u32]| {
        for n in answers {
            pace.judge([1000.0, 0.0], [f64::from(*n), 0.0], 1.0);
        }
        pace.rate
    };
    for (answers, rate) in [
        (&[429][..], 105.0),
        (&[428], 100.0),
        (&[428, 429], 105.0),
        (&[428, 429, 428], 105.0),
        (&[428, 428], 70.0),
        // Dead ones count alike, and one after the other it goes on
        (&[0, 428], 70.0),
        (&[428, 0], 70.0),
        (&[0, 0, 0], 49.0),
        // A third that is good again
        (&[428, 428, 500], 75.0),
    ] {
        let got = judge(&mut start(), answers);
        assert!((got - rate).abs() < 1e-9, "{answers:?}: {got}");
    }
    // Slower, and 1.2 times as close to what was expected: the way out it is. Less than that: other nodes
    assert_eq!(BETTER, 1.2);
    let mut pace = start();
    assert!((judge(&mut pace, &[300, 300, 361]) - 49.0).abs() < 1e-9);
    assert_eq!(pace.expect[0], Some(0.5));
    let mut pace = start();
    assert!((judge(&mut pace, &[300, 300, 359]) - 70.0).abs() < 1e-9);
    assert_eq!(pace.expect[0], Some(0.359));
    assert_eq!((pace.lost, pace.bad), (None, 0));
    // A dead round is nothing to compare the next one to
    let mut pace = start();
    judge(&mut pace, &[300, 300]);
    assert_eq!(pace.lost, Some(0.6));
    judge(&mut pace, &[0]);
    assert_eq!(pace.lost, None);
    judge(&mut pace, &[300]);
    assert_eq!(pace.expect[0], Some(0.5));
}

#[test]
fn a_round_is_judged_when_the_last_answer_had_its_time() {
    let mut pace = Pace::new(&budgets(400));
    pace.rate = 100.0;
    let ticket = pace.sent(false, SEC, 0);
    pace.round.asked = [2000, 0];
    pace.look(3 * SEC);
    assert_eq!(pace.round.ended, Some(3 * SEC));
    // Not counted any more
    let late = pace.sent(false, 3 * SEC, 0);
    assert_eq!((late.round, pace.round.asked), (None, [2000, 0]));
    let ms = Duration::from_millis(1);
    pace.look(5 * SEC - ms);
    assert_eq!(pace.round.number, 0);
    pace.answered(ticket);
    assert_eq!(pace.round.answered, [1, 0]);
    pace.look(5 * SEC);
    assert_eq!((pace.round.number, pace.round.asked), (1, [0, 0]));
}

/// Slower rounds at a fixed distance would show from outside: with eight rounds of 5 s it was a wave of 40 s.
#[test]
fn the_slower_rounds_are_no_clock() {
    let mut run = Run::new(200, 500, 4);
    run.go(&mut clear(), minutes(10));
    let (mut last, mut seen) = (None, [0; 20]);
    let mut number = run.pace.round.number;
    while run.now < minutes(300) {
        run.go(&mut clear(), run.now + SEC / 10);
        if run.pace.round.number != number {
            number = run.pace.round.number;
            if run.pace.probe == 0 {
                let before = last.replace(number);
                seen[(number - before.unwrap_or(number)) as usize] += 1;
            }
        }
    }
    println!("rounds from one slower one to the next: {seen:?}");
    for (n, times) in seen.iter().enumerate().skip(1) {
        assert_eq!(*times > 10, (5..=11).contains(&n), "{n}: {times}");
    }
    let sent: Vec<f64> = run.seconds[10 * MINUTE..]
        .iter()
        .map(|s| s.0.into())
        .collect();
    let echo = |lag| echo(&sent, lag);
    let most = (15..120).map(|lag| (echo(lag), lag));
    let (most, lag) = most.fold((0.0, 0), |a, b| if b.0 > a.0 { b } else { a });
    println!("the most like itself after {lag} s: {most:.2}");
    assert!(most < 0.3, "{most} at {lag}");
}

/// How much a series is like itself `lag` later: 1 is the same again.
fn echo(series: &[f64], lag: usize) -> f64 {
    let n = series.len() as f64;
    let mean = series.iter().sum::<f64>() / n;
    let spread = series.iter().map(|p| (p - mean).powi(2)).sum::<f64>();
    let both = series.iter().zip(&series[lag..]);
    both.map(|(a, b)| (a - mean) * (b - mean)).sum::<f64>() / spread
}

#[test]
fn a_round_is_as_long_as_it_must_be() {
    let ends = |asked, answered, after| {
        let mut pace = Pace::new(&budgets(400));
        pace.next_round(SEC);
        pace.round.asked = [asked, 0];
        pace.round.answered = [answered, 0];
        pace.look(SEC + after);
        pace.round.ended.is_some()
    };
    let ms = Duration::from_millis(1);
    for (asked, answered, after, end) in [
        (300, 200, 3 * SEC, true),
        (300, 200, 3 * SEC - ms, false),
        (299, 200, 3 * SEC, false),
        (300, 199, 3 * SEC, false),
        // A dead path answers nothing, and that is not worth 30 s of questions
        (1_999, 0, 3 * SEC, false),
        (2_000, 0, 3 * SEC, true),
        (2_000, 0, 3 * SEC - ms, false),
        (0, 0, 30 * SEC - ms, false),
        (0, 0, 30 * SEC, true),
    ] {
        assert_eq!(
            ends(asked, answered, after),
            end,
            "{asked} {answered} {after:?}"
        );
    }
}

/// The same through the simulator's own link, with its latency, and nodes of which half never answer.
#[test]
fn it_finds_the_limit_of_the_simulated_link() {
    use sift_net::{
        sim::{Answer, Link, Reply, Sim, What, World, run, until},
        transport::Transport,
    };
    use sift_wire::{
        addr::Filter,
        id::NodeId,
        krpc::{Query, Tx},
    };
    use std::{collections::HashMap, net::SocketAddrV4};
    use tokio::time::timeout;

    struct Half;
    impl World for Half {
        fn datagram(&mut self, to: SocketAddrV4, data: &[u8], _: Duration) -> Vec<Reply> {
            let answers = to.ip().octets()[3].is_multiple_of(2);
            let reply = Reply {
                from: to,
                data: data.to_vec(),
                after: Duration::ZERO,
            };
            answers.then_some(reply).into_iter().collect()
        }
        fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
            Answer::Silent
        }
    }
    run(async {
        let link = Link {
            per_second: Some(120),
            lost_per_mille: 50,
            ..Link::default()
        };
        let sim = Sim::new(1, link, Half);
        let filter = Filter::new(vec![]);
        let mut rng = Rng::new(8);
        let mut ids = Rng::new(9);
        let own = NodeId(ids.bytes());
        let mut pace = Pace::new(&budgets(400));
        let mut open = HashMap::new();
        loop {
            while let Some(next) = pace.wait(sim.now()) {
                let left = next - sim.now();
                if let Ok((_, data)) = timeout(left, sim.recv()).await {
                    let ticket = open.remove(&data[..]);
                    ticket.into_iter().for_each(|t| pace.answered(t));
                } else {
                    until(&sim, next).await;
                }
            }
            if sim.now() > minutes(30) {
                break;
            }
            let to = SocketAddrV4::new((80 << 24 | rng.below(1 << 24) as u32).into(), 6881);
            let target = NodeId(ids.bytes());
            let data = Query::FindNode { target }.encode(&own, Tx(ids.bytes()));
            sim.send(filter.allow(to).unwrap(), &data).unwrap();
            let ticket = pace.sent(false, sim.now(), rng.number() as u32);
            open.insert(data, ticket);
        }
        let sent = sim.sent();
        let mut minute = [0u32; 30];
        for s in &sent {
            assert!(matches!(s.what, What::Datagram(_)));
            if let Some(n) = minute.get_mut(s.at.as_secs() as usize / 60) {
                *n += 1;
            }
        }
        println!(
            "a minute, through the simulated link of 120: {:?}",
            minute.map(|n| n / 60)
        );
        assert!(minute[0] < 45 * 60);
        for n in &minute[10..] {
            assert!((70 * 60..170 * 60).contains(n), "{minute:?}");
        }
    });
}
