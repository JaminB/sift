//! Days of a DHT of known size, without packets: how far the estimate is from the truth. Only hashes that are followed are
//! made, so 20 million are 312,500.

use super::*;
use std::{cmp::Reverse, collections::BinaryHeap};

#[derive(Debug, Clone, Copy)]
struct World {
    /// Nodes that give samples, and hashes there are at any time.
    nodes: u64,
    hashes: u64,
    /// Nodes that a hash is announced to, of which `answer` in a hundred give samples.
    holders: [u64; 2],
    answer: u64,
    /// Questions a second for samples.
    rate: f64,
    /// Of a hundred hashes, how many are replaced in a day.
    turnover: f64,
    /// Whether a node with the same store gives the same samples again.
    same: bool,
    gang: Gang,
}

#[derive(Debug, Clone, Copy, Default)]
struct Gang {
    net16s: u64,
    /// Its nodes in each.
    nodes: u64,
    /// How often each invented hash is given.
    times: u64,
}

const PLAIN: World = World {
    nodes: 2_000_000,
    hashes: 20_000_000,
    holders: [8, 8],
    answer: 60,
    rate: 85.0,
    turnover: 0.0,
    same: false,
    gang: Gang {
        net16s: 0,
        nodes: 0,
        times: 1,
    },
};

pub fn place(rng: &mut Rng, rows: usize) -> Place {
    let n = rng.number();
    Place {
        rows: [n % rows as u64, (n >> 32) % rows as u64].map(|n| n as usize),
        tag: (rng.number() as u32) << SHARE,
    }
}

/// How many followed hashes there were at some time of the last day, and at its end, and the panel.
fn days(w: &World, hours: u64, seed: u64) -> ([f64; 2], Panel) {
    let mut rng = Rng::new(seed);
    let unit = |rng: &mut Rng| (rng.number() >> 11) as f64 / 2f64.powi(53);
    let mut p = Panel::with([seed as u8; 32], SHARE, ROWS);
    let end = (hours * HOUR) as f64;
    let day = end - 24.0 * 3600.0;
    // All nodes are asked every six hours if there is time for it
    let period = (w.nodes as f64 * w.answer as f64 / 100.0 / w.rate).max(6.2 * 3600.0);
    let mean = w.hashes as f64 * (w.holders[0] + w.holders[1]) as f64 / 2.0 / w.nodes as f64;
    // What a node holds goes by how far its neighbours are: the sum of eight waits
    let store = |node: u64| {
        let mut rng = Rng::new(node ^ seed << 40);
        let sum: f64 = (0..8).map(|_| -unit(&mut rng).max(1e-12).ln()).sum();
        (
            mean * sum / 8.0,
            unit(&mut rng) * period,
            rng.below(100) < w.answer,
        )
    };
    let (mut ever, mut now) = (0.0, 0.0);
    let mut events: BinaryHeap<Reverse<(u32, u64)>> = BinaryHeap::new();
    let mut places = vec![];
    let there = w.hashes >> SHARE;
    let rate = w.turnover / 100.0 / 86_400.0;
    let new = (there as f64 * rate * end) as u64;
    for n in 0..there + new {
        let from = if n < there { 0.0 } else { unit(&mut rng) * end };
        let until = match rate > 0.0 {
            true => from - unit(&mut rng).max(1e-12).ln() / rate,
            false => f64::MAX,
        };
        ever += f64::from(until > day && from < end);
        now += f64::from(until > end);
        let at = rng.below(w.nodes);
        let [low, high] = w.holders;
        let holders = low + rng.below(high - low + 1);
        places.push(place(&mut rng, ROWS));
        for node in at..at + holders {
            let (holds, phase, answers) = store(node);
            if !answers {
                continue;
            }
            let given = 20.0 / holds.max(20.0);
            let once = unit(&mut rng) < given;
            let mut t = phase;
            while t < end.min(until) {
                let gives = if w.same { once } else { unit(&mut rng) < given };
                if t >= from && gives {
                    events.push(Reverse((t as u32, places.len() as u64 - 1)));
                }
                t += period;
            }
        }
    }
    let g = w.gang;
    // Answers an hour that count, of all of it
    let answers = g.net16s * (g.nodes / 6).min(NET_HOUR.into());
    let invented = (answers * hours * FIRST as u64) >> SHARE;
    for _ in 0..invented / g.times {
        places.push(place(&mut rng, ROWS));
        for _ in 0..g.times {
            events.push(Reverse((
                (unit(&mut rng) * end) as u32,
                places.len() as u64 - 1,
            )));
        }
    }
    while let Some(Reverse((t, n))) = events.pop() {
        let now = Duration::from_secs(t.into());
        p.pass(now);
        let place = places[n as usize];
        if follows(place.tag, p.share) {
            p.sighting(place, false, now);
        }
    }
    ([ever, now], p)
}

/// What part of the truth the two estimates are after so many hours, and what else is worth knowing.
fn measure(name: &str, w: &World, hours: u64, seed: u64) -> [f64; 2] {
    let ([ever, now], p) = days(w, hours, seed);
    // Of the followed ones, also when there are fewer than at first
    let ever = ever / 2f64.powi((p.share - SHARE) as i32);
    let seen = p.seen();
    let [.., s] = seen;
    let plain = (s.once as f64).powi(2) / (2.0 * s.twice.max(1) as f64) + s.all as f64;
    let part = live(&seen).map(|l| l / ever);
    println!(
        "{name}, {hours} h: seen {:.3}, estimate {:.3} to {:.3}, plain {:.3}, there at the end {:.3}, one in {}",
        s.all as f64 / ever,
        part[0],
        part[1],
        plain / ever,
        now / ever / 2f64.powi((p.share - SHARE) as i32),
        1 << p.share,
    );
    part
}

fn honest() -> [(&'static str, World); 13] {
    let h = PLAIN;
    let few = World {
        nodes: 200_000,
        ..h
    };
    [
        ("20M", h),
        (
            "20M, all nodes give samples",
            World {
                answer: 100,
                rate: 200.0,
                ..h
            },
        ),
        (
            "20M on 200,000 nodes",
            World {
                nodes: 200_000,
                ..h
            },
        ),
        (
            "20M on 200,000 nodes, four hold each",
            World {
                nodes: 200_000,
                holders: [4, 4],
                answer: 100,
                ..h
            },
        ),
        (
            "20M, one to eight hold each",
            World {
                holders: [1, 8],
                ..h
            },
        ),
        (
            "20M, a node always gives the same",
            World { same: true, ..h },
        ),
        (
            "20M, a fifth replaced in a day",
            World {
                turnover: 20.0,
                ..h
            },
        ),
        (
            "20M, all replaced in a day",
            World {
                turnover: 100.0,
                ..h
            },
        ),
        (
            "20M on 200,000 nodes, one to eight hold each",
            World {
                holders: [1, 8],
                ..few
            },
        ),
        (
            "20M on 200,000 nodes, all replaced in a day",
            World {
                turnover: 100.0,
                ..few
            },
        ),
        (
            "20M on 1,000,000 nodes, always the same",
            World {
                nodes: 1_000_000,
                same: true,
                ..h
            },
        ),
        (
            "20M on 500,000 nodes, always the same",
            World {
                nodes: 500_000,
                same: true,
                ..h
            },
        ),
        (
            "20M on 200,000 nodes, always the same",
            World { same: true, ..few },
        ),
    ]
}

/// A twentieth of the size, with as many hashes on a node and as much time for each.
fn small(w: World) -> World {
    World {
        nodes: w.nodes / 20,
        hashes: w.hashes / 20,
        rate: w.rate / 20.0,
        ..w
    }
}

#[test]
fn the_estimate_stays_under_the_truth_and_near_it() {
    for (name, w) in honest() {
        for hours in [2, 30] {
            let [least, most] = measure(name, &small(w), hours, 1);
            // When all were seen, the few seen once still make one or two that were not
            assert!(least <= most && most < 1.001, "{name}: {least} {most}");
            // How near depends on the world, and no factor holds for all of them: where nodes repeat themselves the numbers
            // agree, and are far too low
            assert!(
                least > 0.0 && (hours < 24 || !w.same || most - least < 0.01),
                "{name}"
            );
            assert!(hours < 24 || name != "20M" || least > 0.95, "{least}");
        }
    }
}

const GANGS: [(&str, Gang); 5] = [
    (
        "3,600 nodes in 240 /16",
        Gang {
            net16s: 240,
            nodes: 15,
            times: 1,
        },
    ),
    (
        "14,400 nodes in 240 /16",
        Gang {
            net16s: 240,
            nodes: 60,
            times: 1,
        },
    ),
    (
        "240 whole /16",
        Gang {
            net16s: 240,
            nodes: 65_536,
            times: 1,
        },
    ),
    (
        "240 whole /16, each hash twice",
        Gang {
            net16s: 240,
            nodes: 65_536,
            times: 2,
        },
    ),
    (
        "3,600 /16, 60 nodes each",
        Gang {
            net16s: 3600,
            nodes: 60,
            times: 1,
        },
    ),
];

/// What a gang invents raises the lower number by about as many as it gives, and not by their square.
#[test]
fn invented_hashes_raise_the_estimate_by_no_more_than_their_number() {
    let gang = Gang {
        net16s: 12,
        nodes: 65_536,
        times: 1,
    };
    let w = small(World {
        answer: 100,
        rate: 200.0,
        ..PLAIN
    });
    let [before, _] = measure("nobody", &w, 24, 1);
    let [least, most] = measure("12 whole /16", &World { gang, ..w }, 24, 1);
    let given = (12 * 32 * 20 * 24) as f64 / w.hashes as f64;
    assert!(
        least > before && least - before < given * 1.05,
        "{least} {given}"
    );
    assert!(most > 1.5, "{most}");
}

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.5 and in #41"]
fn the_panel_measured() {
    let (_, mut p) = days(&PLAIN, 24, 1);
    let start = std::time::Instant::now();
    p.tell();
    p.end_hour();
    println!("the end of an hour takes {:?}", start.elapsed());
    for (name, w) in honest() {
        for hours in [2, 24, 48] {
            measure(name, &w, hours, 1);
        }
    }
    for seed in [2, 3] {
        measure("20M", &PLAIN, 24, seed);
    }
    for (holders, answer) in [([3, 3], 60), ([2, 2], 100), ([1, 3], 60)] {
        for nodes in [200_000, 2_000_000] {
            let w = World {
                nodes,
                holders,
                answer,
                ..PLAIN
            };
            let name = format!("20M on {nodes} nodes, {holders:?} hold each");
            measure(&name, &w, 24, 1);
        }
    }
    for hours in [25, 48, 72, 96] {
        let (_, p) = days(&PLAIN, hours, 1);
        println!("known for a day after {hours} h: {:?}", p.old());
    }
    for (name, gang) in GANGS {
        measure(name, &World { gang, ..PLAIN }, 24, 1);
        let all = World {
            answer: 100,
            rate: 200.0,
            gang,
            ..PLAIN
        };
        measure(
            &format!("{name}, all honest nodes give samples"),
            &all,
            24,
            1,
        );
    }
}
