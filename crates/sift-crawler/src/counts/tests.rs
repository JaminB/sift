use super::*;
use sift_core::shape::Fives;
use sift_net::sim::Rng;
use sift_wire::{
    addr::Filter,
    id::InfoHash,
    krpc::{Node, Samples},
};
use std::net::{Ipv4Addr, SocketAddrV4};

const MIN: Duration = Duration::from_secs(60);
/// Noon of a day in 2026.
const NOON: Duration = Duration::from_secs(20_700 * DAY + 12 * HOUR);

fn at(ip: u32, port: u16) -> Contact {
    let at = SocketAddrV4::new(Ipv4Addr::from_bits(ip), port);
    Filter::new(vec![]).allow(at).unwrap()
}

/// Hosts of 20.0.0.0/12, each with a /24 of its own.
fn host(n: u32) -> Contact {
    at(20 << 24 | n << 8 | 9, 6881)
}

fn answer(id: [u8; 4]) -> Response {
    let mut own = [7; 20];
    own[..4].copy_from_slice(&id);
    Response {
        id: NodeId(own),
        nodes: vec![],
        samples: None,
        peers: vec![],
        interval: 0,
        client: Some(*b"LT"),
    }
}

fn samples(id: [u8; 4], first: [u8; 4], total: u64) -> Response {
    let mut hash = [9; 20];
    hash[..4].copy_from_slice(&first);
    let samples = Samples {
        hashes: vec![InfoHash(hash), InfoHash([0; 20])],
        total: Some(total),
    };
    Response {
        samples: Some(samples),
        ..answer(id)
    }
}

fn counts() -> Counts {
    Counts::new([3; 20], NOON)
}

/// Cells that are not "fewer than 5", with what they say.
fn cells(c: &Counts, table: Table) -> Vec<(usize, u32)> {
    let day = c.snapshot().unwrap();
    let cells = day.table(table).iter().map(|c: &Fives| c.at_least());
    let cells = cells.enumerate();
    cells.filter_map(|(n, c)| Some((n, c?))).collect()
}

#[test]
fn a_node_that_answers_is_in_each_table_once() {
    let mut c = counts();
    assert_eq!(c.snapshot(), None);
    for n in 0..10 {
        // Two answers, and another id in the second
        c.heard(host(n), &samples([1, 2, 0x80, 0], [1, 2, 0x81, 0], 5), MIN);
        c.heard(host(n), &answer([9, 9, 9, 9]), MIN);
    }
    assert_eq!(cells(&c, Table::Answered), [(0x0102, 10)]);
    assert_eq!(cells(&c, Table::Named), []);
    assert_eq!(cells(&c, Table::Blocks), [(20 << 8, 10)]);
    assert_eq!(cells(&c, Table::Loads), [(load(Some(5)).into(), 10)]);
    assert_eq!(cells(&c, Table::Clients), [(client(Some(*b"LT")), 10)]);
    // 01 02 80 and 01 02 81: the first 23 bits. Only the first hash counts, or one node would be many
    assert_eq!(cells(&c, Table::Reach), [(23, 10)]);
    assert_eq!(cells(&c, Table::Hours), [((20 << 4) * 24 + 12, 10)]);
    assert_eq!(c.snapshot().unwrap().day, 20_700);
}

/// The samples may come with the second answer.
#[test]
fn a_node_that_gives_samples_later_is_counted_for_them_then() {
    let mut c = counts();
    for n in 0..5 {
        c.heard(host(n), &answer([1; 4]), MIN);
        assert_eq!(cells(&c, Table::Loads), []);
    }
    (0..5).for_each(|n| c.heard(host(n), &samples([1; 4], [1; 4], 0), MIN));
    assert_eq!(cells(&c, Table::Loads), [(1, 5)]);
    // As far as four bytes tell
    assert_eq!(cells(&c, Table::Reach), [(32, 5)]);
    assert_eq!(cells(&c, Table::Answered), [(0x0101, 5)]);
}

/// SPEC 10.4: four nodes are the same as none.
#[test]
fn fewer_than_five_nodes_do_not_leave_the_crawler() {
    let mut c = counts();
    (0..4).for_each(|n| c.heard(host(n), &samples([1; 4], [1; 4], 0), MIN));
    let few = c.snapshot().unwrap();
    assert!(few == Tally::default().snapshot(20_700));
    c.heard(host(4), &samples([1; 4], [1; 4], 0), MIN);
    assert!(c.snapshot().unwrap() != few);
}

/// One host with every port and any id it likes is worth four nodes, which is "fewer than 5".
#[test]
fn a_host_with_every_port_does_not_reach_a_number() {
    let mut c = counts();
    for port in 1..5000 {
        let id = (u32::from(port) << 20).to_be_bytes();
        c.heard(at(20 << 24 | 1, port), &answer([1, 1, id[0], id[1]]), MIN);
    }
    assert!(c.snapshot().unwrap() == Tally::default().snapshot(20_700));
}

fn naming(by: u32, named: std::ops::Range<u32>) -> Response {
    let node = |n| Node {
        id: NodeId([5; 20]),
        contact: host(n),
    };
    Response {
        nodes: named.map(node).collect(),
        ..answer([by as u8; 4])
    }
}

/// SPEC 10.2: a node that is only named is counted apart from one that answered.
#[test]
fn a_named_node_is_no_node_that_answered() {
    let mut c = counts();
    (100..105).for_each(|n| c.heard(host(n), &answer([1; 4]), MIN));
    // Five of the ten have answered. Of what the same host says later in the hour nothing counts
    c.heard(host(0), &naming(0, 100..110), MIN);
    c.heard(host(0), &naming(0, 110..120), MIN);
    assert_eq!(cells(&c, Table::Named), [(0x0505, 5)]);
    // Others name them too, and five more
    c.heard(host(1), &naming(1, 105..115), MIN);
    assert_eq!(cells(&c, Table::Named), [(0x0505, 10)]);
    assert_eq!(cells(&c, Table::Answered), [(0x0101, 5)]);
    // The next hour the first host counts again
    c.clock(NOON + 60 * MIN);
    c.heard(host(0), &naming(0, 115..120), 61 * MIN);
    assert_eq!(cells(&c, Table::Named), [(0x0505, 15)]);
}

#[test]
fn a_day_ends_by_the_days_clock_and_an_hour_within_it() {
    let mut c = counts();
    let all = |c: &mut Counts| (0..5).for_each(|n| c.heard(host(n), &answer([1; 4]), MIN));
    all(&mut c);
    assert_eq!(c.clock(NOON + 59 * MIN), None);
    assert_eq!(c.clock(NOON + 60 * MIN), None);
    all(&mut c);
    let block = (20 << 4) * 24;
    assert_eq!(cells(&c, Table::Hours), [(block + 12, 5), (block + 13, 5)]);
    assert_eq!(cells(&c, Table::Blocks), [(20 << 8, 5)]);
    let ended = c.clock(NOON + 12 * 60 * MIN).unwrap();
    assert_eq!(ended.day, 20_700);
    assert_eq!(ended.table(Table::Blocks)[20 << 8].at_least(), Some(5));
    // Nothing yet of the new one, and a day in which nobody answered is not told
    assert_eq!(c.snapshot(), None);
    assert_eq!(c.clock(NOON + 40 * 60 * MIN), None);
    all(&mut c);
    assert_eq!(cells(&c, Table::Blocks), [(20 << 8, 5)]);
    // Put back within the day, no node is counted again for an hour that was there
    c.clock(NOON + 43 * 60 * MIN);
    all(&mut c);
    let before = cells(&c, Table::Hours);
    assert_eq!(c.clock(NOON + 40 * 60 * MIN), None);
    all(&mut c);
    assert_eq!(cells(&c, Table::Hours), before);
    // A clock that is put back over midnight ends the day as well
    assert_eq!(c.clock(NOON).unwrap().day, 20_702);
}

/// Hardly any of 300,000 nodes is taken for another one, and none is counted twice.
#[test]
fn a_sieve_counts_too_few_and_never_too_many() {
    let mut rng = Rng::new(4);
    let all: Vec<u64> = (0..300_000).map(|_| rng.number()).collect();
    let mut sieve = Sieve::new(THIS_HOUR);
    let new = all.iter().filter(|n| sieve.add(**n)).count();
    assert!((298_500..300_000).contains(&new), "{new}");
    assert!(all.iter().all(|n| sieve.holds(*n) && !sieve.add(*n)));
    let strange = (0..10_000).filter(|_| sieve.holds(rng.number())).count();
    assert!(strange < 100, "{strange}");
    sieve.clear();
    assert!(!sieve.holds(all[0]));
}

/// SPEC 10.4: 60,000 at most, of the last hour, and a fair part of each minute.
#[test]
fn the_marks_have_a_limit_and_an_end() {
    let mut c = counts();
    let minute = |c: &mut Counts, m: u32| {
        for n in 0..1100 {
            let mut answer = naming(m, 0..0);
            let named = 1 << 19 | m << 11 | n;
            answer.nodes = vec![Node {
                id: NodeId([5; 20]),
                contact: host(named),
            }];
            c.heard(host(m << 11 | n), &answer, m * MIN);
        }
    };
    (0..60).for_each(|m| minute(&mut c, m));
    let dots = c.dots(59 * MIN);
    assert_eq!(dots.len(), MOST_DOTS);
    assert_eq!(dots.iter().filter(|d| d.answered).count(), MOST_DOTS / 2);
    // Of 1,100 in a minute 500, and not the first of them
    let of = |m: u8| dots.iter().filter(|d| d.id == [m; 3]).count();
    assert!((0..60).all(|m| m == 5 || of(m) == 500), "{}", of(7));
    // The next one takes the place of the first
    minute(&mut c, 60);
    assert_eq!(c.dots(60 * MIN).len(), MOST_DOTS);
    assert!(c.dots(60 * MIN).iter().all(|d| d.id != [0; 3]));
    assert_eq!(c.dots(100 * MIN).len(), 20 * 1000);
    assert_eq!(c.dots(120 * MIN), []);
}

#[test]
fn which_marks_are_kept_is_chance() {
    let mut dots = Dots(vec![Minute::default(); MINUTES]);
    let mut rng = Rng::new(8);
    for n in 0..5000u32 {
        let [_, _, a, b] = n.to_be_bytes();
        let id = [&[a, b][..], &[0; 18]].concat().try_into().unwrap();
        let dot = Dot::new(&NodeId(id), host(1), 0, true);
        dots.add(dot, Duration::ZERO, rng.number());
    }
    let number = |d: Dot| u16::from_be_bytes([d.id[0], d.id[1]]);
    let kept: Vec<_> = dots.all(Duration::ZERO).map(number).collect();
    assert_eq!(kept.len(), DOTS);
    let late = kept.iter().filter(|n| **n >= 2500).count();
    assert!((200..300).contains(&late), "{late}");
}

/// SPEC 10.1, 10.4: a mark has 24 bits of the id and the /16, and says nothing of itself.
#[test]
fn a_mark_holds_no_address_and_no_id() {
    let mut c = counts();
    let answer = samples([1, 2, 3, 4], [1; 4], 0);
    c.heard(at(0x1415_1617, 6881), &answer, MIN);
    let dots = c.dots(MIN);
    // Named one by one: another field does not compile here
    let [
        Dot {
            id,
            load,
            block,
            answered,
        },
    ] = dots[..]
    else {
        panic!("one mark");
    };
    assert_eq!((id, load, block, answered), ([1, 2, 3], 1, 0x1415, true));
    assert_eq!(format!("{dots:?} {c:?}"), "[Dot] Counts");
}

#[test]
fn the_largest_files_are_told_as_shares() {
    let kinds = Kinds::default();
    kinds.count(None);
    assert_eq!(kinds.shares(), None);
    let all = [
        (Lies::Own, 10),
        (Lies::ButTheEnd, 6),
        (Lies::Inside, 2),
        (Lies::Other, 1),
    ];
    for (lies, n) in all {
        (0..n).for_each(|_| kinds.count(Some(lies)));
    }
    // Whoever counts has a copy of its own
    kinds.clone().count(Some(Lies::Other));
    assert_eq!(kinds.shares().unwrap().all(), [50, 30, 10]);
}
