use super::*;
use crate::pipe::{ToKeeper, frame::Decoder};
use sift_wire::krpc::MAX_SAMPLES;

/// A day with something in the first and the last cell of each table.
pub(crate) fn day(day: u32) -> Snapshot {
    let mut tally = Tally::default();
    for (n, table) in (1..).zip(Table::ALL) {
        (0..5 * n).for_each(|_| tally.add(table, 0));
        (0..10 * n).for_each(|_| tally.add(table, table.cells() - 1));
    }
    tally.snapshot(day)
}

pub(crate) fn figures() -> Figures {
    Figures {
        hours: 24,
        seen: 1_200_000,
        once: 110_000,
        live_at_least: [1_300_000, 2_500_000],
        coverage_at_most: Some(48),
        decided: Some(Share::About(20)),
        waits: Some([120, LONGER]),
    }
}

/// SPEC 10.4: a count under five is "fewer than 5", also when somebody takes any two of them, or sums of them, from each other.
#[test]
fn no_count_under_five_can_be_worked_out() {
    for n in 0..5 {
        assert_eq!(Fives::of(n), Fives::default());
        assert_eq!(Fives::of(n).at_least(), None);
    }
    let told = |n| Fives::of(n).at_least().unwrap_or(0);
    for a in 0..60 {
        assert!(told(a) <= a && a < told(a) + 5);
        for b in 0..60 {
            let apart = told(a).abs_diff(told(b));
            assert!(apart == 0 || apart >= 5, "{a} {b}");
            assert!((told(a) + told(b)).is_multiple_of(5));
        }
    }
    let most = u32::from(u16::MAX) * 5;
    assert_eq!(told(most), most);
    assert_eq!(told(u32::MAX), most);
}

#[test]
fn each_table_has_its_own_cells() {
    let day = day(3);
    for (n, table) in (1..).zip(Table::ALL) {
        let cells = day.table(table);
        assert_eq!(cells.len(), table.cells());
        let (first, last) = (cells[0], cells[cells.len() - 1]);
        assert_eq!(first.at_least(), Some(5 * n));
        assert_eq!(last.at_least(), Some(10 * n));
        assert!(
            cells[1..cells.len() - 1]
                .iter()
                .all(|c| c.at_least().is_none())
        );
    }
    assert_eq!(Table::ALL.iter().map(|t| t.cells()).sum::<usize>(), CELLS);
}

#[test]
#[should_panic(expected = "cell < table.cells()")]
fn a_cell_of_the_next_table_is_a_mistake() {
    Tally::default().add(Table::Clients, Table::Clients.cells());
}

#[test]
fn a_tally_does_not_run_over() {
    let mut tally = Tally(vec![u32::MAX; CELLS]);
    tally.add(Table::Reach, 32);
    let most = Fives(u16::MAX);
    assert_eq!(tally.snapshot(0).table(Table::Reach)[32], most);
}

#[test]
fn a_snapshot_comes_back_as_it_was_or_not_at_all() {
    let day = day(9);
    let bytes = day.bytes();
    assert_eq!(bytes.len(), BYTES);
    assert!(Snapshot::of(9, &bytes).as_ref() == Some(&day));
    for wrong in [&bytes[..BYTES - 1], &bytes[..BYTES - 2], &[]] {
        assert_eq!(Snapshot::of(9, wrong), None);
    }
    assert_eq!(Snapshot::of(9, &[&bytes[..], &[0, 0]].concat()), None);
    // With nothing of what is in it
    assert_eq!(format!("{day:?}"), "the snapshot of day 9");
}

#[test]
fn two_parts_of_a_day_give_the_larger_of_each_cell() {
    let part = |cells: [u32; 2]| {
        let mut tally = Tally::default();
        for (cell, n) in cells.into_iter().enumerate() {
            (0..n).for_each(|_| tally.add(Table::Blocks, cell));
        }
        tally.snapshot(4)
    };
    let mut one = part([12, 7]);
    one.join(&part([6, 31]));
    assert!(one == part([10, 30]));
}

#[test]
fn what_a_node_says_of_itself_has_a_place() {
    let classes = [0, 1, 2, 3, 4, 7, 8, 1 << 21, 1 << 22, u64::MAX];
    let want = [1, 2, 3, 3, 4, 4, 5, 23, 23, 23];
    assert_eq!(classes.map(|n| load(Some(n))), want);
    assert_eq!(load(None), 0);
    assert_eq!(client(Some(*b"UT")), 0);
    assert_eq!(client(Some(*b"lt")), 3);
    assert_eq!(client(Some(*b"zz")), CLIENTS.len());
    assert_eq!(client(None), CLIENTS.len() + 1);
}

fn read(f: &Figures) -> Option<Figures> {
    let mut decoder = Decoder::<ToKeeper>::default();
    decoder.feed(ToKeeper::Figures(*f).frame().unwrap().bytes());
    match decoder.next() {
        Ok(Some(ToKeeper::Figures(read))) => Some(read),
        _ => None,
    }
}

#[test]
fn figures_come_through_only_as_a_panel_says_them() {
    type Change = fn(&mut Figures);
    let good: [Change; 7] = [
        |_| {},
        |f| f.hours = 1,
        |f| f.coverage_at_most = None,
        |f| f.decided = Some(Share::LessThan2),
        |f| f.decided = Some(Share::About(1000)),
        |f| (f.decided, f.waits) = (None, None),
        |f| (f.seen, f.once, f.live_at_least) = (0, 0, [0, 0]),
    ];
    for (n, change) in good.into_iter().enumerate() {
        let mut f = figures();
        change(&mut f);
        assert_eq!(read(&f), Some(f), "{n}");
    }
    let bad: [Change; 12] = [
        |f| f.hours = 0,
        |f| f.hours = 25,
        // Exact, where two digits are all there is
        |f| f.seen = 1_210_000,
        |f| f.once = 101,
        |f| f.once = 1_300_000,
        |f| f.live_at_least[0] = 1_100_000,
        |f| f.live_at_least[1] = 1_200_000,
        |f| f.coverage_at_most = Some(101),
        |f| f.decided = Some(Share::About(21)),
        |f| f.waits = Some([121, 300]),
        |f| f.waits = Some([300, 120]),
        |f| f.waits = Some([0, 120]),
    ];
    for (n, change) in bad.into_iter().enumerate() {
        let mut f = figures();
        change(&mut f);
        assert_eq!(read(&f), None, "{n}");
    }
    // Whatever the panel came to, its message is one the keeper takes
    let mut f = figures();
    f.live_at_least[1] = two_digits(u64::MAX);
    assert_eq!(read(&f).unwrap().live_at_least[1], MOST_HASHES);
}

#[test]
fn two_digits_are_left() {
    let all = [0, 9, 10, 99, 100, 109, 110, 12_999, u64::MAX];
    let want = [
        0,
        9,
        10,
        99,
        100,
        100,
        110,
        12_000,
        18_000_000_000_000_000_000,
    ];
    assert_eq!(all.map(two_digits), want);
}

/// Nothing in them says of how many torrents they are, but that there was one, or eleven when the smallest step is there.
#[test]
fn kinds_are_told_as_shares_in_steps() {
    assert_eq!(Kinds::of([0; 4]), None);
    assert_eq!(Kinds::of([1, 0, 0, 0]).unwrap().all(), [100, 0, 0]);
    assert_eq!(Kinds::of([250, 339, 49, 362]).unwrap().all(), [25, 30, 0]);
    let all = [3, 1000, 1_000_000].map(|n| Kinds::of([n, n, n, 0]).unwrap().all());
    assert_eq!(all, [[30; 3]; 3]);
    assert_eq!(Kinds::of([u64::MAX; 4]).unwrap().all(), [25; 3]);
    for good in [[0, 0, 0], [5, 45, 50], [100, 0, 0]] {
        assert_eq!(Kinds::read(good).unwrap().all(), good);
    }
    for bad in [[5, 50, 50], [1, 0, 0], [0, 33, 0], [255, 255, 255]] {
        assert_eq!(Kinds::read(bad), None);
    }
}

#[test]
fn an_hour_of_a_counter_has_a_bound() {
    use crate::pipe::Counter;
    // SPEC 8.4: 400 questions and 300 connections a second
    assert_eq!(Counter::QueriesSent.most_an_hour(), 1_440_000);
    assert_eq!(Counter::AnswersHeard.most_an_hour(), 1_440_000);
    assert_eq!(Counter::PeersTried.most_an_hour(), 1_080_000);
    assert_eq!(
        Counter::SamplesHeard.most_an_hour(),
        1_440_000 * MAX_SAMPLES as u64
    );
}
