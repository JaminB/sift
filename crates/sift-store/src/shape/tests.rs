use super::*;
use crate::records::tests::{Ram, Rng};
use sift_core::shape::{LONGER, Share, Table, Tally};

fn made() -> Ram {
    let ram = Ram::default();
    make(ram.disk()).unwrap();
    ram
}

/// A day with this count in one cell.
fn snapshot(day: u32, count: u32) -> Snapshot {
    let mut tally = Tally::default();
    (0..count).for_each(|_| tally.add(Table::Blocks, 9));
    tally.snapshot(day)
}

fn cell(s: &Snapshot) -> Option<u32> {
    s.table(Table::Blocks)[9].at_least()
}

fn hour(questions: u32) -> Hour {
    let mut hour = Hour::default();
    hour.count(Counter::QueriesSent, questions);
    hour
}

fn figures() -> Figures {
    Figures {
        hours: 7,
        seen: 1200,
        once: 300,
        live_at_least: [1300, 2500],
        coverage_at_most: Some(48),
        decided: Some(Share::About(20)),
        waits: Some([120, LONGER]),
    }
}

fn write(ram: &Ram, days: &[Snapshot], hours: &[(u32, Hour)]) -> Result<(), Fault> {
    add(ram.disk(), days, &hours.iter().copied().collect())
}

#[test]
fn what_was_written_is_there() {
    let ram = made();
    assert_eq!(list(ram.disk()), Ok((vec![], BTreeMap::new())));
    let mut one = hour(1234);
    one.coverage = Some(figures().into());
    one.kinds = Kinds::read([20, 0, 80]);
    write(
        &ram,
        &[snapshot(7, 12), snapshot(8, 3)],
        &[(200, one), (201, hour(500))],
    )
    .unwrap();
    let (days, hours) = list(ram.disk()).unwrap();
    assert_eq!(days, [7, 8]);
    assert_eq!(hours[&200].counted(Counter::QueriesSent), 1200);
    assert_eq!(hours[&200].coverage, one.coverage);
    assert_eq!(hours[&200].kinds, one.kinds);
    assert_eq!((hours[&201].coverage, hours[&201].kinds), (None, None));
    assert_eq!(cell(&day(ram.disk(), 7).unwrap().unwrap()), Some(10));
    assert_eq!(cell(&day(ram.disk(), 8).unwrap().unwrap()), None);
    assert_eq!(day(ram.disk(), 9), Ok(None));
}

/// A day and an hour can have several parts, one for each run of Sift.
#[test]
fn parts_of_a_day_and_of_an_hour_are_joined() {
    let ram = made();
    let mut first = hour(1000);
    first.kinds = Kinds::read([5, 10, 15]);
    let mut later = hour(2000);
    later.coverage = Some(figures().into());
    write(&ram, &[snapshot(7, 30)], &[(5, first)]).unwrap();
    write(&ram, &[snapshot(7, 20)], &[(5, later)]).unwrap();
    let hours = list(ram.disk()).unwrap().1;
    assert_eq!(hours[&5].counted(Counter::QueriesSent), 3000);
    assert_eq!(
        (hours[&5].kinds, hours[&5].coverage),
        (first.kinds, later.coverage)
    );
    assert_eq!(cell(&day(ram.disk(), 7).unwrap().unwrap()), Some(30));
}

/// The keeper believes no number: each stops at what a crawler can come to in an hour, in memory and in the file.
#[test]
fn no_sum_goes_past_its_bound() {
    let most = |c: Counter| c.most_an_hour();
    let mut all = Hour::default();
    for counter in Counter::ALL {
        (0..2000).for_each(|_| all.count(*counter, u32::MAX));
        assert_eq!(all.counted(*counter), most(*counter));
    }
    let mut twice = all;
    twice.join(&all);
    assert_eq!(twice, all);
    let ram = made();
    (0..3).for_each(|_| write(&ram, &[], &[(5, all)]).unwrap());
    let hours = list(ram.disk()).unwrap().1;
    assert_eq!(
        hours[&5].counted(Counter::PeersTried),
        two_digits(most(Counter::PeersTried))
    );
}

/// SPEC 4.4, 8.5: what of the panel would tell of refused torrents over many runs is not in the file, and an hour with few
/// connections has no exact number of them.
#[test]
fn a_history_has_no_exact_number_and_nothing_of_the_decided() {
    let bytes = |f: Figures| {
        let ram = made();
        let mut hour = hour(99);
        hour.count(Counter::PeersTried, 7);
        hour.coverage = Some(f.into());
        write(&ram, &[], &[(5, hour)]).unwrap();
        let there = list(ram.disk()).unwrap().1[&5];
        assert_eq!(there.counted(Counter::QueriesSent), 0);
        assert_eq!(there.counted(Counter::PeersTried), 0);
        ram.bytes()
    };
    let without = Figures {
        decided: None,
        waits: None,
        ..figures()
    };
    assert!(bytes(figures()) == bytes(without));
    // Each number in the file, by its name. One more does not compile
    let Hour {
        counts: [_questions, _answers, _connections, _samples],
        coverage: _,
        kinds: _,
    } = hour(0);
}

#[test]
fn numbers_that_nobody_wrote_are_damage() {
    let good = Hour {
        coverage: Some(figures().into()),
        kinds: Kinds::read([5, 10, 15]),
        ..hour(100)
    };
    assert_eq!(Hour::of(good.numbers()), Some(good));
    assert_eq!(Hour::of([0; NUMBERS]), Some(Hour::default()));
    for (at, n) in [
        (COUNTERS, 256),
        (COUNTERS + 5, 257),
        (COUNTERS + 7, 300),
        (COUNTERS + 7, 99),
    ] {
        let mut bad = good.numbers();
        bad[at] = n;
        assert_eq!(Hour::of(bad), None, "{at}");
    }
}

#[test]
fn the_oldest_days_are_thinned_to_one_a_week() {
    // Day 4 was a Monday
    let gone = |days: &[u32]| goes(days.iter().copied());
    assert_eq!(gone(&[]), None);
    assert_eq!(gone(&[4, 5, 6, 11, 12]), Some(6));
    assert_eq!(gone(&[4, 5, 11, 12]), Some(5));
    assert_eq!(gone(&[4, 11, 12, 17, 18]), Some(17));
    assert_eq!(gone(&[10, 11, 18]), Some(10));
    let mut all: Vec<u32> = (4..4 + 70).collect();
    while all.len() > 20 {
        let day = goes(all.iter().copied()).unwrap();
        all.retain(|d| *d != day);
    }
    // One of each of the first weeks, and the last ones whole
    assert_eq!(all[..8], [4, 11, 18, 25, 32, 39, 46, 53]);
    assert!(
        all[8..].is_sorted() && all.ends_with(&[67, 68, 69, 70, 71, 72, 73]),
        "{all:?}"
    );
}

/// Random bytes in the first cells and none in the rest: a row of any length up to the longest there can be.
fn heavy(rng: &mut Rng, day: u32, full: usize) -> Snapshot {
    let mut bytes: Vec<u8> = (0..full / 8)
        .flat_map(|_| rng.next().to_le_bytes())
        .collect();
    bytes.resize(BYTES, 0);
    Snapshot::of(day, &bytes).unwrap()
}

/// SPEC 10.4: 64 MiB, whatever a crawler sends. All rows are as long as they can be, then of any length, with all the hours
/// there may be.
#[test]
fn the_file_stays_under_its_limit() {
    let ram = made();
    let mut rng = Rng(3);
    let mut most = 0;
    let hours: Vec<_> = (0..MAX_HOURS as u32 + 100)
        .map(|h| (h, hour(5000)))
        .collect();
    write(&ram, &[], &hours).unwrap();
    let kept = list(ram.disk()).unwrap().1;
    assert_eq!(kept.len() as u64, MAX_HOURS);
    assert_eq!(kept.first_key_value().unwrap().0, &100);
    for day in 0..80 {
        let full = if day < 45 { BYTES } else { rng.below(BYTES) };
        write(
            &ram,
            &[heavy(&mut rng, day, full)],
            &[(50_000 + day, hour(100))],
        )
        .unwrap();
        most = most.max(ram.bytes().len() as u64);
    }
    assert!(most < MAX_BYTES - (8 << 20), "{most}");
    let (days, _) = list(ram.disk()).unwrap();
    assert!((30..70).contains(&days.len()), "{}", days.len());
    assert!(days.contains(&79));
}

/// Cut off after each step that reaches the disk, as by a kill and as by a power cut: the file is as before the write or as
/// after it, and the next write goes well.
#[test]
fn a_write_that_is_cut_off_is_there_whole_or_not_at_all() {
    let begun = made();
    write(&begun, &[snapshot(7, 10)], &[(5, hour(1000))]).unwrap();
    let whole = Ram::of(begun.bytes());
    let from = whole.steps();
    write(
        &whole,
        &[snapshot(7, 20), snapshot(8, 5)],
        &[(5, hour(2000))],
    )
    .unwrap();
    let steps = whole.steps() - from;
    assert!(steps > 5, "{steps}");
    let mut rng = Rng(9);
    let mut seen = [0, 0];
    for cut in 0..=steps {
        let ram = Ram::of(begun.bytes());
        ram.breaks(cut..usize::MAX);
        let done = write(&ram, &[snapshot(7, 20), snapshot(8, 5)], &[(5, hour(2000))]);
        assert!(matches!(done, Ok(()) | Err(Fault::Io(_))), "{cut} {done:?}");
        let after = [ram.bytes()].into_iter();
        let after = after.chain((0..6).map(|_| ram.after_a_cut(&mut rng)));
        for bytes in after {
            let ram = Ram::of(bytes);
            let (days, hours) = list(ram.disk()).unwrap();
            let there = hours[&5].counted(Counter::QueriesSent);
            let cell = cell(&day(ram.disk(), 7).unwrap().unwrap());
            let new = days == [7, 8];
            assert!(new || days == [7]);
            // What is said to be written is
            assert!(new || done.is_err(), "{cut}");
            assert_eq!(
                (there, cell),
                if new {
                    (3000, Some(20))
                } else {
                    (1000, Some(10))
                }
            );
            seen[usize::from(new)] += 1;
            write(&ram, &[snapshot(9, 5)], &[]).unwrap();
        }
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

/// Damage anywhere is found when the file is opened, or does no harm: never a wrong number, and never the end of the process.
#[test]
fn a_damaged_file_is_told_from_a_good_one() {
    let ram = made();
    write(&ram, &[snapshot(7, 50)], &[(5, hour(1000))]).unwrap();
    let good = ram.bytes();
    let want = list(ram.disk());
    let mut found = 0;
    for at in (0..good.len()).step_by(good.len() / 300) {
        let mut bytes = good.clone();
        bytes[at] ^= 0x55;
        let ram = Ram::of(bytes);
        match list(ram.disk()) {
            Err(e) => {
                assert_eq!(e, Fault::Damaged, "{at}");
                found += 1;
            }
            there => assert_eq!(there, want, "{at}"),
        }
    }
    assert!(found > 20, "{found}");
    for bytes in [
        vec![],
        vec![7; 5000],
        good[..good.len() / 2].to_vec(),
        good[..100].to_vec(),
    ] {
        let ram = Ram::of(bytes);
        assert_eq!(list(ram.disk()), Err(Fault::Damaged));
        assert_eq!(write(&ram, &[], &[(5, hour(1))]), Err(Fault::Damaged));
    }
}

#[test]
fn a_file_of_another_form_is_not_read() {
    for (schema, want) in [(SCHEMA + 1, Fault::Newer), (0, Fault::Damaged)] {
        let ram = made();
        {
            let db = open(ram.disk()).unwrap();
            let tx = begin(&db).unwrap();
            tx.open_table(META)
                .unwrap()
                .insert(META_SCHEMA, schema)
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(write(&ram, &[snapshot(7, 5)], &[]), Err(want));
    }
}

#[test]
fn a_row_that_is_no_snapshot_is_damage() {
    let ram = made();
    let short = compress_to_vec(&[1; 100], LEVEL);
    let long = compress_to_vec(&vec![1; BYTES + 2], LEVEL);
    for row in [&b"plum"[..], &short, &long] {
        let db = open(ram.disk()).unwrap();
        let tx = begin(&db).unwrap();
        tx.open_table(DAYS).unwrap().insert(7, row).unwrap();
        tx.commit().unwrap();
        drop(db);
        assert_eq!(day(ram.disk(), 7), Err(Fault::Damaged));
        assert_eq!(write(&ram, &[snapshot(7, 5)], &[]), Err(Fault::Damaged));
    }
}
