use super::*;
use sift_wire::id::InfoHash;
use std::io::Cursor;

/// A day in 2027, in seconds.
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

/// Numbers that look random, as marks do (splitmix64). A real mark costs too much time by the million.
fn random(n: u64) -> u64 {
    let z = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn entry(n: u64) -> Entry {
    let both = u128::from(random(2 * n)) << 64 | u128::from(random(2 * n + 1));
    Entry(both.to_le_bytes())
}

fn mark(n: u8) -> Mark {
    Mark::of(&key(), &InfoHash([n; 20]))
}

fn written(set: &Set) -> (Vec<u8>, Slots) {
    let mut out = Vec::new();
    let slots = set.write(&key(), &mut out).unwrap();
    (out, slots)
}

fn read(bytes: &[u8]) -> Result<Found, Bad> {
    Set::read(bytes, &key())
}

/// A file with ten marks in the filters and `batches` in the slots.
fn file(batches: &[std::ops::Range<u64>]) -> (Vec<u8>, Slots) {
    let mut set = Set::new(NOW);
    (0..10).for_each(|n| assert!(set.insert(entry(n))));
    let (bytes, mut slots) = written(&set);
    let mut file = Cursor::new(bytes);
    for b in batches {
        append(&mut slots, &mut file, b.clone());
    }
    (file.into_inner(), slots)
}

fn append(slots: &mut Slots, file: &mut Cursor<Vec<u8>>, new: std::ops::Range<u64>) {
    let new: Vec<_> = new.map(entry).collect();
    slots.append(&key(), &new, file, |_| Ok(())).unwrap();
}

fn holds(set: &Set, mut which: std::ops::Range<u64>) -> bool {
    which.all(|n| set.holds(entry(n)))
}

#[test]
fn an_empty_set_holds_nothing_and_comes_back() {
    let (bytes, _) = written(&Set::new(NOW));
    assert_eq!(bytes.len(), 16 + 16 + 1 + 9 + 32 + 16 + SLOTS * SLOT);
    let found = read(&bytes).unwrap();
    assert!(!found.torn && (0..1000).all(|n| !found.set.holds(entry(n))));
    assert_eq!(found.slots.room(), SLOTS);
}

#[test]
fn marks_in_filters_and_slots_come_back() {
    let (bytes, slots) = file(&[10..13, 13..600]);
    let found = read(&bytes).unwrap();
    assert!(!found.torn && holds(&found.set, 0..600));
    assert!(!holds(&found.set, 600..601));
    assert_eq!(found.slots.room(), SLOTS - 590);
    assert_eq!(slots.room(), SLOTS - 590);
    // Written again, all are in the filters
    let (bytes, slots) = written(&found.set);
    assert_eq!(slots.room(), SLOTS);
    assert!(holds(&read(&bytes).unwrap().set, 0..600));
}

/// Two full slabs. SPEC 4.4: about one in a thousand for a generation.
#[test]
fn no_mark_is_forgotten_and_few_others_are_barred() {
    const MANY: u64 = 3 << 20;
    let mut set = Set::new(NOW);
    let mut barred = 0;
    for n in 0..MANY {
        barred += u64::from(!set.insert(entry(n)));
    }
    let g = &set.generations[0];
    assert_eq!(g.slabs.len(), 2);
    assert!(g.slabs[0].full());
    // Those it took for others left a little room
    assert_eq!(g.slabs[1].entries, (2 << 20) - barred);
    assert!(holds(&set, 0..MANY));
    let wrong = (MANY..MANY + (1 << 20)).filter(|n| set.holds(entry(*n)));
    let share = wrong.count() as f64 / (1 << 20) as f64;
    assert!((0.0007..0.0012).contains(&share), "{share}");
    assert!(barred < MANY / 500, "{barred}");
}

/// SPEC 8.4: both processes hold one.
#[test]
fn growth_stops_at_a_size_that_is_still_read() {
    let mut set = Set::new(NOW);
    for n in 0..GENERATIONS as u64 {
        set.age(NOW + n * PERIOD);
        set.generations[n as usize].slabs = (0..SLABS)
            .map(|nth| Slab {
                entries: Slab::bytes(nth) as u64 / 2,
                bits: vec![0; Slab::bytes(nth)],
            })
            .collect();
    }
    assert!(set.full());
    let bytes = set.pieces(&key()).bytes();
    assert!(bytes > 56 << 20 && bytes <= MAX_BYTES, "{bytes}");
    let entries: u64 = set.generations[0].slabs.iter().map(|s| s.entries).sum();
    assert_eq!(entries, 7 << 20);
    // What must not be lost still goes in
    assert!(set.insert(entry(1)) && set.holds(entry(1)));
    assert_eq!(set.generations[3].slabs.len(), SLABS);
    assert!(set.age(NOW + 4 * PERIOD) && !set.full());
    // A full slab that is not the last one is no end
    set.insert(entry(1));
    set.generations[3].slabs[0].entries = 1 << 20;
    assert!(!set.full());
}

#[test]
fn a_full_view_takes_what_the_keeper_sends_only() {
    let mut view = View(Set::new(NOW));
    assert!(view.refused(&mark(1)));
    assert!(view.holds(&mark(1)) && !view.0.full());
    let slabs = |n| Slab {
        entries: u64::MAX,
        bits: vec![0; Slab::bytes(n)],
    };
    view.0.generations[0].slabs = (0..SLABS).map(slabs).collect();
    assert!(!view.refused(&mark(2)));
    view.learn(&mark(3));
    assert!(!view.holds(&mark(2)) && view.holds(&mark(3)));
}

/// The pipe sends them one by one and holds no second set.
#[test]
fn the_pieces_are_the_file_and_no_copies() {
    let mut set = Set::new(NOW);
    set.insert(entry(1));
    let pieces = set.pieces(&key());
    let whole: Vec<u8> = pieces.iter().flatten().copied().collect();
    assert_eq!(whole.len(), pieces.bytes());
    assert!(whole == written(&set).0);
    let slab = &set.generations[0].slabs[0].bits;
    assert!(pieces.iter().any(|p| std::ptr::eq(p, &slab[..])));
    assert!(pieces.iter().all(|p| p.len() <= 8 << 20));
    assert_eq!(format!("{pieces:?}"), "Pieces");
    // And read as they come, in whatever sizes
    struct Few<'a>(&'a [u8]);
    impl Read for Few<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = out.len().min(1000);
            self.0.read(&mut out[..n])
        }
    }
    assert!(Set::read(Few(&whole), &key()).unwrap().set.holds(entry(1)));
}

#[test]
fn a_reader_that_fails_or_never_ends_is_damaged() {
    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let (bytes, _) = file(&[]);
    for n in [0, 20, 1000, bytes.len() - 1, bytes.len()] {
        let cut = bytes[..n].chain(Fails);
        assert_eq!(Set::read(cut, &key()).unwrap_err(), Bad::Damaged);
    }
    let more = bytes.chain(io::repeat(0));
    assert_eq!(Set::read(more, &key()).unwrap_err(), Bad::Damaged);
}

#[test]
fn marks_an_hour_follow_the_smaller_budget() {
    // The defaults of SPEC 8.4: 5 torrents a second
    assert_eq!(marks_an_hour(200, 128), 18_000);
    assert_eq!(marks_an_hour(400, 128), 23_040);
    assert_eq!(marks_an_hour(1, 512), 90);
    assert_eq!(marks_an_hour(400, 1), 180);
    assert_eq!(marks_an_hour(0, 0), 0);
    assert_eq!(marks_an_hour(u32::MAX, u32::MAX), u32::MAX);
}

#[test]
fn a_quota_takes_so_many_in_its_time_and_no_more() {
    let mut q = Quota::new(2, 3600);
    assert!(q.take(5) && q.take(3599) && !q.take(3599));
    // Said once
    assert!(q.tell(3599) && !q.tell(3599));
    assert!(q.take(3600) && q.tell(3600));
    assert!(q.take(7199) && !q.take(7199) && !q.tell(7199));
    assert!(q.take(7200));
    assert!(!Quota::new(0, 3600).take(0));
    assert_eq!(format!("{q:?}"), "Quota");
}

#[test]
fn half_of_what_a_day_can_bring_is_many() {
    assert_eq!(many_a_day(marks_an_hour(200, 128)), 216_000);
    assert_eq!(many_a_day(u32::MAX), u32::MAX);
}

#[test]
fn a_time_counts_after_an_even_hour() {
    let mut c = Clock::default();
    assert!(!c.steady(NOW, 0) && !c.steady(NOW + 3599, 3599));
    // A little off, as a clock that is being adjusted
    assert!(c.steady(NOW + 3660, 3600) && c.steady(NOW + 3700, 3700));
    for jump in [NOW + 3761, NOW - DAY, NOW + 400 * DAY] {
        let mut c = Clock::default();
        c.steady(NOW, 0);
        assert!(c.steady(NOW + 3600, 3600));
        assert!(!c.steady(jump, 3700), "{jump}");
        assert!(!c.steady(jump + 3599, 7299) && c.steady(jump + 3600, 7300));
    }
    assert!(!c.steady(u64::MAX, 4000) && !c.steady(0, u64::MAX));
}

/// Added on the first day of a generation, in the middle and on the last.
#[test]
fn a_mark_stays_270_to_360_days() {
    for day in [0, 45, 89] {
        let mut set = Set::new(NOW);
        let mut last = 0;
        for d in 0..=400 {
            set.age(NOW + d * DAY);
            if d == day {
                set.insert(entry(1));
            }
            if set.holds(entry(1)) {
                last = d;
            }
        }
        assert_eq!(last, 359, "{day}");
    }
}

#[test]
fn a_mark_met_again_stays_longer() {
    let mut set = Set::new(NOW);
    assert!(set.insert(entry(1)));
    assert!(!set.insert(entry(1)));
    assert!(set.age(NOW + PERIOD));
    // In an older generation, which goes sooner
    assert!(set.insert(entry(1)));
    for n in 2..=4 {
        assert!(set.age(NOW + n * PERIOD));
        assert!(set.holds(entry(1)));
    }
    assert!(set.age(NOW + 5 * PERIOD));
    assert!(!set.holds(entry(1)));
}

#[test]
fn ages_come_back_from_the_file() {
    let mut set = Set::new(NOW);
    for n in 0..4 {
        set.age(NOW + n * PERIOD);
        set.insert(entry(n));
    }
    let mut set = read(&written(&set).0).unwrap().set;
    assert_eq!(set.generations.len(), 4);
    assert!(!set.age(NOW + 4 * PERIOD - 1));
    assert!(holds(&set, 0..4));
    assert!(set.age(NOW + 4 * PERIOD));
    assert!(!set.holds(entry(0)) && holds(&set, 1..4));
}

/// Forgetting is the harm here, so no clock may empty the set.
#[test]
fn a_wrong_clock_costs_one_generation_at_most() {
    let fresh = || {
        let mut set = Set::new(NOW);
        set.insert(entry(1));
        set
    };
    // Seventy years ahead: one, however often it is asked
    let mut set = fresh();
    let far = NOW + 70 * 365 * DAY;
    assert!(set.age(far));
    assert!((0..100).all(|n| !set.age(far + n)));
    // Back again: the next one comes after 90 days and not after 70 years
    assert!(!set.age(NOW));
    assert!(!set.age(NOW + PERIOD - 1));
    assert!(set.age(NOW + PERIOD));
    assert!(set.holds(entry(1)));

    // Never set, at each of many starts
    let mut set = fresh();
    for n in 0..10 {
        assert!(!set.age(0) && !set.age(CLOCK_IS_SET - 1));
        assert!(!set.age(NOW + n));
    }
    assert_eq!(set.generations.len(), 1);
    // Nor when the set was made
    let mut set = Set::new(0);
    set.insert(entry(1));
    assert!(!set.age(CLOCK_IS_SET + PERIOD - 1));
    assert!(set.age(NOW) && !set.age(NOW + 1));
}

/// The last write stopped after any number of its bytes.
#[test]
fn a_write_cut_off_loses_only_what_it_wrote() {
    let (before, mut slots) = file(&[10..13, 13..20]);
    let mut after = Cursor::new(before.clone());
    append(&mut slots, &mut after, 20..23);
    let after = after.into_inner();
    let start = before.len() - (SLOTS - 10) * SLOT;
    for cut in 0..=3 * SLOT {
        let mut bytes = before.clone();
        bytes[start..start + cut].copy_from_slice(&after[start..start + cut]);
        let found = read(&bytes).unwrap();
        let whole = (cut / SLOT) as u64;
        assert_eq!(found.torn, !cut.is_multiple_of(SLOT), "{cut}");
        assert!(holds(&found.set, 0..20 + whole));
        assert!(!holds(&found.set, 20 + whole..21 + whole));
    }
}

/// A disk writes the sectors of one batch in any order.
#[test]
fn a_batch_with_any_sectors_missing_loses_only_itself() {
    let (before, mut slots) = file(std::slice::from_ref(&(10..300)));
    let mut after = Cursor::new(before.clone());
    append(&mut slots, &mut after, 300..300 + BATCH as u64);
    let after = after.into_inner();
    let first = (before.len() - (SLOTS - 290) * SLOT) / 512;
    let last = (before.len() - (SLOTS - 290 - BATCH) * SLOT).div_ceil(512);
    for n in 0..200 {
        let mut bytes = before.clone();
        for s in first..last {
            if random(n * 100 + s as u64) & 1 == 1 {
                let s = s * 512..(s + 1) * 512;
                bytes[s.clone()].copy_from_slice(&after[s]);
            }
        }
        let found = read(&bytes).unwrap();
        assert!(holds(&found.set, 0..300), "{n}");
    }
}

#[test]
fn a_shorter_or_longer_file_is_damaged() {
    let (bytes, _) = file(std::slice::from_ref(&(10..13)));
    let len = bytes.len();
    let near = (0..200).chain([1000, 2 << 20, len - SLOTS * SLOT, len - 24, len - 1]);
    for n in near {
        assert_eq!(read(&bytes[..n]).unwrap_err(), Bad::Damaged, "{n}");
    }
    assert_eq!(
        read(&[&bytes[..], &[0]].concat()).unwrap_err(),
        Bad::Damaged
    );
}

#[test]
fn a_changed_byte_is_noticed() {
    let (mut bytes, _) = file(std::slice::from_ref(&(10..1000)));
    let slots = bytes.len() - SLOTS * SLOT;
    // The first in the slots that may count as a write that was cut off
    let window = slots + (990 - BATCH) * SLOT;
    let head = (0..60).chain(slots - 48..slots - 16);
    let spread = (0..40).map(|n| 60 + random(n) as usize % (slots - 76));
    let in_slots = (0..100).map(|n| slots + random(n) as usize % (window - slots));
    let empty = [slots + 2000 * SLOT, bytes.len() - 1];
    for at in head.chain(spread).chain(in_slots).chain(empty) {
        bytes[at] ^= 0x10;
        let bad = read(&bytes).unwrap_err();
        let key = (16..32).contains(&at);
        assert_eq!(bad, if key { Bad::OtherKey } else { Bad::Damaged }, "{at}");
        bytes[at] ^= 0x10;
    }
    assert!(!read(&bytes).unwrap().torn);
    bytes[window - 1] ^= 0x10;
    assert_eq!(read(&bytes).unwrap_err(), Bad::Damaged);
    bytes[window - 1] ^= 0x10;
    // The count: as if it was being written when it was cut off
    for at in slots - 16..slots {
        bytes[at] ^= 0x10;
        let found = read(&bytes).unwrap();
        assert!(found.torn && !found.lost && holds(&found.set, 0..1000));
        bytes[at] ^= 0x10;
    }
    // From here on it cannot be told from a write that was cut off
    bytes[window] ^= 0x10;
    let found = read(&bytes).unwrap();
    assert!(found.torn && !holds(&found.set, 744..745));
    assert!(holds(&found.set, 0..744) && holds(&found.set, 745..1000));
}

#[test]
fn another_key_is_no_damage() {
    let (bytes, _) = file(&[]);
    let other = InstallKey::new([8; 32]);
    assert_eq!(Set::read(&bytes[..], &other).unwrap_err(), Bad::OtherKey);
    assert_eq!(View::read(&bytes[..], &other).unwrap_err(), Bad::OtherKey);
}

/// A slot that is good in one file is not in another, or in another place.
#[test]
fn a_slot_belongs_to_its_file_and_place() {
    let (one, _) = file(std::slice::from_ref(&(10..500)));
    let mut set = Set::new(NOW);
    set.insert(entry(1));
    let (mut two, _) = written(&set);
    let slots = |b: &[u8]| b.len() - SLOTS * SLOT;
    let from = slots(&two);
    two[from..].copy_from_slice(&one[slots(&one)..]);
    assert_eq!(read(&two).unwrap_err(), Bad::Damaged);

    let mut moved = one;
    let at = slots(&moved);
    moved.copy_within(at..at + SLOT, at + SLOT);
    assert_eq!(read(&moved).unwrap_err(), Bad::Damaged);
}

#[test]
fn slots_know_their_file_and_their_end() {
    let (bytes, mut slots) = file(&[]);
    assert!(slots.belong_to(&mut Cursor::new(&bytes)).unwrap());
    let short = &bytes[..bytes.len() - 1];
    assert!(!slots.belong_to(&mut Cursor::new(short)).unwrap());
    let (other, _) = written(&Set::new(NOW));
    assert!(!slots.belong_to(&mut Cursor::new(other)).unwrap());
    let mut same_length = bytes.clone();
    let at = bytes.len() - SLOTS * SLOT - 17;
    same_length[at] ^= 1;
    assert!(!slots.belong_to(&mut Cursor::new(same_length)).unwrap());

    // An older copy of the same file, and one that another Sift wrote on
    let (older, mut slots_older) = self::file(std::slice::from_ref(&(10..12)));
    let mut newer = Cursor::new(older.clone());
    append(&mut slots_older, &mut newer, 12..13);
    assert!(slots_older.belong_to(&mut newer).unwrap());
    assert!(!slots_older.belong_to(&mut Cursor::new(&older)).unwrap());
    let known = read(&older).unwrap().slots;
    assert!(known.belong_to(&mut Cursor::new(older)).unwrap());
    assert!(!known.belong_to(&mut newer).unwrap());

    let mut file = Cursor::new(bytes);
    let all = 100..100 + SLOTS as u64;
    append(&mut slots, &mut file, all.clone());
    assert_eq!(slots.room(), 0);
    assert!(slots.belong_to(&mut file).unwrap());
    let full = file.get_ref().clone();
    let more = slots.append(&key(), &[entry(1)], &mut file, |_| Ok(()));
    assert_eq!(more.unwrap_err().kind(), io::ErrorKind::StorageFull);
    assert!(file.get_ref() == &full && holds(&read(&full).unwrap().set, all));
}

/// Reading trusts that no batch begins before the last is durable.
#[test]
fn every_batch_is_synced_before_the_next() {
    let (bytes, mut slots) = file(&[]);
    let start = bytes.len() - SLOTS * SLOT;
    let mut file = Cursor::new(bytes);
    let seen = std::cell::RefCell::new(Vec::new());
    let new: Vec<_> = (10..10 + 600).map(entry).collect();
    let sync = |f: &Cursor<Vec<u8>>| {
        let (slots, _) = f.get_ref()[start..].as_chunks::<SLOT>();
        let filled = slots.iter().take_while(|s| **s != [0; SLOT]).count();
        seen.borrow_mut().push(filled);
        Ok(())
    };
    slots.append(&key(), &new, &mut file, sync).unwrap();
    assert_eq!(*seen.borrow(), [256, 512, 600]);
    // One that fails is said to have failed
    let failed = slots.append(
        &key(),
        &new,
        &mut file,
        |_| Err(io::ErrorKind::Other.into()),
    );
    assert!(failed.is_err());
    // And its marks do not count as written
    assert_eq!(slots.room(), SLOTS - 600);
}

/// The count is written before the marks, so after a crash it is never ahead of what is there.
#[test]
fn marks_that_are_gone_from_the_end_are_noticed() {
    let (mut bytes, _) = file(&[10..500, 500..503]);
    let slots = bytes.len() - SLOTS * SLOT;
    let mut keep = |n: usize| {
        bytes[slots + n * SLOT..].fill(0);
        let found = read(&bytes).unwrap();
        assert!(holds(&found.set, 0..10 + n as u64));
        (found.torn, found.lost)
    };
    assert_eq!(keep(493), (false, false));
    // The last write: as if it never reached the disk
    assert_eq!(keep(490), (false, false));
    assert_eq!(keep(489), (false, true));
    assert_eq!(keep(0), (false, true));
}

/// Were a mark to set other bits than it did in an older version, none in an old file would be found. The numbers were
/// computed by another program (Python), from the description of the format.
#[test]
fn the_bits_and_the_bytes_never_change() {
    let e = Entry(std::array::from_fn(|n| n as u8));
    let bits = |bytes| -> Vec<_> {
        let place = |(at, bit): (usize, u8)| at * 8 + bit.trailing_zeros() as usize;
        e.bits(bytes).map(place).collect()
    };
    let small = [
        131_328, 789_001, 1_446_674, 2_104_347, 2_762_020, 3_419_693, 4_077_366, 4_735_039,
        5_392_712, 6_050_385, 6_708_058,
    ];
    let large = [
        50_462_976, 34_343_433, 18_223_890, 2_104_347, 53_093_668, 36_974_125, 20_854_582,
        4_735_039, 55_724_360, 39_604_817, 23_485_274,
    ];
    assert_eq!(bits(2 << 20), small);
    assert_eq!(bits(8 << 20), large);

    let mut set = Set::new(NOW);
    set.insert(e);
    let (bytes, mut slots) = written(&set);
    let mut file = Cursor::new(bytes);
    let second = Entry(std::array::from_fn(|n| 100 + n as u8));
    slots
        .append(&key(), &[second], &mut file, |_| Ok(()))
        .unwrap();
    let digest = key().seal("a digest for this test only", &[file.get_ref()]);
    let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        digest,
        "3775b7eac32d0f2b8f93e90aee1289950599e435f349befb147bb915661ca259"
    );
}

/// SPEC 3: from the pipe or the file, the bytes are the same.
#[test]
fn the_view_holds_what_it_was_given_and_what_it_learns() {
    let mut set = Set::new(NOW);
    set.insert((&mark(1)).into());
    let (bytes, _) = written(&set);
    let mut view = View::read(&bytes[..], &key()).unwrap();
    assert!(view.holds(&mark(1)) && !view.holds(&mark(2)));
    view.learn(&mark(2));
    assert!(view.refused(&mark(3)));
    assert!((1..4).all(|n| view.holds(&mark(n))) && !view.holds(&mark(4)));
    assert_eq!(View::read(&b""[..], &key()).unwrap_err(), Bad::Damaged);
}

#[test]
fn nothing_is_shown() {
    let (bytes, slots) = file(&[]);
    let found = read(&bytes).unwrap();
    let view = View::read(&bytes[..], &key()).unwrap();
    assert_eq!(
        format!("{found:?} {slots:?} {view:?} {:?}", entry(1)),
        "Found { set: Set, slots: Slots, torn: false, lost: false } Slots View(Set) Entry"
    );
}

/// SPEC 4.4: neither a hash nor a whole mark stands in the bytes.
#[test]
fn the_file_holds_no_hash_and_no_whole_mark() {
    let (_, mut slots) = file(&[]);
    let mut set = Set::new(NOW);
    set.insert((&mark(1)).into());
    let mut file = Cursor::new(Vec::new());
    slots = set.write(&key(), &mut file).unwrap_or(slots);
    slots
        .append(&key(), &[(&mark(2)).into()], &mut file, |_| Ok(()))
        .unwrap();
    let bytes = file.into_inner();
    for n in [1, 2] {
        for secret in [&[n; 20][..], mark(n).bytes(), &[7; 32]] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
}
