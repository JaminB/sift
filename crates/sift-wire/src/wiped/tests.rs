use super::*;
use std::{cell::RefCell, collections::BTreeSet};

thread_local! {
    /// How long each piece of memory was that this thread wiped.
    static WIPED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Called by `wipe`, since nobody may look at memory once it was given back.
pub fn wiped(bytes: &[u8]) {
    assert!(bytes.iter().all(|b| *b == 0));
    WIPED.with_borrow_mut(|w| w.push(bytes.len()));
}

#[test]
fn old_memory_is_wiped_when_it_moves_and_when_it_goes() {
    let mut w = Wiped::with_capacity(4);
    w.push(&[1; 3]);
    w.push(&[2; 1]);
    assert!(WIPED.take().is_empty());
    // Has to move: the four bytes left behind
    w.push(&[3; 2]);
    assert_eq!(WIPED.take(), [4]);
    drop(w);
    assert_eq!(WIPED.take(), [6]);
}

#[test]
fn memory_taken_over_is_wiped_too() {
    let bytes = vec![5; 11];
    let at = bytes.as_ptr();
    let w = Wiped::from(bytes);
    assert_eq!((w.as_ptr(), w.len()), (at, 11));
    drop(w);
    assert_eq!(WIPED.take(), [11]);
}

#[test]
fn it_moves_seldom() {
    let mut w = Wiped::default();
    let mut rooms = BTreeSet::new();
    for _ in 0..5_000 {
        w.push(&[1]);
        rooms.insert(w.capacity());
    }
    assert!(rooms.len() <= 14, "{}", rooms.len());
}

#[test]
fn it_keeps_what_was_put_in_and_little_room_beside() {
    let mut w = Wiped::default();
    assert_eq!(w.capacity(), 0);
    let bytes: Vec<u8> = (0..=255).cycle().take(5_000).collect();
    for (n, b) in bytes.iter().enumerate() {
        w.push(&[*b]);
        assert!(w.capacity() <= 2 * (n + 1), "{} for {n}", w.capacity());
    }
    assert_eq!(*w, *bytes);
}

#[test]
fn room_asked_for_is_used_without_moving() {
    let mut w = Wiped::with_capacity(100);
    let at = w.as_ptr();
    w.push(&[1; 60]);
    w.push(&[2; 40]);
    assert_eq!((w.as_ptr(), w.capacity()), (at, 100));
}

#[test]
fn wiping_leaves_zeros() {
    let mut b = [7; 9];
    wipe(&mut b);
    assert_eq!(b, [0; 9]);
}

#[test]
fn debug_shows_no_content() {
    let mut w = Wiped::default();
    w.push(b"marblewick");
    assert_eq!(format!("{w:?}"), "10 bytes");
}
