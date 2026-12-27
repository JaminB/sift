use super::*;
use std::{cell::RefCell, panic, thread};

thread_local! {
    /// What the hook was told, for each panic of this thread.
    static TOLD: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// The hook belongs to the whole program, so to the tests that run beside this one: it does what the usual one does too.
fn listen() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let usual = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            TOLD.with_borrow_mut(|told| told.push(excused()));
            usual(info);
        }));
    });
}

fn told() -> Vec<bool> {
    TOLD.with_borrow_mut(std::mem::take)
}

#[test]
fn only_a_panic_inside_is_excused() {
    listen();
    assert_eq!(caught(|| 7), Some(7));
    assert!(!excused());
    assert_eq!(caught(|| -> u8 { panic!("wanted: {}", 7) }), None);
    assert_eq!(caught(|| -> u8 { panic!("wanted") }), None);
    assert_eq!(told(), [true, true]);
    // It is over with the call, however that ended
    assert!(catch_unwind(|| panic!("wanted")).is_err());
    assert_eq!(told(), [false]);
}

/// A panic out of a `Drop` during the first makes Rust abort. The hook ends the process before.
#[test]
fn a_second_panic_is_not_excused() {
    listen();
    assert_eq!(caught(|| (excused(), excused())), Some((true, false)));
    assert_eq!(caught(excused), Some(true));
}

#[test]
fn another_thread_is_not_excused() {
    listen();
    let other = caught(|| thread::spawn(excused).join().unwrap());
    assert_eq!(other, Some(false));
}

#[test]
fn one_inside_the_other_leaves_it_as_it_was() {
    listen();
    let inner = || caught(|| -> u8 { panic!("wanted") });
    assert_eq!(caught(|| (inner(), excused())), Some((None, true)));
    assert_eq!(told(), [true]);
}

/// Taken over where it is, so that wiping it leaves no other.
#[test]
fn a_message_is_wiped_where_it_was_written() {
    let text = format!("wanted: {}", "zorb");
    let at = text.as_ptr();
    let wiped = message(Box::new(text)).unwrap();
    assert_eq!((&wiped[..], wiped.as_ptr()), (&b"wanted: zorb"[..], at));
    // Part of the program, so nothing of a stranger's is in it
    assert!(message(Box::new("wanted")).is_none());
}
