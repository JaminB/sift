use super::*;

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
