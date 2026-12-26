use super::*;

const MS: Duration = Duration::from_millis(1);

#[test]
fn a_second_holds_so_many_and_no_more() {
    let mut w = Window::new(3);
    for at in [100, 100, 900] {
        assert_eq!(w.full(MS * at), None);
        w.add(MS * at);
    }
    assert_eq!(w.full(MS * 1000), Some(MS * 1100));
    assert_eq!(w.full(MS * 1099), Some(MS * 1100));
    assert_eq!(w.full(MS * 1100), None);
    w.add(MS * 1100);
    assert_eq!(w.full(MS * 1100), None);
    w.add(MS * 1100);
    assert_eq!(w.full(MS * 1100), Some(MS * 1900));
    assert_eq!(w.times.len(), 3);
    // A clock that went back
    assert!(w.full(Duration::ZERO).is_some());
}
