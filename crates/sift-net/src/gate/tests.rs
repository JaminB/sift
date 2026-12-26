use super::*;

#[test]
fn starts_closed_and_follows_the_state() {
    let gate = Gate::default();
    assert_eq!(gate.check(), Err(Lost));
    let mut watch = gate.watch();
    gate.set(State::Lost);
    assert!(!watch.has_changed().unwrap());
    gate.set(State::Ready);
    assert!(watch.has_changed().unwrap());
    assert_eq!(*watch.borrow_and_update(), State::Ready);
    assert_eq!(gate.check(), Ok(()));
    gate.set(State::Lost);
    assert_eq!(gate.check(), Err(Lost));
}

#[test]
fn is_an_error_streams_can_give() {
    let e = io::Error::from(Lost);
    assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
    assert_eq!(e.to_string(), "the way out is lost");
}
