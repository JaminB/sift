use super::*;

#[test]
fn starts_closed_and_follows_the_state() {
    let gate = Gate::default();
    assert_eq!(gate.pass(|| 7), Err(Lost));
    let mut watch = gate.watch();
    gate.set(State::Lost);
    assert!(!watch.has_changed().unwrap());
    gate.set(State::Ready);
    assert!(watch.has_changed().unwrap());
    assert_eq!(*watch.borrow_and_update(), State::Ready);
    assert_eq!(gate.pass(|| 7), Ok(7));
    gate.set(State::Lost);
    assert_eq!(gate.pass(|| 7), Err(Lost));
}

#[test]
fn is_an_error_streams_can_give() {
    let e = io::Error::from(Lost);
    assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
    assert_eq!(e.to_string(), "the way out is lost");
}

#[test]
fn a_loss_waits_for_what_is_being_sent() {
    let gate = Gate::default();
    gate.set(State::Ready);
    let done = std::sync::atomic::AtomicBool::new(false);
    let order = std::sync::atomic::Ordering::SeqCst;
    std::thread::scope(|threads| {
        let (sending, started) = std::sync::mpsc::channel();
        let (gate, done) = (&gate, &done);
        threads.spawn(move || {
            gate.pass(|| {
                sending.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(50));
                done.store(true, order);
            })
        });
        started.recv().unwrap();
        gate.set(State::Lost);
        assert!(done.load(order));
    });
}
