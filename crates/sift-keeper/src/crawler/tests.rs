use super::*;
use std::sync::{Arc, Mutex};

/// Notes the name of each call.
#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<String>>>);

impl Calls {
    fn note(&self, what: impl Into<String>) {
        self.0.lock().unwrap().push(what.into());
    }
}

impl Sink for Calls {
    fn record(&mut self, _: Record) {
        self.note("record");
    }
    fn refused(&mut self, _: Mark) {
        self.note("refused");
    }
    fn count(&mut self, _: Counter, more: u32) {
        assert_ne!(more, 13, "a sink that breaks");
        self.note("count");
    }
    fn event(&mut self, _: Event) {
        self.note("event");
    }
    fn events_lost(&mut self, number: u64) {
        self.note(format!("lost {number}"));
    }
    fn finish(&mut self) {
        self.note("finish");
    }
}

/// What comes of a crawler that sent these and then went away.
fn heard(messages: &[ToKeeper]) -> (Result<(), Fault>, Vec<String>) {
    let bytes: Vec<u8> = messages
        .iter()
        .flat_map(|m| m.frame().unwrap().bytes().to_vec())
        .collect();
    let calls = Calls::default();
    let (notify, notices) = mpsc::channel();
    let desk = Desk::new(calls.clone());
    read(&bytes[..], &desk, Over(notify, Err(Fault::Died)));
    desk.finish();
    let over = notices.iter().find_map(|n| match n {
        Notice::Over(result) => Some(result),
        _ => None,
    });
    let calls = std::mem::take(&mut *calls.0.lock().unwrap());
    (over.unwrap(), calls)
}

const EVENT: ToKeeper = ToKeeper::Event(Event::WayOutLost);
const COUNT: ToKeeper = ToKeeper::Count(Counter::PeersTried, 1);
const ORDER: Result<(), Fault> = Err(Fault::Message(Bad::Order));

#[test]
fn messages_have_their_order() {
    use ToKeeper::{Done, Ready};
    for (messages, want, calls) in [
        (&[Ready, COUNT, Done][..], Ok(()), &["count", "finish"][..]),
        (&[Done], Ok(()), &["finish"]),
        // What follows the end is not heard
        (&[Ready, Done, COUNT], Ok(()), &["finish"]),
        (&[Ready, COUNT], Err(Fault::Died), &["count", "finish"]),
        (&[], Err(Fault::Died), &["finish"]),
        (&[COUNT], ORDER, &["finish"]),
        (&[EVENT], ORDER, &["finish"]),
        (&[Ready, Ready], ORDER, &["finish"]),
    ] {
        let (result, seen) = heard(messages);
        assert_eq!(result, want, "{messages:?}");
        assert_eq!(seen, calls, "{messages:?}");
    }
}

#[test]
fn events_beyond_the_limit_are_counted_and_said_once() {
    let mut messages = vec![EVENT; 65];
    messages.insert(0, ToKeeper::Ready);
    let (_, calls) = heard(&messages);
    assert_eq!(calls.iter().filter(|c| *c == "event").count(), 60);
    assert_eq!(calls[60..], ["lost 5", "finish"]);

    let mut meter = Meter::default();
    let at = Duration::from_secs;
    for _ in 0..Meter::EVENTS {
        assert_eq!(meter.take(at(59)), (true, 0));
    }
    assert_eq!(meter.take(at(59)), (false, 0));
    assert_eq!(meter.take(at(59)), (false, 0));
    assert_eq!(meter.take(at(60)), (true, 2));
    assert_eq!(meter.take(at(61)), (true, 0));
}

/// A debug build unwinds: the keeper must hear of it and not wait for ever.
#[test]
fn a_sink_that_panics_still_ends_the_reader() {
    let (notify, notices) = mpsc::channel();
    let bytes = [ToKeeper::Ready, ToKeeper::Count(Counter::PeersTried, 13)]
        .iter()
        .flat_map(|m| m.frame().unwrap().bytes().to_vec())
        .collect::<Vec<_>>();
    let over = Over(notify, Err(Fault::Died));
    let desk = Desk::new(Calls::default());
    let at = desk.clone();
    let reader = thread::spawn(move || read(&bytes[..], &at, over));
    assert!(reader.join().is_err());
    desk.finish();
    assert!(matches!(notices.recv(), Ok(Notice::Ready)));
    assert!(matches!(notices.recv(), Ok(Notice::Over(Err(Fault::Died)))));
}

#[test]
fn every_end_has_words_and_none_quotes_the_crawler() {
    for fault in [
        Fault::Left,
        Fault::Died,
        Fault::Message(Bad::Kind),
        Fault::NotStarted,
        Fault::NotStopped,
    ] {
        assert!(fault.to_string().starts_with("the crawler "));
    }
    assert!(NotRun::StartTooLong.to_string().contains("too long"));
}

/// A killed crawler may keep the pipe open for a while. The commit does not wait for that, and nothing comes after it.
#[test]
fn a_finished_sink_gets_nothing_more() {
    let calls = Calls::default();
    let desk = Desk::new(calls.clone());
    assert!(desk.take(COUNT, Duration::ZERO));
    desk.finish();
    desk.finish();
    assert!(!desk.take(COUNT, Duration::ZERO));
    assert_eq!(*calls.0.lock().unwrap(), ["count", "finish"]);
}
