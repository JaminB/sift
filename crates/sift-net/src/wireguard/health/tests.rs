use super::*;
use State::{Lost, Ready};

const UNREACHABLE: ErrorKind = ErrorKind::NetworkUnreachable;
const YOUNG: Option<Duration> = Some(Duration::from_secs(1));

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn just_before(d: Duration) -> Duration {
    d - Duration::from_millis(1)
}

/// Ready, with a handshake begun at `now`.
fn ready(now: Instant) -> Health {
    let mut h = Health::new(now);
    h.began_handshake(now);
    h.answered_handshake();
    h
}

#[test]
fn only_an_answered_handshake_makes_it_ready() {
    let now = Instant::now();
    let mut h = Health::new(now);
    assert_eq!(h.judge(now, YOUNG), Lost);
    h.heard();
    assert_eq!(h.judge(now, YOUNG), Lost);
    h.answered_handshake();
    assert_eq!(h.judge(now, YOUNG), Ready);
    assert_eq!(h.judge(now, None), Lost);
    // Once lost, a session alone does not bring it back, nor does a packet of the old one
    h.heard();
    assert_eq!(h.judge(now, YOUNG), Lost);
}

#[test]
fn a_session_ends_at_its_age() {
    let now = Instant::now();
    assert_eq!(ready(now).judge(now, Some(just_before(EXPIRED))), Ready);
    assert_eq!(ready(now).judge(now, Some(EXPIRED)), Lost);
}

#[test]
fn silence_counts_from_the_first_thing_unanswered() {
    let now = Instant::now();
    let mut h = ready(now);
    // Nothing was asked
    assert_eq!(h.judge(now + seconds(100), YOUNG), Ready);
    h.sent_data(now);
    h.sent_data(now + seconds(19));
    assert_eq!(h.judge(now + just_before(SILENT), YOUNG), Ready);
    h.heard();
    h.sent_data(now + seconds(19));
    assert_eq!(h.judge(now + SILENT, YOUNG), Ready);
    assert_eq!(h.judge(now + seconds(19) + SILENT, YOUNG), Lost);
}

#[test]
fn a_handshake_nobody_answers_is_silence_too() {
    let now = Instant::now();
    let mut h = ready(now);
    h.began_handshake(now);
    assert_eq!(h.judge(now + SILENT, YOUNG), Lost);
}

#[test]
fn an_error_of_the_socket_has_to_last() {
    let now = Instant::now();
    let mut h = ready(now);
    h.socket_failed(now, UNREACHABLE);
    h.socket_failed(now + seconds(2), UNREACHABLE);
    assert_eq!(h.judge(now + just_before(BROKEN), YOUNG), Ready);
    h.heard();
    assert_eq!(h.judge(now + BROKEN, YOUNG), Ready);
    h.socket_failed(now, UNREACHABLE);
    assert_eq!(h.judge(now + BROKEN, YOUNG), Lost);
}

#[test]
fn a_handshake_begins_when_it_is_needed_and_not_too_often() {
    let now = Instant::now();
    let later = now + RETRY;
    let mut lost = Health::new(now);
    assert!(lost.handshake_due(now, None));
    lost.began_handshake(now);
    assert!(!lost.handshake_due(now + just_before(RETRY), None));
    assert!(lost.handshake_due(later, None));

    let mut h = ready(now);
    assert!(!h.handshake_due(later, YOUNG));
    assert!(!h.handshake_due(later, Some(just_before(REKEY))));
    assert!(h.handshake_due(later, Some(REKEY)));
    assert!(h.handshake_due(later, None));
    h.socket_failed(now, UNREACHABLE);
    assert!(h.handshake_due(later, YOUNG));
}

#[test]
fn silence_is_asked_about_before_it_is_a_loss() {
    let now = Instant::now();
    let mut h = ready(now);
    h.sent_data(now);
    assert!(!h.handshake_due(now + just_before(ASK), YOUNG));
    assert!(h.handshake_due(now + ASK, YOUNG));
    // Time for two to be answered
    assert!(ASK + 2 * RETRY <= SILENT);
}

#[test]
fn an_outage_says_how_long_and_why() {
    let now = Instant::now();
    let mut h = Health::new(now);
    let outage = |lasts, socket| {
        Some(Outage {
            lasts: seconds(lasts),
            socket,
            fixed: false,
        })
    };
    assert_eq!(h.outage(now + seconds(60)), outage(60, None));
    h.answered_handshake();
    assert_eq!(h.outage(now + seconds(60)), None);
    // It counts from the loss, however often it is looked at
    let lost = now + seconds(100);
    h.judge(lost, None);
    h.judge(lost + seconds(10), None);
    assert_eq!(h.outage(lost + seconds(30)), outage(30, None));
    h.socket_failed(lost + seconds(30), UNREACHABLE);
    let still = h.outage(lost + seconds(49));
    assert_eq!(still, outage(49, Some(UNREACHABLE)));
    // The system no longer complains
    assert_eq!(h.outage(lost + seconds(50)), outage(50, None));
}

#[test]
fn the_socket_is_tied_anew_only_while_lost_and_with_a_handshake() {
    let now = Instant::now();
    let mut h = Health::new(now);
    h.began_handshake(now);
    assert!(!h.socket_due(now));
    let later = now + RENEW;
    assert!(!h.socket_due(later), "no handshake begins");
    h.began_handshake(later);
    assert!(h.socket_due(later));
    assert!(!h.socket_due(later), "it was done");
    h.began_handshake(later + RETRY);
    assert!(!h.socket_due(later + RETRY));

    h.socket_fixed();
    let much_later = later + 10 * RENEW;
    h.began_handshake(much_later);
    assert!(!h.socket_due(much_later), "it was refused");
    let outage = h.outage(much_later).unwrap();
    assert_eq!((outage.socket, outage.fixed), (None, true));

    let mut h = ready(now);
    h.began_handshake(later);
    assert!(!h.socket_due(later), "it works");
    h.judge(later, None);
    assert!(h.socket_due(later));
}

#[test]
fn a_handshake_that_left_late_is_given_its_time() {
    let now = Instant::now();
    let mut h = Health::new(now);
    assert!(h.rested(now));
    h.began_handshake(now);
    assert!(!h.rested(now + just_before(RETRY)));
    assert!(h.rested(now + RETRY));
    h.handshake_left(now + seconds(4));
    assert!(!h.handshake_due(now + seconds(4) + just_before(RETRY), None));
    assert!(h.handshake_due(now + seconds(4) + RETRY, None));
}
