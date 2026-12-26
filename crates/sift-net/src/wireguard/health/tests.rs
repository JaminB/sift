use super::*;
use State::{Lost, Ready};

const YOUNG: Option<Duration> = Some(Duration::from_secs(1));

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn just_before(d: Duration) -> Duration {
    d - Duration::from_millis(1)
}

/// Ready, with a handshake begun at `now`.
fn ready(now: Instant) -> Health {
    let mut h = Health::default();
    h.began_handshake(now);
    h.answered_handshake();
    h
}

#[test]
fn only_an_answered_handshake_makes_it_ready() {
    let now = Instant::now();
    let mut h = Health::default();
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
    h.socket_failed(now);
    h.socket_failed(now + seconds(2));
    assert_eq!(h.judge(now + just_before(BROKEN), YOUNG), Ready);
    h.heard();
    assert_eq!(h.judge(now + BROKEN, YOUNG), Ready);
    h.socket_failed(now);
    assert_eq!(h.judge(now + BROKEN, YOUNG), Lost);
}

#[test]
fn a_handshake_begins_when_it_is_needed_and_not_too_often() {
    let now = Instant::now();
    let later = now + RETRY;
    assert!(Health::default().handshake_due(now, None));
    let mut lost = Health::default();
    lost.began_handshake(now);
    assert!(!lost.handshake_due(now + just_before(RETRY), None));
    assert!(lost.handshake_due(later, None));

    let mut h = ready(now);
    assert!(!h.handshake_due(later, YOUNG));
    assert!(!h.handshake_due(later, Some(just_before(REKEY))));
    assert!(h.handshake_due(later, Some(REKEY)));
    assert!(h.handshake_due(later, None));
    h.socket_failed(now);
    assert!(h.handshake_due(later, YOUNG));
}
