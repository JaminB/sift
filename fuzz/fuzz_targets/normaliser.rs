//! The normaliser on any bytes: what every result must hold to, as `check` in its unit tests has it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_filter::normalise::{MAX_FORMS, Normaliser, Tail, is_letter};
use std::cell::RefCell;

thread_local! {
    // Kept from input to input, so that anything left over from the one before shows
    static BOTH: RefCell<[Normaliser; 2]> = RefCell::new([Normaliser::new(), Normaliser::new()]);
}

fuzz_target!(|raw: &[u8]| BOTH.with_borrow_mut(|[first, again]| {
    let forms = first.read(raw).forms;
    assert!((1..=MAX_FORMS).contains(&forms.len()));
    for (at, form) in forms.iter().enumerate() {
        assert!(forms[..at].iter().all(|other| other.text() != form.text()));
        assert!(form.text().len() <= raw.len() * 11);
        assert!(form.tokens().all(|t| !t.is_empty()));
        assert!(form.run().chars().all(is_letter));
        assert!(form.tokens().flat_map(str::chars).eq(form.run().chars()));
        assert_eq!(form.joined(0, form.len()).unwrap_or(""), form.run());
        assert_eq!(form.sequence(0, form.len()).unwrap_or(""), form.text());
        assert_eq!(
            again.read(form.text().as_bytes()).forms[0].text(),
            form.text()
        );
        assert_eq!(again.read(form.run().as_bytes()).forms[0].run(), form.run());
    }
    // Cut in two and put together again: behind a tail the second half has every form it has alone
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };
    let half = text.floor_char_boundary(text.len() / 2);
    let mut tail = Tail::NONE;
    first.read(&raw[..half]);
    first.tail(8, &mut tail);
    let behind = first.read_behind(&tail, &raw[half..]).forms;
    for form in again.read(&raw[half..]).forms {
        let own = |f: &sift_filter::normalise::Form| {
            let own = f.sequence(f.before(), f.len() - f.before());
            own.unwrap_or("") == form.text()
        };
        assert!(behind.iter().any(own));
    }
}));
