use super::*;

fn written(r: &Record) -> Vec<u8> {
    let mut w = Writer::default();
    r.write(&mut w).unwrap();
    w.0.to_vec()
}

fn record(name: &str) -> Record {
    Record {
        hash: InfoHash([9; 20]),
        name: name.to_owned(),
        size: u64::MAX,
    }
}

#[test]
fn a_record_comes_back_as_it_was() {
    for name in [
        "",
        "Glass Harbour",
        "\u{1b}[31m \u{202e} ü",
        &"x".repeat(MAX_NAME),
    ] {
        let r = record(name);
        assert_eq!(Record::read(&mut Reader::new(&written(&r))), Some(r));
    }
}

#[test]
fn a_name_that_is_too_long_or_no_text_is_refused() {
    let long = record(&"x".repeat(MAX_NAME + 1));
    assert_eq!(long.write(&mut Writer::default()), Err(TooLong));

    // The same, written by a crawler that does not keep to the limit
    let mut w = Writer::default();
    w.raw(&[9; 20]);
    w.bytes(long.name.as_bytes(), usize::MAX).unwrap();
    w.u64(1);
    assert_eq!(Record::read(&mut Reader::new(&w.0)), None);

    let mut bytes = written(&record("abc"));
    bytes[24] = 0xff;
    assert_eq!(Record::read(&mut Reader::new(&bytes)), None);
}

#[test]
fn a_record_cut_short_is_refused_and_none_is_shown() {
    let bytes = written(&record("abc"));
    for n in 0..bytes.len() {
        assert_eq!(Record::read(&mut Reader::new(&bytes[..n])), None, "{n}");
    }
    assert_eq!(format!("{:?}", record("abc")), "Record");
}
