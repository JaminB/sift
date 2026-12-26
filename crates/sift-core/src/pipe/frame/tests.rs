use super::*;

/// Kind 1 holds a number, kind 2 up to 100,000 bytes.
#[derive(Debug, PartialEq, Eq)]
enum Toy {
    Number(u32),
    Bytes(Vec<u8>),
}

impl Message for Toy {
    fn cap(kind: u8) -> Option<usize> {
        [None, Some(4), Some(100_000)]
            .get(kind as usize)
            .copied()
            .flatten()
    }

    fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        match kind {
            1 => r.u32().map(Toy::Number),
            _ => Some(Toy::Bytes(r.rest().to_vec())),
        }
    }
}

fn number(n: u32) -> Vec<u8> {
    let frame = Frame::new::<Toy>(1, |w| {
        w.u32(n);
        Ok(())
    });
    frame.unwrap().bytes().to_vec()
}

fn bytes(n: usize) -> Result<Frame, TooLong> {
    Frame::new::<Toy>(2, |w| {
        w.raw(&vec![7; n]);
        Ok(())
    })
}

fn all(d: &mut Decoder<Toy>) -> Vec<Toy> {
    std::iter::from_fn(|| d.next().unwrap()).collect()
}

#[test]
fn the_layout_is_length_kind_body() {
    assert_eq!(number(0x0102), [4, 0, 0, 0, 1, 2, 1, 0, 0]);
}

#[test]
fn frames_come_out_however_the_bytes_were_cut() {
    let stream = [number(1), bytes(3000).unwrap().bytes().to_vec(), number(2)].concat();
    let want = [Toy::Number(1), Toy::Bytes(vec![7; 3000]), Toy::Number(2)];
    for step in [1, 2, 5, 9, 1000, stream.len()] {
        let mut d = Decoder::<Toy>::default();
        let mut got = Vec::new();
        for piece in stream.chunks(step) {
            d.feed(piece);
            got.extend(all(&mut d));
        }
        assert_eq!(got, want, "{step}");
    }
}

#[test]
fn a_frame_at_its_cap_passes_and_one_over_it_does_not() {
    let mut d = Decoder::<Toy>::default();
    d.feed(bytes(100_000).unwrap().bytes());
    assert_eq!(d.next(), Ok(Some(Toy::Bytes(vec![7; 100_000]))));
    assert_eq!(bytes(100_001), Err(TooLong));

    // Refused on the header alone, before anything is taken in for the body
    for len in [100_001, u32::MAX] {
        let mut d = Decoder::<Toy>::default();
        d.feed(&[&len.to_le_bytes()[..], &[2]].concat());
        assert_eq!(d.next(), Err(Bad::Long));
        assert!(d.held.capacity() < 100);
    }
}

#[test]
fn a_length_that_is_claimed_takes_no_memory() {
    let mut d = Decoder::<Toy>::default();
    d.feed(&[&100_000u32.to_le_bytes()[..], &[2, 7]].concat());
    assert_eq!(d.next(), Ok(None));
    assert!(d.held.capacity() < 100);
}

#[test]
fn an_unknown_kind_and_a_wrong_body_are_refused_for_good() {
    for (stream, want) in [
        (vec![0, 0, 0, 0, 0], Bad::Kind),
        (vec![0, 0, 0, 0, 3], Bad::Kind),
        (vec![0, 0, 0, 0, 255], Bad::Kind),
        (vec![3, 0, 0, 0, 1, 1, 1, 1], Bad::Body),
    ] {
        let mut d = Decoder::<Toy>::default();
        d.feed(&stream);
        assert_eq!(d.next(), Err(want));
        d.feed(&number(1));
        assert_eq!(d.next(), Err(want));
    }
}

/// A body longer than what its fields take is refused too: nothing may travel in what is left over.
#[test]
fn bytes_left_over_in_a_body_are_refused() {
    struct Short;
    impl Message for Short {
        fn cap(_: u8) -> Option<usize> {
            Some(4)
        }
        fn read(_: u8, r: &mut Reader) -> Option<Self> {
            r.u8().map(|_| Self)
        }
    }
    let mut d = Decoder::<Short>::default();
    d.feed(&[2, 0, 0, 0, 1, 1, 1]);
    assert_eq!(d.next().err(), Some(Bad::Body));
}

#[test]
fn a_large_buffer_is_given_back() {
    let mut d = Decoder::<Toy>::default();
    d.held.reserve(2 * KEEP);
    d.feed(&number(1));
    assert!(d.held.capacity() < KEEP);
}

#[test]
fn fields_are_read_only_when_they_are_whole_and_short_enough() {
    let mut w = Writer::default();
    w.u8(1);
    w.u32(2);
    w.u64(3);
    w.bytes(b"four", 4).unwrap();
    assert_eq!(w.bytes(b"five!", 4), Err(TooLong));
    let mut r = Reader::new(&w.0);
    assert_eq!((r.u8(), r.u32(), r.u64()), (Some(1), Some(2), Some(3)));
    assert_eq!(r.bytes(4), Some(&b"four"[..]));
    assert_eq!((r.u8(), r.u32(), r.bytes(9)), (None, None, None));

    assert_eq!(Reader::new(&w.0[13..]).bytes(3), None);
    assert_eq!(Reader::new(&w.0[13..19]).bytes(4), None);
    assert_eq!(Reader::new(&[1, 0, 0, 0, 0xff]).text(9), None);
    assert_eq!(Reader::new(&[1, 0, 0, 0, b'a']).text(1), Some("a"));
    assert_eq!(Reader::new(&[1, 0, 0, 0, b'a']).text(0), None);
}

#[test]
fn a_frame_does_not_show_its_bytes() {
    assert_eq!(format!("{:?}", bytes(3).unwrap()), "Frame");
}
