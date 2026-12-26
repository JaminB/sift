use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A key shorter than 32 bytes gives the same as with zeros after it, so the published vectors fit.
fn key(short: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    key[..short.len()].copy_from_slice(short);
    key
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> Vec<u8> {
    let mut sealing = Sealing::new(key);
    parts.iter().for_each(|p| sealing.add(p));
    sealing.done().to_vec()
}

#[test]
fn hmac_gives_the_published_answers() {
    // RFC 4231, cases 1 to 3
    for (k, data, want) in [
        (
            key(&[0x0b; 20]),
            b"Hi There".to_vec(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            key(b"Jefe"),
            b"what do ya want for nothing?".to_vec(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            key(&[0xaa; 20]),
            vec![0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
    ] {
        let (a, b) = data.split_at(5);
        assert_eq!(hmac(&k, &[&data]), hex(want));
        assert_eq!(hmac(&k, &[a, b]), hex(want));
    }
}

#[test]
fn a_mark_depends_on_key_and_hash_and_shows_neither() {
    let (k, h) = (InstallKey::new([0xab; 32]), InfoHash([0xcd; 20]));
    let mark = Mark::of(&k, &h);
    assert_eq!(mark, Mark::of(&k, &h));
    assert_ne!(mark, Mark::of(&InstallKey::new([0xac; 32]), &h));
    assert_ne!(mark, Mark::of(&k, &InfoHash([0xce; 20])));
    assert_ne!(&mark.bytes()[..20], &h.0);
    assert_eq!(format!("{mark:?} {k:?}"), "Mark InstallKey");
}

#[test]
fn a_seal_is_no_mark_and_depends_on_everything() {
    let (k, h) = (InstallKey::new([0xab; 32]), InfoHash([0xcd; 20]));
    let label = "a plum tree in an orchard";
    let seal = k.seal(label, &[&h.0]);
    assert_ne!(&seal, Mark::of(&k, &h).bytes());
    assert_ne!(seal, k.seal("a pear tree in an orchard", &[&h.0]));
    assert_ne!(seal, k.seal(label, &[&[0xce; 20]]));
    assert_ne!(seal, InstallKey::new([0xac; 32]).seal(label, &[&h.0]));
}

#[test]
#[should_panic]
fn a_label_as_short_as_a_hash_is_refused() {
    InstallKey::new([1; 32]).seal("twenty bytes of text", &[]);
}
