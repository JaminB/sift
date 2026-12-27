//! Bencode there and back: what was read, written again, is the input, and nothing but the whole of it was one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_wire::{
    bencode::{Error, Limits, Value, parse, parse_prefix},
    encode::Out,
};
use std::borrow::Cow;

const LIMITS: Limits = Limits {
    bytes: 2048,
    depth: 8,
    items: 256,
};

#[derive(Default)]
struct Found {
    items: usize,
    /// Some dictionary has a key twice, or not in order.
    loose: bool,
}

fn again<'a>(value: Value<'_, 'a>, depth: usize, found: &mut Found) -> Out<'a> {
    found.items += 1;
    let raw = value.raw();
    let alone = parse(raw, &LIMITS).expect("a value is one alone too");
    assert!(alone.root().raw() == raw);
    if let Some(n) = value.int() {
        return Out::Int(n);
    }
    if let Some(bytes) = value.bytes() {
        return Out::bytes(bytes);
    }
    assert!(depth < LIMITS.depth);
    if let Some(list) = value.list() {
        return Out::List(list.map(|v| again(v, depth + 1, found)).collect());
    }
    let mut last = None;
    let entries = value.dict().expect("there is no fifth kind");
    let entries = entries.map(|(key, v)| {
        found.loose |= last.is_some_and(|last| last >= key);
        last = Some(key);
        found.items += 1;
        (Cow::Borrowed(key), v)
    });
    let entries: Vec<_> = entries.collect();
    let dict = entries
        .into_iter()
        .map(|(k, v)| (k, again(v, depth + 1, found)));
    Out::Dict(dict.collect())
}

fuzz_target!(|data: &[u8]| {
    let Ok(doc) = parse(data, &LIMITS) else {
        return;
    };
    assert!(doc.root().raw() == data);
    let mut found = Found::default();
    let written = again(doc.root(), 0, &mut found).encode();
    assert!(found.items <= LIMITS.items);
    assert_eq!(doc.strict_keys(), !found.loose);
    if !found.loose {
        assert!(written == data);
    }
    for cut in [data.len() / 2, data.len() - 1] {
        assert_eq!(parse(&data[..cut], &LIMITS).err(), Some(Error::Truncated));
    }
    // What a `ut_metadata` message is: a dictionary and then something else
    let longer = [data, b"4:moss"].concat();
    let (first, used) = parse_prefix(&longer, &LIMITS).expect("the same value");
    assert!(used == data.len() && first.root().raw() == data);
});
