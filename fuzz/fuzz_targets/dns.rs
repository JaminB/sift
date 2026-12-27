//! What a name server answers: few addresses, each once and each from the packet. A mark in front chooses between a raw
//! packet and records behind the head that fits the question, which few inputs would find.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::holds;
use sift_wire::dns::{Answer, MAX_ADDRESSES, MAX_ANSWER, Name, answer, question};

const ID: u16 = 0x3132;

fn check(packet: &[u8], name: &Name) {
    let Some(answer) = answer(packet, ID, name) else {
        return;
    };
    assert!(packet.len() <= MAX_ANSWER);
    let Answer::Addresses(all) = answer else {
        return;
    };
    assert!(!all.is_empty() && all.len() <= MAX_ADDRESSES);
    for (n, ip) in all.iter().enumerate() {
        assert!(!all[..n].contains(ip));
        // Of the record: its type, its class, any time, its length
        let octets = ip.octets();
        assert!(
            packet
                .windows(14)
                .any(|w| { w[..4] == [0, 1, 0, 1] && w[8..10] == [0, 4] && w[10..] == octets })
        );
    }
}

/// A name from the input, asked for and answered with one address.
fn asked(text: &[u8]) {
    let Some(name) = std::str::from_utf8(text).ok().and_then(Name::new) else {
        return;
    };
    let mut packet = question(ID, &name);
    assert!(packet.len() <= 12 + 255 + 4);
    assert!(
        answer(&packet, ID, &name).is_none(),
        "a question is no answer"
    );
    packet[2] |= 0x80;
    assert_eq!(answer(&packet, ID, &name), Some(Answer::Nothing));
    packet[7] = 1;
    // The name again, by a pointer to where it stands
    packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 7]);
    let there = Answer::Addresses(vec![[192, 0, 2, 7].into()]);
    assert_eq!(answer(&packet, ID, &name), Some(there));
    assert!(holds(&packet, &ID.to_be_bytes()));
    assert!(answer(&packet, ID ^ 1, &name).is_none());
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    let name = Name::new("moss.example").expect("a name");
    match (kind % 3, rest) {
        (0, _) => check(rest, &name),
        (1, [code, answers, others, records @ ..]) => {
            let mut packet = question(ID, &name);
            packet[2] |= 0x80;
            packet[3] = *code;
            packet[7] = *answers;
            packet[9] = *others;
            packet.extend(records);
            check(&packet, &name);
        }
        _ => asked(rest),
    }
});
