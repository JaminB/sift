use super::*;
use sift_wire::addr::Filter;

fn at(s: &str) -> Contact {
    let filter = Filter::new(vec![]);
    filter.allow(s.parse().unwrap()).unwrap()
}

fn host(net16: u8, last: u8) -> Contact {
    at(&format!("80.{net16}.1.{last}:1"))
}

/// An id that starts with these 12 bits.
fn id(front: u16) -> NodeId {
    let mut id = [0; 20];
    id[..2].copy_from_slice(&(front << 4).to_be_bytes());
    NodeId(id)
}

fn node(front: u16, contact: Contact) -> Node {
    let id = id(front);
    Node { id, contact }
}

const HASH: InfoHash = InfoHash([0; 20]);

#[test]
fn the_nearest_come_first() {
    let mut near = Near::new();
    for (n, front) in [0x800, 0x003, 0x001, 0x100].into_iter().enumerate() {
        near.note(id(front), host(n as u8, 1));
    }
    let to: Vec<_> = near.to(&HASH, |_| true).iter().map(|n| n.contact).collect();
    assert_eq!(to, [2, 1, 3, 0].map(|n| host(n, 1)));
    // The latest with these bits takes the place
    near.note(id(0x001), host(9, 1));
    assert_eq!(near.to(&HASH, |_| true)[0].contact, host(9, 1));
    near.forget(host(9, 1));
    assert_eq!(near.to(&HASH, |_| true).len(), 3);
}

/// Those of networks that were asked already are no use, so they take no place among the six.
#[test]
fn a_lookup_begins_with_networks_that_were_not_asked() {
    let mut near = Near::new();
    for front in 1..7 {
        near.note(id(front), host(1, front as u8));
    }
    near.note(id(7), host(2, 1));
    let mut names = Names::default();
    names.asked(host(1, 99));
    assert!(names.begin(&HASH, &near));
    assert_eq!(names.left().collect::<Vec<_>>(), [host(2, 1)]);
}

/// It says another id each time.
#[test]
fn one_network_has_a_few_places_only() {
    let mut near = Near::new();
    let count = |near: &Near| near.slots.iter().flatten().count();
    for front in 0..1000 {
        near.note(id(front), host(1, front as u8));
    }
    assert_eq!(count(&near), 32);
    // In the places it has it may change
    near.note(id(5), host(1, 77));
    assert_eq!(near.slots[5].unwrap().1, host(1, 77));
    near.note(id(999), host(2, 1));
    assert_eq!(count(&near), 33);
    // And one that went makes room
    near.forget(host(1, 77));
    near.note(id(998), host(1, 1));
    assert_eq!(count(&near), 33);
    assert_eq!(near.nets[&net16(host(1, 1))], 32);
}

#[test]
fn the_table_is_asked_once() {
    let mut near = Near::new();
    let mut names = Names::default();
    near.note(id(1), host(1, 1));
    assert!(names.begin(&HASH, &near));
    assert_eq!(names.left().collect::<Vec<_>>(), [host(1, 1)]);
    assert!(!names.begin(&HASH, &near));
    assert_eq!(names.close.len(), 1);
}

/// Who names 16 nodes with ids right beside the hash gets three questions, and the others still have theirs.
#[test]
fn one_answer_does_not_decide_about_a_whole_lookup() {
    let mut names = Names::default();
    let liar: Vec<_> = (0..16).map(|n| node(0, host(n, 1))).collect();
    let honest: Vec<_> = (0..8)
        .map(|n| node(0x10 + n, host(100 + n as u8, 1)))
        .collect();
    names.add(&HASH, &honest);
    names.add(&HASH, &liar);
    assert_eq!(names.close.len(), 12);
    let mut asked = vec![];
    loop {
        let next = names.left().next();
        let Some(to) = next else { break };
        names.asked(to);
        asked.push(to);
    }
    let expected = [host(0, 1), host(1, 1), host(2, 1)];
    assert_eq!(asked[..3], expected);
    assert_eq!(asked[3..], [100, 101, 102].map(|n| host(n, 1)));
}

/// Else the second could have five: three that the first one named too, at whose cost, and two of its own.
#[test]
fn whoever_names_the_same_nodes_pays_for_those_that_are_asked_on_his_word() {
    let mut names = Names::default();
    let first: Vec<_> = (1..=6).map(|n| node(n, host(n as u8, 1))).collect();
    let second = [4, 5, 6, 7, 8, 9].map(|n| node(16 + n, host(n as u8, 1)));
    names.add(&HASH, &first);
    names.add(&HASH, &second);
    let mut asked = vec![];
    loop {
        let next = names.left().next();
        let Some(to) = next else { break };
        names.asked(to);
        asked.push(to);
    }
    assert_eq!(asked, [1, 2, 3, 4, 5, 6].map(|n| host(n, 1)));
}

#[test]
fn no_two_of_one_network_are_asked_in_a_lookup() {
    let mut names = Names::default();
    names.asked(host(1, 9));
    let nodes = [
        node(1, host(1, 1)),
        node(2, host(2, 1)),
        node(3, host(2, 2)),
        node(4, host(3, 1)),
    ];
    names.add(&HASH, &nodes);
    assert_eq!(names.left().next(), Some(host(2, 1)));
    names.asked(host(2, 1));
    assert_eq!(names.left().collect::<Vec<_>>(), [host(3, 1)]);
    assert!(names.knows(host(2, 200)) && !names.knows(host(3, 1)));
}
