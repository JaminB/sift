use super::*;

#[test]
fn debug_shows_neither() {
    let text = format!("{:?} {:?}", NodeId([0xab; 20]), InfoHash([0xcd; 20]));
    assert_eq!(text, "NodeId InfoHash");
}
