use super::*;

#[test]
fn only_the_exact_words_say_that_it_is_understood() {
    assert!(Understood::read("my address is visible").is_some());
    for no in [
        "",
        "yes",
        "true",
        "My address is visible",
        "my address is visible.",
        " my address is visible",
        "my address is visible\n",
        "my  address is visible",
        "my address is",
    ] {
        assert!(Understood::read(no).is_none(), "{no:?}");
    }
}

#[test]
fn a_prefix_covers_what_it_says() {
    let p = |s| Prefix4::parse(s).unwrap();
    let a = |s: &str| s.parse().unwrap();
    assert!(p("198.51.100.9/24").contains(a("198.51.100.200")));
    assert!(!p("198.51.100.9/24").contains(a("198.51.101.9")));
    assert!(p("198.51.100.9").contains(a("198.51.100.9")));
    assert!(!p("198.51.100.9").contains(a("198.51.100.8")));
    assert!(p("0.0.0.0/0").contains(a("198.51.100.9")));
    for no in [
        "",
        "/8",
        "1.2.3.4/",
        "1.2.3.4/33",
        "1.2.3.4/+8",
        "1.2.3.4/256",
        "home",
    ] {
        assert!(Prefix4::parse(no).is_none(), "{no}");
    }
}

#[test]
fn a_prefix_comes_back_from_its_parts_and_shows_no_address() {
    let p = Prefix4::parse("198.51.100.9/24").unwrap();
    assert_eq!((p.network(), p.bits()), ([198, 51, 100, 0].into(), 24));
    assert_eq!(Prefix4::new(p.network(), p.bits()), Some(p));
    assert_eq!(Prefix4::new(p.network(), 33), None);
    assert_eq!(format!("{p:?}"), "Prefix4");
}
