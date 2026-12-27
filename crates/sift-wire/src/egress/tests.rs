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

#[test]
fn a_resolver_is_an_address_that_is_not_on_this_machine() {
    for fine in ["10.0.0.1", "192.168.1.1", "9.9.9.9", "223.255.255.255"] {
        let resolver = Resolver::new(fine.parse().unwrap()).unwrap();
        assert_eq!(resolver.addr().to_string(), format!("{fine}:53"));
        assert_eq!(format!("{resolver:?}"), "Resolver");
    }
    for no in [
        "127.0.0.1",
        "127.0.0.53",
        "127.255.255.255",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.251",
        "255.255.255.255",
    ] {
        assert_eq!(Resolver::new(no.parse().unwrap()), None, "{no}");
    }
}

#[test]
fn a_resolver_for_tests_is_on_this_machine() {
    let here: SocketAddrV4 = "127.0.0.1:4000".parse().unwrap();
    assert_eq!(Resolver::only_here(here).addr(), here);
    let elsewhere = || Resolver::only_here("192.0.2.1:53".parse().unwrap());
    assert!(std::panic::catch_unwind(elsewhere).is_err());
}
