//! The config and the crawler hold a budget to the same hard maximum, and the config knows no courtesy limit (SPEC 8.4).

use sift_crawler::budget::{self, Budgets};
use sift_keeper::config::{Budget, parse};

fn crawler(b: &Budget) -> Option<Budgets> {
    Budgets::new(
        b.queries,
        b.connections,
        b.metadata_bytes,
        b.lookups,
        b.info_dict_bytes,
    )
}

#[test]
fn both_sides_have_the_same_defaults_and_the_same_maximum() {
    let defaults = parse("").unwrap().budget;
    assert_eq!(crawler(&defaults), Some(Budgets::default()));
    let mb = |bytes: u64| bytes >> 20;
    for (key, most) in [
        ("queries", budget::MAX_QUERIES.into()),
        ("connections", budget::MAX_CONNECTIONS.into()),
        ("metadata_mb", mb(budget::MAX_METADATA)),
        ("lookups", budget::MAX_LOOKUPS.into()),
        ("info_dict_mb", mb(budget::MAX_INFO_DICT)),
    ] {
        let set = |n: u64| parse(&format!("[budget]\n{key} = {n}"));
        assert!(crawler(&set(most).unwrap().budget).is_some(), "{key}");
        assert!(set(most + 1).is_err(), "{key}");
    }
}

#[test]
fn a_courtesy_limit_cannot_be_written_in_the_config() {
    for key in [
        "node_gap",
        "interval",
        "min_interval",
        "rest",
        "retry",
        "rounds",
        "per_peer",
        "per_node",
        "per_network",
        "connects_per_second",
    ] {
        for section in ["budget", "courtesy", "crawl"] {
            assert!(parse(&format!("[{section}]\n{key} = 1")).is_err(), "{key}");
        }
    }
}
