//! Rules about the source itself, checked over every crate of the workspace.

use std::{collections::BTreeMap, fs, path::Path};

/// Crates whose decisions must stay testable without a network, a disk or a runtime.
const PURE: [&str; 3] = ["sift-wire", "sift-core", "sift-filter"];
/// Never a dependency of a pure crate.
const IMPURE: [&str; 7] = [
    "tokio", "socket2", "mio", "axum", "hyper", "sift-net", "sift-sys",
];

struct Crate {
    manifest: String,
    root: String,
}

fn crates() -> BTreeMap<String, Crate> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let root = ["src/lib.rs", "src/main.rs"]
                .iter()
                .find_map(|f| fs::read_to_string(p.join(f)).ok())
                .unwrap_or_else(|| panic!("{} has no root file", p.display()));
            let manifest = fs::read_to_string(p.join("Cargo.toml")).unwrap();
            let name = p.file_name().unwrap().to_str().unwrap().to_owned();
            (name, Crate { manifest, root })
        })
        .collect()
}

fn forbids_unsafe(root: &str) -> bool {
    root.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]")
}

/// The names under any `[…dependencies]` table, or written as `[dependencies.name]`.
fn dependencies(manifest: &str) -> Vec<String> {
    let (mut out, mut inside) = (Vec::new(), false);
    for line in manifest.lines().map(str::trim) {
        if let Some(head) = line.strip_prefix('[') {
            let head = head.trim_end_matches(']');
            inside = head.ends_with("dependencies");
            if let Some((_, name)) = head.split_once("dependencies.") {
                out.push(name.to_owned());
            }
        } else if inside && !line.starts_with('#') {
            let name = line.split(['=', '.', ' ']).next().unwrap_or("");
            if !name.is_empty() {
                out.push(name.trim_matches('"').to_owned());
            }
        }
    }
    out
}

#[test]
fn only_sift_sys_may_hold_unsafe_code() {
    let all = crates();
    assert!(all.len() >= 9, "the scan found {} crates", all.len());
    for (name, c) in &all {
        assert_eq!(forbids_unsafe(&c.root), name != "sift-sys", "{name}");
    }
}

#[test]
fn pure_crates_stay_pure() {
    let all = crates();
    for name in PURE {
        for d in dependencies(&all[name].manifest) {
            assert!(
                !IMPURE.contains(&d.as_str()),
                "{name} must not depend on {d}"
            );
        }
    }
}

#[test]
fn no_crate_can_be_published_by_accident() {
    for (name, c) in crates() {
        assert!(
            c.manifest
                .lines()
                .any(|l| l.trim() == "publish.workspace = true"),
            "{name}"
        );
    }
}

#[test]
fn the_scans_see_what_they_look_for() {
    assert!(!forbids_unsafe("// #![forbid(unsafe_code)]"));
    assert!(forbids_unsafe("//! x\n\n#![forbid(unsafe_code)]\n"));
    let m = "[package]\nname = \"x\"\n[dependencies]\ntokio = \"1\"\nserde.workspace = true\n\
             # mio = \"1\"\n[target.'cfg(unix)'.dependencies]\nsocket2 = { version = \"0.6\" }\n\
             [dev-dependencies.axum]\nversion = \"0.8\"\n[features]\nhyper = []\n";
    assert_eq!(dependencies(m), ["tokio", "serde", "socket2", "axum"]);
}
