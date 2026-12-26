use super::*;

fn file(path: &str, length: u64) -> File {
    File {
        path: path.into(),
        length,
        attributes: Attributes::default(),
    }
}

#[test]
fn endings() {
    for (path, want) in [
        ("a/Night.Harbor.MKV", Some("mkv")),
        ("a.tar.gz", Some("gz")),
        ("a.b/readme", None),
        (".hidden", None),
        ("a.", None),
        ("a.r00", Some("r00")),
        ("Vol. 2 of it", None),
        ("a.abcdefgh", Some("abcdefgh")),
        ("a.abcdefghi", None),
        ("a.кит", None),
        ("", None),
    ] {
        assert_eq!(extension(path).as_deref(), want, "{path}");
    }
}

#[test]
fn sums_and_the_largest() {
    let d = describe(
        "x",
        &[
            file("a/b/c.mkv", 5),
            file("d.MKV", 9),
            file("e.mkv", 9),
            file("f.txt", 90 - 23 - 60),
            file("g", 1),
        ],
    );
    assert_eq!((d.total, d.largest, d.depth), (31, 1, 3));
    let endings: Vec<_> = d
        .extensions
        .iter()
        .map(|e| (e.name.as_str(), e.files, e.bytes))
        .collect();
    assert_eq!(endings, [("mkv", 3, 23), ("txt", 1, 7)]);
}

#[test]
fn only_so_many_endings_are_kept_and_the_frequent_first() {
    let mut files: Vec<_> = (0..100).map(|n| file(&format!("f.e{n:02}"), 1)).collect();
    files.push(file("f.e99", 1));
    let e = describe("x", &files).extensions;
    assert_eq!(e.len(), MAX_EXTENSIONS);
    assert_eq!((e[0].name.as_str(), e[1].name.as_str()), ("e99", "e00"));
}

#[test]
fn hashes_a_torrent_is_known_by() {
    let (v1, v2) = (InfoHash([1; 20]), V2Hash([2; 32]));
    let short = InfoHash([2; 20]);
    assert_eq!((Hashes::V1(v1).key(), Hashes::V1(v1).other()), (v1, None));
    assert_eq!(
        (Hashes::V2(v2).key(), Hashes::V2(v2).other()),
        (short, None)
    );
    let both = Hashes::Hybrid(v1, v2);
    assert_eq!((both.key(), both.other()), (v1, Some(short)));
}
