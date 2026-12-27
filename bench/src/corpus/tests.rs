use super::*;

fn shape(count: u64) -> Shape {
    Shape {
        seed: 5,
        count,
        unique: 0.05,
        mean: 10.0,
    }
}

#[test]
fn a_torrent_comes_back_from_its_bytes() {
    let mut bytes = Vec::new();
    let items: Vec<_> = (0..50)
        .map(|n| shape(50).item(n, &mut |l| l.to_vec()))
        .collect();
    items.iter().for_each(|i| encode(&mut bytes, i));
    let mut left = bytes.as_slice();
    for i in &items {
        assert_eq!(&decode(i.id, &mut left), i);
        let (name, keys) = name_and_keys(&i.record);
        assert_eq!(keys, i.keys);
        assert_eq!(hash(&i.record), &i.hash);
        // What is searched can be made again from the store alone
        let again = crate::generate::searched(name, paths(&i.files));
        assert_eq!(again, (i.names.clone(), i.paths.clone()));
        assert_eq!(Facts::unpack(&i.facts.pack()), i.facts);
    }
    assert!(left.is_empty());
}

#[test]
fn reading_can_begin_in_the_middle() {
    let dir = std::env::temp_dir().join(format!("sift-bench-{}", std::process::id()));
    make(&dir, shape(12_000), 0).unwrap();
    let all: Vec<_> = read(&dir, 0).unwrap().flatten().collect();
    assert_eq!(all.len(), 12_000);
    let some: Vec<_> = read(&dir, 5_000).unwrap().flatten().collect();
    assert_eq!(some, all[4_000..]);
    assert_eq!(read(&dir, 12_000).unwrap().count(), 0);
    let about = about(&dir).unwrap();
    assert_eq!(about.queries.len(), PER_CLASS * Class::ALL.len());
    let mut unzip = dictionary(&dir).unwrap().unzip().unwrap();
    let list = unzip(&all[9].files).unwrap();
    assert_eq!(paths(&list).count() as u64, all[9].facts.files);

    // Cut off in the head of a chunk, and in the chunk
    let whole = std::fs::read(dir.join("torrents")).unwrap();
    let second = HEAD as usize + u64::from_le_bytes(whole[..8].try_into().unwrap()) as usize;
    for (cut, fine) in [(second, true), (second + 8, false), (second + 99, false)] {
        std::fs::write(dir.join("torrents"), &whole[..cut]).unwrap();
        let read = std::panic::catch_unwind(|| read(&dir, 0).unwrap().count());
        assert_eq!(read.is_ok(), fine, "{cut}");
    }
    assert!(make(&dir, shape(12_000), u64::MAX).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
