//! Whole info dicts, fetched and parsed as the crawler does it, with this engine as the filter.

use super::*;
use sha2::{Digest, Sha256};
use sift_core::{
    info::{Refused, Unfiltered},
    record::Record,
};
use sift_wire::{
    id::InfoHash,
    peer::{Fetch, PIECE, PeerId, Step, Verified},
};

/// The dict as a peer would send it: only a finished fetch makes a `Verified`.
fn fetched(dict: &[u8]) -> Verified {
    let hash = InfoHash(Sha256::digest(dict)[..20].try_into().unwrap());
    let (mut fetch, _) = Fetch::new(hash, &PeerId([1; 20]), 1 << 22);
    let hello = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{}ee", dict.len());
    let mut sent = b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0".to_vec();
    sent.extend_from_slice(&hash.0);
    sent.extend_from_slice(&[2; 20]);
    let mut message = |id: u8, head: &str, body: &[u8]| {
        sent.extend((head.len() as u32 + body.len() as u32 + 2).to_be_bytes());
        sent.extend([20, id]);
        sent.extend_from_slice(head.as_bytes());
        sent.extend_from_slice(body);
    };
    message(0, &hello, b"");
    for (n, piece) in dict.chunks(PIECE).enumerate() {
        message(1, &format!("d8:msg_typei1e5:piecei{n}ee"), piece);
    }
    match fetch.receive(&sent) {
        Ok(Step::Done(dict)) => dict,
        other => panic!("{other:?}"),
    }
}

fn text(s: &[u8]) -> Vec<u8> {
    [format!("{}:", s.len()).as_bytes(), s].concat()
}

/// A v2 dict with `extra` among its keys, which all come between "name" and "piece length", and these paths.
fn torrent(extra: &[(&str, &[u8])], name: &[u8], paths: &[&str]) -> Vec<u8> {
    #[derive(Default)]
    struct Tree(std::collections::BTreeMap<Vec<u8>, Tree>);
    let mut tree = Tree::default();
    for path in paths {
        let parts = path.split('/');
        parts.fold(&mut tree, |t, part| t.0.entry(part.into()).or_default());
    }
    fn write(tree: &Tree, out: &mut Vec<u8>) {
        out.push(b'd');
        if tree.0.is_empty() {
            // A file: no pieces, since it is empty
            out.extend_from_slice(b"0:d6:lengthi0ee");
        }
        for (part, tree) in &tree.0 {
            out.extend(text(part));
            write(tree, out);
        }
        out.push(b'e');
    }
    let mut out = b"d9:file tree".to_vec();
    write(&tree, &mut out);
    out.extend_from_slice(b"12:meta versioni2e");
    out.extend([text(b"name"), text(name)].concat());
    for (key, value) in extra {
        out.extend([text(key.as_bytes()), text(value)].concat());
    }
    out.extend_from_slice(b"12:piece lengthi16384ee");
    out
}

fn read(e: &mut Engine, dict: &[u8]) -> Result<Record, Refused> {
    let dict = fetched(dict);
    let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
    info.filter(e).map(|cleared| cleared.record())
}

#[test]
fn a_whole_torrent_is_kept_or_refused() {
    let mut e = engine(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.whole("zorb", Then::Class(1), false)?;
        d.whole("blick", Then::Class(2), false)?;
        d.pair(1, 2)
    });
    let ordinary = ["a/b/c.mkv", "a/b/d.mkv", "a/e.srt", "f/b/c.mkv", "zorb.txt"];
    let record = read(&mut e, &torrent(&[], b"veldro", &ordinary)).unwrap();
    assert_eq!((record.name.as_str(), record.files.len()), ("veldro", 5));
    let with = |path: &'static str| [&ordinary[..], &[path]].concat();
    for (extra, name, paths) in [
        (None, &b"quokkel"[..], with("g")),
        (None, b"veldro", with("a/b/quokkel.mkv")),
        // Cut by the path, and by the name of the torrent
        (None, b"veldro", with("a/quok/kel.mkv")),
        (None, b"quok", with("kel.mkv")),
        // `/` in a part, which another program takes out
        (None, b"vel/quok/kel", with("g")),
        (None, b"veldro", with("a/blick")),
        (Some(("name.utf-8", &b"quokkel"[..])), b"veldro", with("g")),
        (Some(("name.utf-8", b"veldro")), b"quokkel", with("g")),
        (Some(("other", b"x")), b"quokk\xe2\x80\xaeel", with("g")),
        (Some(("o quokkel", b"x")), b"veldro", with("g")),
    ] {
        let extra: Vec<_> = extra.into_iter().collect();
        let dict = torrent(&extra, name, &paths);
        assert_eq!(
            read(&mut e, &dict).err(),
            Some(Refused),
            "{extra:?} {name:?} {paths:?}"
        );
    }
    // Two names, and all the paths behind both
    let extra = [("name.utf-8", &b"mimble"[..])];
    assert!(read(&mut e, &torrent(&extra, b"veldro", &ordinary)).is_ok());
    assert_eq!(e.unreadable(), 0);
    assert!(read(&mut e, &torrent(&extra, b"v\xf6ldro", &ordinary)).is_err());
    assert_eq!(e.unreadable(), 1);
}

/// As many files as a torrent may have. The crawler meets such ones, and they are nothing special.
#[test]
fn a_torrent_of_a_hundred_thousand_files_is_kept() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    let names: Vec<String> = (0..100_000).map(|n| format!("{n:05}.ts")).collect();
    let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
    let record = read(&mut e, &torrent(&[], b"Zorbel Blick 2020", &names)).unwrap();
    assert_eq!(record.files.len(), 100_000);
    names[77_777] = "quokkel";
    let refused = read(&mut e, &torrent(&[], b"Zorbel Blick 2020", &names));
    assert_eq!(refused.err(), Some(Refused));
}
