//! Looks through a folder for what may not be there (SPEC 4.1): a word or a hash in each form in which a program would write it.
//!
//! It finds nothing that is packed or sealed. The lists of files in `store.redb` are packed, so whoever asks what is in the
//! store has to read it as well.

use sift_wire::id::InfoHash;
use std::{collections::HashMap, fs, path::Path};

/// What is looked for, in small letters, and what to say when it is there. By its first two bytes, so that a file is gone
/// through once.
#[derive(Default)]
pub struct Traces(HashMap<[u8; 2], Vec<(String, Vec<u8>)>>);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// As magnets have it.
fn base32(hash: &InfoHash) -> String {
    let mut out = String::new();
    for five in hash.0.chunks(5) {
        let bits = five.iter().fold(0, |all, b| all << 8 | u64::from(*b));
        let letter =
            |n: u32| b"abcdefghijklmnopqrstuvwxyz234567"[(bits >> (35 - 5 * n) & 31) as usize];
        out.extend((0..8).map(|n| char::from(letter(n))));
    }
    out
}

impl Traces {
    /// In UTF-8 and in both kinds of UTF-16, in large and small letters.
    pub fn text(&mut self, text: &str) {
        self.bytes(text, text.as_bytes());
        let wide =
            |bytes: fn(u16) -> [u8; 2]| text.encode_utf16().flat_map(bytes).collect::<Vec<_>>();
        self.bytes(&format!("{text} in UTF-16"), &wide(u16::to_le_bytes));
        self.bytes(
            &format!("{text} in UTF-16, turned"),
            &wide(u16::to_be_bytes),
        );
    }

    /// As it is, in hex and in base32.
    pub fn hash(&mut self, hash: &InfoHash) {
        self.bytes(&format!("the bytes of {}", hex(&hash.0)), &hash.0);
        self.text(&hex(&hash.0));
        self.text(&base32(hash));
    }

    pub fn bytes(&mut self, name: &str, what: &[u8]) {
        let what = what.to_ascii_lowercase();
        let first = [what[0], what[1]];
        self.0
            .entry(first)
            .or_default()
            .push((name.to_owned(), what));
    }

    /// What of it is in these bytes.
    pub fn within(&self, bytes: &[u8]) -> Vec<String> {
        let bytes = bytes.to_ascii_lowercase();
        let mut begins = vec![false; 1 << 16];
        for first in self.0.keys() {
            begins[usize::from(u16::from_be_bytes(*first))] = true;
        }
        let mut found = Vec::new();
        for (at, two) in bytes.windows(2).enumerate() {
            if begins[usize::from(two[0]) << 8 | usize::from(two[1])] {
                let here = |w: &&(String, Vec<u8>)| bytes[at..].starts_with(&w.1);
                let here = self.0[two].iter().filter(here);
                found.extend(here.map(|w| w.0.clone()));
            }
        }
        found.sort();
        found.dedup();
        found
    }

    /// What of it is in any file of the folder and those in it, or in the name of one. Also the names of all files.
    pub fn in_folder(&self, folder: &Path) -> (Vec<String>, Vec<String>) {
        let (mut found, mut files) = (Vec::new(), Vec::new());
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            found.extend(self.within(name.as_bytes()));
            if path.is_dir() {
                let (more, inside) = self.in_folder(&path);
                found.extend(more);
                files.extend(inside);
            } else {
                found.extend(self.within(&fs::read(&path).unwrap()));
                files.push(name);
            }
        }
        (found, files)
    }
}

/// Each form is found where it is planted: in a file in the folder, in one further in, and in a name.
pub fn finds_what_is_planted() {
    let folder = std::env::temp_dir().join(format!("sift-traces-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(folder.join("rules/old")).unwrap();
    let hash = InfoHash(std::array::from_fn(|n| n as u8 * 13 + 1));
    let mut traces = Traces::default();
    traces.text("quokkel");
    traces.hash(&hash);
    let found = || traces.in_folder(&folder).0;
    let sixteen = |text: &str| {
        text.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    };
    let hex = "010e1b2835424f5c697683909daab7c4d1deebf8";
    let base = "AEHBWKBVIJHVY2LWQOIJ3KVXYTI5527Y";
    for planted in [
        b"quokkel".to_vec(),
        b"QuoKKel".to_vec(),
        sixteen("quokkel"),
        sixteen("QUOKKEL"),
        "quokkel"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect(),
        hash.0.to_vec(),
        hex.into(),
        hex.to_uppercase().into(),
        sixteen(hex),
        base.into(),
        base.to_lowercase().into(),
        sixteen(base),
    ] {
        for place in ["sift.log", "rules/old/rules.bin"] {
            let file = folder.join(place);
            fs::write(&file, [b"plum\0q", &planted[..], b"\xff\n"].concat()).unwrap();
            assert_eq!(found().len(), 1, "{planted:?}");
            fs::write(&file, [b"plum", &planted[1..], b"\n"].concat()).unwrap();
            assert_eq!(found(), Vec::<String>::new(), "{planted:?}");
            fs::remove_file(&file).unwrap();
        }
    }
    let named = folder.join(format!("rules/{hex}.torrent"));
    fs::write(&named, "").unwrap();
    assert_eq!(found().len(), 1);
    fs::remove_dir_all(&folder).unwrap();
}
