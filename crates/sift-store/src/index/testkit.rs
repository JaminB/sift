//! For tests, here and in other crates: what is in the files of an index.

use super::{Footer, schema};
use std::collections::BTreeSet;
use tantivy::{
    directory::{CompositeFile, FileSlice},
    termdict::TermDictionary,
};

#[cfg(not(any(test, debug_assertions)))]
compile_error!("`testkit` is for tests");

/// Every word in a file of words (`.term`), whatever the lists of files say of it. Looking for the bytes of a word would prove
/// nothing: a dictionary keeps common letters in less than a byte, and says once what neighbours have in common.
pub fn words(file: Vec<u8>) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    if file.is_empty() {
        return all;
    }
    let fields = schema().1;
    let (_, body) = Footer::extract_footer(FileSlice::from(file)).expect("a whole file");
    let parts = CompositeFile::open(&body).expect("a file of words");
    for field in [fields.name, fields.paths, fields.extensions] {
        let Some(words) = parts.open_read(field) else {
            continue;
        };
        let words = TermDictionary::open(words).expect("a dictionary");
        let mut words = words.stream().expect("words");
        while words.advance() {
            all.insert(String::from_utf8(words.key().to_vec()).expect("text"));
        }
    }
    all
}
