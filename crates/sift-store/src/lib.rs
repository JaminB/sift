//! The record store, the search index and the do-not-fetch set (SPEC 4.4, 8.6). The keeper writes them; the crawler
//! only gets the read-only do-not-fetch and stored-hash views.

#![forbid(unsafe_code)]

pub mod deny;
pub mod known;
pub mod records;
pub mod shape;
