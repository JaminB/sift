# The storage benchmark (issue #34)

Which engine keeps and searches the torrents: redb with Tantivy beside it, or SQLite with FTS5 for both? The rule was
fixed before anything was measured: **SQLite wins if it is within 20% on ingest and query time and smaller on disk**,
because one engine is simpler than two.

```
cargo run --release --manifest-path bench/Cargo.toml -- all --data bench/data
```

makes a million torrents, runs both engines in three rounds, checks that they answer alike, and prints the table (also in
`bench/data/report.md`). It needs a C compiler, about 9 GB of disk (6 GB with `--compact no`), and an hour or more. It
stops when it finds less than 20 GB free (`--floor`). It looks before each part and now and then in between, so leave room
for what is written until the next look: the last part alone writes everything twice more. A round whose results are in
`bench/data/results` is not repeated, so an interrupted run goes on where it was, with the same program and settings only. Delete `bench/data` afterwards.

In a round the engines take turns part by part, and who goes first changes. The table compares only within a round and
shows the middle ratio with the least and the most. Where the rounds fall on both sides of the limit it says "not clear",
and that row decides nothing. A tight spread is no proof either: another program that is busy each time an engine has its
turn looks like a slow engine. So the table also has the load with each tenth taken from its best round, the CPU time and
the bytes written, and of a warm question its quickest answer. The other times are too long if the machine is busy.

This is a workspace of its own: Tantivy, SQLite, zstd and the rest that is only here do not reach Sift. SQLite and zstd are
what it needs the C compiler for. Sift itself needs one for ring, which seals the packets of the tunnel.

| Option | Usual | |
| --- | --- | --- |
| `--torrents` | 1000000 | how many are loaded; 40,000 more are made for the parts after that |
| `--rounds` | 3 | each of both engines |
| `--kills` | 5 | of each engine in each round |
| `--unique`, `--mean` | 0.05, 33 | share of files with a word found nowhere else; files per torrent |
| `--seed` | 34 | another one makes other torrents |
| `--seconds` | 12 | the longest that one kind of question is asked |
| `--quiet` | 100 | wait up to two minutes before each part until the machine is less busy than this, in percent |
| `--compact` | yes | `no` leaves out the last part, which only the first round has: it needs room for everything twice more |
| `--floor` | 20 | GB free under which it stops at the next look |

## What is done, in this order

Each part is a process of its own.

1. **Load:** all torrents, 20,000 to a durable commit, then wait until nothing is merged or moved any more.
2. **Ask:** 40 questions of each of six kinds, a page of 25 with its records read from the store. Cold (opened anew,
   the files dropped from the system's cache, for which Linux needs GNU `dd`; without it the part fails), warm, and while 100 torrents a second come in. Then every match of every
   question is counted and compared between the engines, and so is the order of the pages sorted by date.
3. **Steady:** 10,000 new torrents, 25 to a durable commit, as a crawler makes them at 5 a second in 5 seconds; without
   waiting between them. Tantivy commits its index at every sixth. Then 10,000 torrents met again, 1,000 deleted.
4. **Kills:** a process that adds torrents, sees some again and deletes some, a commit for each, is killed at a random moment.
   Its steps follow from where it began, so the next process works out what must be there and compares every new torrent, with
   when it was last seen and its swarm. It also compares the tables and the index with each other, for all torrents.
5. **Shrink:** the index written anew, as after a purge, then the smallest form each engine can make.

`variants` instead of `all` loads both and measures FTS5 otherwise: its index merged, other tables, a cheaper order
(`src/variants.rs` says what each gives up). Give it a `--data` folder of its own.

`index` measures Sift's own search index (issue #36): made out of a store, kept up with it, purged, and searched meanwhile
(`src/index.rs`). It takes about 3 GB with a million torrents.

`rounds` measures what the marks of others cost that index (SPEC 5.3): nearly all torrents claim one program, and a film that
comes or goes changes the marks of them all (`src/rounds.rs`). In the end it compares each score with the store's.
`large` measures torrents with very many words in their paths, and what they cost when they are written anew.

The torrents are invented, and `src/generate.rs` says what is assumed about them. What each engine was set to, and why, is
at the top of `src/sqlite.rs` and `src/tantive.rs`.

## What was made equal

* Both get the same bytes: the record, the file list (zstd with one trained dictionary), the keys, the numbers, and the
  same words, split beforehand by the same code. Making them is not timed.
* A commit is on the disk when it returns, in SQLite, redb and Tantivy alike, and after a kill each opens without reading
  everything.
* About 96 MiB to work with: 64 of cache and 32 for new words in SQLite; 32 of cache in redb and 64 for new words in Tantivy.
* The order by relevance is that of SPEC 8.7: BM25 with the name above the paths, raised a little by seeders and by when it
  was last seen. The two compute BM25 a little differently, so for these questions the matches are compared and the order
  is not.


## The store of Sift itself (issue #35)

`cargo run --release --manifest-path bench/Cargo.toml -- store --torrents 100000 --floor 20` fills a store through
`sift-store` as the keeper would, times commits, a start after a kill and a rewrite, and prints what each table takes.
In between it times what marking across torrents costs (SPEC 5.3), with torrents made to make it slow (`src/crowd.rs`).
`--compact no` leaves out the rewrite.
