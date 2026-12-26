# Sift: project specification (draft 2, 2026-12-25)

Status: a specification. Nothing is implemented. Licence: MIT, Copyright (c) 2026 Jamin Becker, the same as
[Mote](https://github.com/JaminB/mote), whose bridge this project takes its working rules from.

Evidence labels used throughout: **[SPEC]** read in a BEP or RFC. **[SELF]** a number a project's author
measured and published, not independently checked. **[PAPER]** in a paper's text. **[HYP]** a hypothesis of
this spec, not verified, with the experiment that decides it. **[EST]** an estimate by arithmetic from stated
inputs. **[UNK]** not known.

## 1. Summary

Sift is a small Rust daemon a person runs on their own machine. It learns info-hashes from the public
BitTorrent DHT with BEP 51, fetches each torrent's info dict from peers with BEP 9, verifies it, filters it,
stores what passes in an embedded database, and answers searches on a loopback HTTP API. It never downloads
or uploads torrent content.

Priorities, in order. Where two conflict, the earlier wins.

1. **Content filtering.** Child sexual abuse material (CSAM) is refused always: no switch, decided in memory
   after the info dict is verified and before anything is stored, indexed or logged, over the name and every
   file path. Adult content is always dropped at ingest. A missing or damaged rule set stops the crawler
   and the search (fail closed). Metadata filtering misses things; section 4.8 shows the arithmetic.
2. **Anonymity.** Sift cannot be invisible: UDP and TCP to strangers show an address. It emits the minimum
   (section 6.2 lists every packet kind), answers nothing, announces nothing, and sends only through an
   egress the owner chose. Until one is chosen it sends no packet at all.
3. **Speed.** The measure is verified torrents stored per packet sent, then torrents per second inside fixed
   budgets. Fewer packets per torrent serves goals 2 and 3 together.

Main decisions:

| Area | Decision |
| --- | --- |
| Protocol code | Sift's own minimal KRPC, BEP 10 and BEP 9 client. No BitTorrent library: a full client announces, answers and exchanges peers, and Sift must be able to prove it does not |
| DHT role | One node, one socket, read-only (BEP 43), a random node id per run, never rotated within a run |
| Egress | `interface`, `socks5` or `direct`, chosen explicitly; unset means no network; loss of the egress stops all sending |
| Address family | IPv4 only in v1; no IPv6 socket is opened |
| Filter | Rule set compiled to keyed hashes, signed, built in plus updates; refusal remembered only in a keyed probabilistic set shared by every refusal reason |
| Malware | Signals from metadata and local hash sets only; words never say "safe" |
| Store | redb as the store of record, Tantivy for search, zstd file lists; gated by a benchmark against SQLite + FTS5 |
| API | `/v1`, loopback, bearer token, `Host` and `Origin` checks, found through an owner-only file, no broadcast |
| Releases | Mote's pipeline: per-target builds, Ed25519-signed manifest, `release` environment, SHA256SUMS |

The owner's decisions so far, and what is still open, are in section 20.

## 2. Goals, non-goals, and relation to Mote

Goals: index public torrent metadata for local search; refuse what must be refused; reveal as little as the
protocols allow; be fast within stated budgets; stay small (one binary, no server database, no web UI in v1).

Non-goals:

* Downloading, verifying or serving torrent content, and seeding or announcing anything.
* A public search site, a multi-user service, or any listener beyond loopback.
* A review queue, a moderation UI, or any view of refused items.
* Building, training or collecting data for a CSAM classifier.
* Hiding that it is a crawler by imitating another client.
* Private trackers, tracker scraping, or scraping torrent sites.
* IPv6 (BEP 32) and uTP in v1.

Carried over from Mote's bridge (`CLAUDE.md` rules 1, 2, 8, 9; `bridge/API.md`; the workflows):

* Every behaviour change ships with a unit test. Every access rule has a test for the accepting and the
  rejecting case. Decisions live in small pure functions; sockets and files are thin shells around them.
* Loopback only, a per-install token kept in an owner-only file, `Host` and `Origin` checked, hostnames other
  than `localhost` never accepted (DNS rebinding).
* Logs pass through a redactor; every state-changing system function does nothing in a debug build.
* Signed manifest, `release` environment for the key, SHA256SUMS.

Where Sift differs, and why:

| Mote bridge | Sift | Why |
| --- | --- | --- |
| librqbit does the networking | own minimal wire code | the "never sends" list (6.3) must be provable by tests |
| token in the URL path | `Authorization: Bearer` | generic clients; a path token lands in other programs' logs |
| pairs with one site origin | `Origin` refused unless allow-listed | no page is the client by default |
| self-install, start at login | not in v1 | Sift's user edits a config file; service units are documented instead |
| daily tracker-list fetch, unasked | one unasked request kind (rule updates), only through the egress | goal 1 outranks goal 2; see 6.7 |
| no coverage gate on Rust | coverage gate on Rust | the filter and guards are the product |
| Android build | none in v1 | Mote's was compiled and never run |

## 3. Architecture

One process, one tokio runtime, these parts:

```
discover (UDP) -> dedupe -> peer-find (UDP) -> rank -> fetch (TCP) -> parse+filter+derive (CPU) -> writer -> store + index
                                                                                                    api (loopback HTTP) reads store + index
```

All network I/O goes through one `Transport` trait with three implementations: bound interface, SOCKS5, and
an in-memory simulator for tests. No other module may open a socket; a source scan in the tests pins that.

## 4. Content filtering

### 4.1 Rules that do not bend

1. The CSAM filter has no off switch: no flag, no config key, no build feature, no API. A test scans the
   source for any conditional around the call.
2. Order for every torrent: fetch, verify the hash (SHA-1, or SHA-256 truncated to 20 bytes for a v2 torrent), bounded parse, **filter**, then everything else. Unverified
   bytes are dropped and never filtered or kept. Nothing a filter did not read is stored: an info dict that
   exceeds a parse cap (section 12) is refused whole, never truncated and kept.
3. The filter reads the name, `name.utf-8`, every component of every path in `files` and in a v2 `file tree`,
   and every other string kept from the info dict (`source`, `publisher`, and the like).
4. A refused torrent leaves no name, path, info-hash, peer address or reason on disk or in the log. Its buffers
   are zeroed before release. What is kept is in 4.4.
5. No review queue, no quarantine, no "show filtered" option, no export of refusals.
6. The filter also runs at search (4.6) and over the whole store whenever the rule set changes (4.5).

### 4.2 What the filter is

A deterministic rule engine, not a learned model. Stages:

1. **Normalise.** Decode as UTF-8 (invalid bytes replaced), NFKC, case fold, map Unicode confusables to a
   skeleton, undo common digit-for-letter substitution, strip zero-width and bidirectional controls, collapse
   separators. Two forms are produced: tokens, and a separator-free run. (dhtcrawler3's PR describes the same
   normalisation steps [SELF].)
2. **Match.** Rules are of three kinds: a token, a sequence of adjacent tokens, and a combination (a token of
   one class together with a token of another class anywhere in the same torrent). The run form is matched by
   fixed-length windows for rules marked as such. Rule classes and their contents are not described further
   in this document or anywhere in the public repository.
3. **Decide.** Any always-on match refuses the torrent. There is no score and no threshold to tune.
4. **Optional refuse-list.** A file of info-hashes supplied by an operator who has lawful access to such a
   list from a vetted organisation. Sift does not ship, fetch or generate one. The file is read into the keyed
   set of 4.4 and may then be deleted.

No model is trained and no training data is assembled: the data that would be needed is held by vetted
organisations (the paper's set came from Project VIC [PAPER]) and is not something this project may collect.

### 4.3 Shipping rules without publishing a search guide

A readable term list in a public repository is a guide for the people it is meant to stop. Decision:

* The readable source of the rule set is never in the public repository, in an issue, in a test, or in this
  spec. It lives in a private repository with the owner as the only signer.
* What ships is a compiled set: each rule is a keyed BLAKE3 hash, truncated to 64 bits, of its normalised
  form, with its kind and class number. The engine hashes the candidate tokens, sequences and windows of each
  torrent and looks them up.
* **This is obfuscation, not secrecy.** The key is in an open-source binary, so a dictionary attack recovers
  any rule whose text the attacker can guess. It stops casual reading and search-engine indexing of the list;
  it does not stop a determined person, who needs no list from Sift anyway.
* Tests use synthetic rule sets built in the test from invented tokens. CI never sees the real set's source.
* The compiled set is signed with a rules key separate from the release key (15.3), carries a version and a
  minimum-binary version, and a baseline is compiled into the binary.

### 4.4 What is remembered about a refusal

The problem: a refused hash must not be fetched again, but a stored list of hashes refused for this reason
would be a directory of the material.

Decision: one **do-not-fetch set** for every reason a torrent is not stored (always-on filter, adult filter,
over a cap, malformed, operator refuse-list, user report). It is a Bloom filter over
`HMAC(install_key, info-hash)`, where `install_key` is 32 bytes from the OS RNG in an owner-only file.

* It cannot be listed, and no entry records a reason. Someone holding the file, the key and a candidate hash
  can learn only "this install declined that hash for some reason".
* Sized at 14 bits per entry: about 0.1% false positives in one full generation, so up to about 0.5% with four
  full ones [EST]: that share of acceptable torrents is skipped until the generation drops out. 175 MB per 100
  million entries [EST].
* Generations: a new filter every 90 days, the oldest of four dropped, so a rule that was too broad stops
  costing anything within a year. A refused torrent met again after that is fetched, and refused, once more.
* **Unreachable hashes are not in this set.** Most fetches fail because no peer answers (8.1), so they would
  fill it and keep good torrents out for months. They go to a separate in-memory retry filter: no attempt
  for 24 hours after 2 failed rounds, then 7 days. It is never written to disk.
* Counters by reason are kept as numbers only (shown in `/v1/stats`): they name nothing.
* Candidate hashes not yet fetched live in memory only. Sift keeps no on-disk backlog of unknown hashes.

### 4.5 Rule updates, re-scan and purge

When a newer signed rule set arrives: the crawler pauses; every stored torrent is read and filtered with the
new set; matches are deleted from the store and the index and added to the do-not-fetch set; only then does
the new set take effect for search and the crawler resume. A re-scan cut off by a crash starts again at the
next start, and search stays closed (`503`) until it completes.

Deletion is honest about its limits: redb reuses freed pages and Tantivy drops deleted documents at a merge,
so bytes can remain in the files until then. A purge therefore forces a merge of the affected index segments,
and `sift compact` rewrites the store file. Backups and filesystem snapshots are outside Sift's reach; the
docs say so.

### 4.6 At search and on report

* Each result page passes through the current filter before it is returned (cheap: at most 100 items). A hit
  is purged as in 4.5 and left out.
* A query whose own text matches an always-on rule returns an empty result, exactly like a query with no
  hits, and is not logged.
* `POST /v1/report` with an info-hash purges that torrent and adds it to the do-not-fetch set. No reason is
  taken or kept.

### 4.7 Adult content

Decision: always dropped at ingest, with no setting to keep it, by the same engine with its own rule
classes; these rules may be broad, because a false refusal here costs little.

Why this serves goal 1: a term filter's misses are items whose names avoid the listed terms. Reasoning, not a
measurement: such items are far more likely to sit among sexual content than among, say, software or
audiobooks. Dropping the whole adult class with a broad filter removes most of the population in which the
always-on filter's misses can hide, without needing to recognise them individually. It also means the
narrower always-on rules are a second layer rather than the only one.

### 4.8 What this misses: worked arithmetic

Inputs, stated as what they are:

* The best published metadata model (file paths, trained on Project VIC data) reports recall 0.943, precision
  0.938, accuracy 0.968 in cross-validation, and on benign Windows file paths a false positive rate of 0.03 at
  confidence threshold 0.5 and 0.005 at 0.85 [PAPER]. The recall was not reported together with the 0.005 rate, so
  pairing them, as below, is a best case. Sift's
  rule engine is not that model and its names are torrent names, not seized file systems: expect lower recall.
  Sift's real rates are [UNK] and cannot lawfully be measured by this project.
* Prevalence on the DHT is [UNK]. The figure below is an illustration, not a finding.

Take 10,000,000 torrents and suppose 0.1% (10,000) are such material. At the paper's rates: 9,400 refused,
**600 stored**. Of 9,990,000 others, 0.005 are refused wrongly: 49,950. So of 59,350 refusals about 16% are
correct, and 600 items are in the index regardless. At the 0.03 rate 299,700 are
refused wrongly and about 3% of refusals are correct. With lower recall, say 0.80, 2,000 are stored.

Effect of the adult drop, again as illustration: if 80% of the misses are items an adult filter with recall
0.9 drops, misses fall from 600 to 600 x (1 - 0.72) = 168. Not zero.

Consequences the spec accepts: Sift will store some of what it means to refuse; the docs say so plainly; the
report route, re-scan and purge exist because of it; and a file's name says nothing certain about its
content in either direction.

### 4.9 Fail closed

| Condition | Crawler | Search |
| --- | --- | --- |
| Rule set missing, unreadable, bad signature, or older than the binary's minimum | does not start | `503 rules` |
| Re-scan after an update not finished | paused | `503 rules` |
| `install.key` or the do-not-fetch set unreadable | does not start; the file is left as it is and never replaced by a guess | allowed |
| Filter panics on an input | that torrent is refused; counted | that item left out |

### 4.10 Legal

This spec gives no legal conclusions and is not legal advice. Questions it leaves open, whose answers depend on
where Sift is run: whether names, paths or info-hashes of such material are themselves regulated; whether the
do-not-fetch set changes that; whether finding an item creates a duty to report, to whom, and what may be kept
for it; and whether distributing a compiled rule set raises any issue. An answer could require changing the
design. Whoever runs Sift is responsible for the law where they are.

## 5. Malware signals

Sift never downloads content, so it cannot scan a file. It can say only what the metadata shows.

| Signal | Kind | Notes |
| --- | --- | --- |
| Exact hash match, v1 | exact | A single-file v1 torrent no longer than one piece: `pieces[0]` is the file's SHA-1 [HYP, follows from BEP 3; test with a generated torrent] |
| Exact hash match, v2 | exact | A v2 file of at most 16 KiB: its `pieces root` is the file's SHA-256 [HYP, follows from BEP 52; same test] |
| Uploader-claimed hash match (`md5sum`, `sha1`, `ed2k`) | claim | A claim by whoever made the torrent; weak either way |
| Executable or script as the payload of something named as media | heuristic | by extension and size share |
| Double extension; a shortcut, installer or script beside media | heuristic | |
| Bidirectional override or control characters in a name | heuristic | hides the true extension |
| Encrypted-archive pattern with a separate "password" or "readme" file | heuristic | |
| Size implausible for what the name claims | heuristic | |
| Many torrents, one name and size class, different content | heuristic | from duplicate groups (7) |

Hash sets are local files only. A live lookup would tell a third party what this install saw, so Sift makes
none. MalwareBazaar's export page was read on 2026-12-25: every export needs an auth key, the page states no
licence, and whether a hash-only list exists is behind a login [UNK]. So v1 ships no hash set and fetches
none: `sift hashes import <file>` loads a list of SHA-1 or SHA-256 values the owner obtained. The exact-match
signals are narrow: they cover only tiny files.

Output is a score 0 to 100 and a band, stored and searchable (`risk:`):

| Band | Words shown |
| --- | --- |
| 0 | "no signs in the file list" |
| 1 to 39 | "unusual" plus the signals by name |
| 40 to 99 | "suspicious" plus the signals by name |
| exact match | "matches a known-bad file hash" |

Never "safe", "clean" or "verified". Risky torrents are stored and marked, not dropped: dropping them would
hide the warning. TorrentGuard reported that 30% of torrents published on portals were fake, from the
authors' earlier work in that period [PAPER]; that is not a measurement of today's DHT.

## 6. Anonymity

### 6.1 Threat model

Sift sends UDP to DHT nodes and opens TCP connections to peers. Each of them sees a source address, and for
`get_peers` and a peer handshake, which info-hash was asked about. That cannot be removed. What Sift controls:

* **which address** is seen (the egress), and that no packet leaves any other way;
* **how many** parties see it and how much each learns;
* that nothing sent identifies the install over time (no stable id, version or port);
* that Sift never appears in a swarm or a routing table as a participant.

Sift does not defend against: an egress provider that logs; an observer of both the egress and the home
line doing timing correlation; anyone with access to the machine; or being recognised as a crawler. Its
behaviour (read-only flag, no version, metadata only, then gone) is distinctive, and imitating a real client
to hide that would be deception toward other nodes, which Sift does not do.

### 6.2 Every packet Sift sends

| # | Packet | To | Why unavoidable | What the receiver learns |
| --- | --- | --- | --- | --- |
| 1 | DNS A query for a bootstrap or update host name | the resolver named in config, through the egress | only when a name (not an address) is configured and the node cache is empty, or for 8 and 9 | egress address; the name |
| 2 | KRPC `find_node`, `ro=1`, random target | DHT nodes | bootstrap, and walking past nodes without BEP 51 | egress address and port; this run's node id |
| 3 | KRPC `sample_infohashes`, `ro=1`, random target | DHT nodes | discovery (BEP 51) | as 2 |
| 4 | KRPC `get_peers`, `ro=1`, `scrape=1` | first the node that sampled the hash, then at most a budgeted lookup | finding peers; the bloom filters come in the same answer (BEP 33) | as 2, plus interest in that info-hash |
| 5 | TCP connection set-up and close | a peer | BEP 9 runs over a peer connection | egress address |
| 6 | BitTorrent handshake | that peer | required first message | the info-hash (it already serves it); a random 20-byte peer id made for this connection; only the extension bit set |
| 7 | BEP 10 extended handshake holding only `m: {ut_metadata}`, then `ut_metadata` requests | that peer | BEP 9 | that Sift wants metadata; nothing else: no `v`, `p`, `yourip`, `reqq`, `metadata_size` |
| 8 | HTTPS GET of the signed rule set from one fixed host | through the egress | goal 1 (6.7); can be turned off | egress address, time, a generic User-Agent |
| 9 | HTTPS GET of the release manifest and build, only when the owner runs `sift update` | through the egress | none; it is asked for | as 8 |
| 10 | SOCKS5 control messages | the configured proxy | only in `socks5` mode | whatever the owner arranged with it |
| 11 | HTTP answers | loopback clients | the API | nothing leaves the machine |

The operating system may emit ICMP errors or TCP resets for packets arriving at closed ports; Sift cannot
stop that and opens no listening port that would invite traffic.

### 6.3 What Sift never sends

`announce_peer`; `ping`; any KRPC response or error to an incoming query; a KRPC `v` key; a get_peers token
back to anyone; tracker announces or scrapes (HTTP or UDP); PEX; local service discovery or any multicast or
broadcast; UPnP or NAT-PMP; `interested`, `request`, `piece`, `have`, `bitfield`, or any answer (including a
reject) to a peer's own `ut_metadata` request; a listening TCP port; uTP; any IPv6 packet; telemetry, crash
reports or usage counts; a DNS query through the system resolver.

Each line is enforced by test: the simulator records every byte emitted and a checker parses it back against
the table in 6.2 (section 14).

### 6.4 Egress

`egress.mode` has no default.

| Mode | Behaviour | Fails closed how |
| --- | --- | --- |
| unset | No socket is opened except the loopback API. `sift setup` and `sift doctor` list interfaces without sending anything | by definition |
| `interface` | Every socket is bound to the named interface and its IPv4 address | At start and every 2 s Sift checks the interface exists, is up and holds that address; if not, all sending stops within one check, in-flight connections are closed, and nothing resumes until it returns and stays for 30 s |
| `socks5` | TCP by CONNECT; UDP by UDP ASSOCIATE through the same proxy | If the proxy refuses UDP ASSOCIATE or the control connection ends (the association ends with it [SPEC, RFC 1928]), all sending stops. Sift never falls back to a direct socket |
| `direct` | The default route, the owner's own address | Requires `egress.i_understand = "my address is visible"` |

Facts and unknowns:

* Tor cannot carry the DHT: its SOCKS port does not support UDP ASSOCIATE (Tor's SOCKS extensions spec).
  Sift refuses a Tor proxy for crawling and the docs say why. Whether any given VPN's SOCKS5 proxy relays UDP
  is [UNK] per provider; `sift doctor --egress` tests it against the proxy itself only.
* Binding is per OS: `SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` plus binding the
  interface's address on Windows. That each of these keeps every packet on that interface when the default
  route points elsewhere is [HYP]: milestone M1 proves it per OS with a capture on a test machine, and
  `interface` mode is not offered on an OS where it was not proven. The Linux call may need a capability on
  older kernels [UNK].
* **Second guard, no extra packets.** DHT responses may carry the requester's address as the responder saw it
  (the `ip` key, BEP 42 [SPEC]). If any response reports an address inside `egress.forbid` (the owner's home
  address or prefix, optional), Sift stops sending at once and says so. It works only after the first
  packets, so it backs the binding up and does not replace it.
* A machine, VM or network namespace whose only route is the VPN is the strongest arrangement and works with
  `direct`; the docs recommend it.

### 6.5 DNS, IPv6, bootstrap

* Sift never calls the system resolver. Bootstrap entries are `ip:port` or names. A name is resolved only
  through the egress: in `socks5` mode by a domain-typed destination, in `interface` mode by Sift's own A
  query from a bound socket to `egress.dns`, which is then required. Without it, names are refused.
* After the first run, start-up uses the node cache (`nodes.bin`: up to 2,000 DHT node addresses) and asks no
  DNS at all. The same file holds the interval table: a keyed 64-bit hash of each sampled node's address and its
  next-allowed time, up to 1,000,000 entries. When it is full, sampling waits for entries to expire; none is
  evicted early, or an interval would be broken.
* No `AF_INET6` socket is created, so nothing can leak over IPv6. The API binds `127.0.0.1` only.
* The default bootstrap list holds the well-known public bootstrap names; a resolver asked for them learns
  that this address runs a DHT client.

### 6.6 Identity on the wire

* **Node id:** 160 random bits per run, never stored, never changed within a run. BEP 42 asks for an id tied
  to the external address, and says requests from other ids "should always be serviced" [SPEC]; it restricts
  only being stored and terminating lookups, which a read-only node does not want. A fresh id per run means a
  change of egress address is not linked by id.
* **Read-only flag (BEP 43)** on every query: nodes should not add Sift to their routing tables [SPEC], so
  few strangers are sent to it.
* **No evasion.** One id and one socket per run: no sybils, no id placement, no rotation to get around a
  node's limits. Limits are kept by Sift per node address, not per id, and the BEP 51 `interval` survives a
  restart through the node cache.
* **Source port:** chosen by the OS per run.
* **Peer id:** 20 random bytes per connection, no client prefix.

### 6.7 Unasked requests

One kind: the rule-set check, once a day (plus up to an hour of jitter), a conditional GET of a fixed URL on
the project's release host, every redirect checked against that host, size and time capped, signature
verified before use, through the egress only and never before one is chosen. Reason: a stale rule set harms
goal 1, and goal 1 outranks goal 2. `rules.auto = false` turns it off; `sift rules update` and
`sift rules import <file>` do it by hand. Program updates are never automatic.

### 6.8 Passive listening: decided

Other nodes sometimes send queries to Sift's port despite the read-only flag. Decision: Sift parses them and
takes any info-hash in a `get_peers` or `announce_peer` as a candidate, and answers nothing. It costs no
packet. Sift does nothing to attract such traffic. The volume is expected to be small [HYP; counted in
stats].

## 7. Metadata

Names and paths are hostile input: arbitrary bytes, any length, control characters, bidirectional overrides,
path traversal, terminal escapes, HTML. Sift never uses one as a filesystem path, never prints one to the
console or log, stores a cleaned UTF-8 form, and returns them only as JSON strings. A client that renders
them must treat them as text.

| Field | Source | Stored | Notes |
| --- | --- | --- | --- |
| info-hash as sampled (20 bytes) | DHT; must equal the info dict's SHA-1 (v1) or its SHA-256 truncated to 20 bytes (v2) | yes | key; a hybrid found under both hashes is one record |
| info-hash v2 | SHA-256 of the info dict, computed locally | yes, for v2 and hybrid | whether v2 hashes appear on the DHT is not stated in BEP 52 [UNK] |
| `name`, `name.utf-8` | info dict | cleaned; raw bytes not kept | |
| `length` or `files[]` (`path`, `path.utf-8`, `length`) | info dict | yes, compressed | |
| `file tree`, `meta version`, per-file `pieces root` | info dict (v2) | paths, lengths; roots only as a 64-bit digest for duplicate groups | |
| `piece length`, piece count | info dict | yes | the `pieces` string is not kept |
| `private` | info dict | yes | a private torrent met on the DHT is stored and marked |
| `source`, `publisher`, `publisher-url` when inside the info dict | info dict | cleaned strings, capped | |
| per-file `attr`, pad files, symlinks (BEP 47) | info dict | flags | pad files left out of counts |
| `md5sum`, `sha1`, `ed2k`, `filehash` | info dict | only whether one matched a local hash set | uploader's claims |
| `similar`, `collections` (BEP 38) | info dict | counts only | |
| other keys | info dict | key names only, at most 16 | never values |
| total size, file count, largest file, depth, extension histogram | derived | yes | |
| content type guess (video, audio, book, software, archive, image, other) | derived | yes | by extensions and size shares |
| title, year, season/episode, resolution, codec, release group, language hints | derived from names | yes | guesses; marked as such in the API |
| duplicate-group keys: (size, normalised name); v2 root digest | derived | yes | |
| risk score and signals | derived (5) | yes | |
| metadata size, format (v1, v2, hybrid) | derived | yes | |
| first seen, last seen, times sampled, distinct sampling nodes | observed | yes | |
| seeder and leecher estimates | observed (BEP 33 blooms) | yes, with time | estimates, forgeable [SPEC] |
| peers returned by `get_peers` | observed | a count only | |
| peer and node addresses | observed | **never** stored with a torrent; peers never on disk at all | |

**Cannot be obtained this way:** trackers, comment, creation date, "created by", web seeds, the top-level
encoding (all live outside the info dict, which is all `ut_metadata` yields [SPEC]); who uploaded it; where
it was published or its category there; true swarm counts; whether the content matches the name; anything
about the content itself.

## 8. Speed

### 8.1 What limits a crawler

From the published numbers: discovery is cheap and peers are the bottleneck. One author found about 83% of
TCP connects never completed, 15% failed at the handshake, and more BEP 51 workers raised queries 44% and
metadata not at all [SELF]. Another got about 840 successes against 7,942 failures in ten minutes [SELF].
So the design spends effort on choosing which peer to connect to, not on asking the DHT more.

### 8.2 Pipeline

| Stage | Work | Queue out | When the queue is full |
| --- | --- | --- | --- |
| A discover | `sample_infohashes` walk, one RPC per node (the target does not change the samples, so each RPC both samples and walks [SPEC]) | candidates, 200,000 | drop the lowest-ranked |
| B dedupe | stored-hash filter, do-not-fetch set, in-flight claim | to C | n/a |
| C peer-find | `get_peers` to the sampling node; budgeted lookup as fallback | ranked heap, 50,000 | drop the lowest-ranked |
| D rank | order by expected success | to E | n/a |
| E fetch | connect, handshakes, size check, pieces, hash check | verified dicts, 256 | fetch workers wait |
| F parse, filter, derive | CPU pool | records, 1,024 | F waits |
| G write | single writer, group commit | n/a | n/a |

Rules that keep it from deadlocking (a known failure of bounded queues with feedback loops in another
crawler's issue tracker): the graph is strictly forward; no stage ever sends to an earlier one; A to D drop
instead of blocking, since candidates are replaceable; only E to G block, since a verified dict was paid for.
Feedback (reputation, rate control) travels as shared counters, never as queue messages.

**Shutdown order:** stop A and C (no more UDP); close E's connections with a 2 s deadline; drain F; G commits
the store, then the index, then writes the node cache; exit. On loss of egress, A, C and E stop at once and
F and G drain. A hard kill loses at most the last group commit and never leaves the index ahead of the store
(the index is rebuilt from the store's commit mark at start).

### 8.3 Scheduling hypotheses

Each is [HYP] with its deciding experiment. None is claimed as new; bitmagnet may already do H1.

| # | Hypothesis | Experiment (simulator first, then one live run) |
| --- | --- | --- |
| H1 | Asking the node that sampled hash H for its peers first finds peers in 1 RPC instead of a lookup, and tells fewer nodes | UDP packets per torrent with peers found, H1 on and off |
| H2 | Ranking by bloom estimates, peer count, times sampled and peer reputation raises connect success | connect success rate, ranked against arrival order |
| H3 | An in-memory reputation by IP:port helps, since live hosts appear under many hashes | as H2, with and without |
| H4 | Additive-increase, multiplicative-decrease on the answered ratio finds the path's limit without a hand-set rate | answered ratio over a 1 h run; no collapse like the conntrack exhaustion one author reports at 500 q/s [SELF] |
| H5 | Two peers raced per hash is the right number (one author measured 4 as 6.2% worse than 2 [SELF]) | torrents per connect at 1, 2, 3 |
| H6 | Refusing on the advertised `metadata_size` before fetching saves most oversize cost | bytes fetched and discarded |
| H7 | Supporting encrypted peer connections raises handshake success | handshake failures by cause; decided before any work on it |
| H8 | A different allocator bounds RSS growth of the kind one author saw (166% from glibc arenas [SELF]) | RSS over 24 h per allocator |

### 8.4 Budgets and courtesy limits

Budgets are the owner's to lower. Courtesy limits protect others and cannot be loosened.

| Budget | Default | Hard maximum |
| --- | --- | --- |
| UDP queries per second | starts at 25, rises to 200 | 400 |
| TCP connections in flight | 128 | 512 |
| Metadata bytes in flight | 64 MiB | 256 MiB |
| Lookup fallback per hash | 8 queries | 16 |
| Memory | 256 MiB target | n/a |

| Courtesy limit | Value |
| --- | --- |
| BEP 51 `interval` | honoured, never under 60 s, kept across restarts |
| Queries to one node | one every 2 s, and per BEP 51 interval at most one sample request plus one `get_peers` for each hash it returned |
| Connections to one peer address | 1 at a time; after a failed connect none for 10 minutes; after a failed handshake none for that hash |
| Attempts per hash | 2 rounds, then the retry filter (4.4): 24 hours, then 7 days |

H1 depends on the per-node limit: a node that returns 20 samples is asked about them over at least 40 s, never in
a burst. A flat few-a-minute limit would push most hashes to the lookup fallback, which costs more packets and
tells more nodes.

### 8.5 Targets against published figures

Published: about 1.3 to 1.5 torrents/s at 150 queries/s, so roughly 100 queries per torrent [SELF, ratio
EST]; about 7/s at about 250 lookups/s with about 2 GB of memory [SELF]; 100 to 1,000 a minute with about
1.3 GB (bitmagnet's docs). None was measured under the same conditions as another.

Targets for milestone M3, to be measured, not promised:

| Measure | Target |
| --- | --- |
| UDP packets sent per torrent stored | at most 40 |
| TCP connects per torrent stored | at most 4 (success at least 25%) |
| Torrents stored per second, steady, at default budgets | at least 5 |
| Resident memory after 24 h | at most 256 MiB |
| Search, selective query, 10 M torrents | p50 under 20 ms |
| Search, a term with 1 M hits, first page | under 100 ms (one author reports about 280 ms with FTS5 [SELF]) |

If a target is missed the number is published as it is; the budgets are not raised to reach it.

### 8.6 Storage and index

Decision: **redb** as the store of record and **Tantivy** for search, both embedded, both pure Rust, both
permissively licensed per their repositories (confirmed in CI by a licence check, 15.1). No published
benchmark compares the candidates on this workload, so the choice is gated: at M2 the same 10 M synthetic
torrents go into redb + Tantivy and into SQLite + FTS5, and SQLite wins if it is within 20% on ingest and
query time and smaller on disk, because one engine is simpler than two.

Layout: tables `hash -> id`, `id -> record`, `id -> file list`, `group key -> ids`, `meta`. File lists are
zstd blobs with a trained dictionary. One document per torrent in the index: the name with positions (phrase
queries), path tokens without positions, and fast fields for size, counts, dates, type, risk and estimates.
The store commits first; the index is derived and can be rebuilt (`sift reindex`).

Bytes per torrent [EST], to be measured at M2:

| Part | Bytes | Basis |
| --- | --- | --- |
| Record | 150 | hash, cleaned name, numbers, flags |
| File list | 450 | 33 files per torrent on average (950,660,089 files in 28,606,694 torrents [PAPER]) x about 50 bytes, compressed about 3.5x |
| Index | 250 | name and path postings, fast fields |
| Total | about 850 | about 8.5 GB per 10 M |

For comparison: bitmagnet's docs give about 80 GB per 10 M; one author reports about 215 bytes per torrent
for names only [SELF].

Memory at defaults [EST]: node table 100,000 x 64 B = 6 MB; interval table 1,000,000 x 16 B = 16 MB; candidates 10 MB; peer reputation 500,000 x 24 B
= 12 MB; stored-hash filter 12.5 MB per 10 M; in-flight metadata 64 MiB; index writer 64 MiB; the
do-not-fetch set is memory-mapped.

Other known tricks adopted: SHA-1 with CPU instructions; a zero-copy bencode reader with depth and size caps;
one UDP socket; group commit.

## 9. API

### 9.1 Access

* Listens on `127.0.0.1:<port>` only (default 6785, to be checked against registered ports). No flag widens
  it in v1.
* Every route needs `Authorization: Bearer <token>`: 128 bits from the OS RNG, per install, kept in
  `<data>/endpoint.json` (owner-only). Wrong or missing: `404`, empty body.
* `Host` must be `127.0.0.1:<port>` or `localhost:<port>`: otherwise `403`.
* A request with an `Origin` header is refused (`403`) unless that origin is in `api.origins` (empty by
  default). No CORS headers are sent for other origins.
* **Finding Sift without a broadcast:** a local program reads `<data>/endpoint.json`
  (`{"v":1,"port":…,"token":"…"}`) from the per-user data directory (section 10). Any program running as the
  same user can read it; that is the trust boundary, as with Mote's `pairing.json`. No mDNS, SSDP or UDP
  responder.

### 9.2 Routes

| Route | Purpose |
| --- | --- |
| `GET /v1/about` | name, version, API level, capabilities (`search`, `files`, `risk`, `estimates`, `torznab`), rule-set version, crawler state |
| `GET /v1/search?q=&limit=&cursor=&sort=` | search |
| `GET /v1/torrents/{infohash}` | one record, with `magnet` built from the info-hash and name only (Sift knows no trackers) |
| `GET /v1/torrents/{infohash}/files?limit=&cursor=` | the file list, paged |
| `GET /v1/stats` | counters and rates: numbers only |
| `PUT /v1/crawl` | `{"state":"run"}` or `{"state":"pause"}` |
| `POST /v1/report` | `{"infohash":"…"}`: purge and never fetch again |

Search syntax, close to Mote's (`js/query.js`): words (all must match), `"a phrase"`, `-word`, `field:value`,
ranges `size:>1g`, `files:2..10`, `seen:<7d`. Fields: `type`, `ext`, `size`, `files`, `year`, `res`, `seen`,
`first`, `seeders`, `risk`, `v`, `private`. `sort`: `relevance`, `seen`,
`first`, `size`, `seeders`. `limit` 1 to 100, default 25. Paging by an opaque `cursor`; at most 10,000 results
deep.

Answers are JSON. Errors: `{"error":{"code":"…","message":"…"}}`.

| Status | Codes |
| --- | --- |
| 400 | `bad_query`, `bad_cursor`, `bad_infohash`, `bad_body` |
| 403 | `host`, `origin` |
| 404 | `not_found` (also: no token) |
| 429 | `busy` (over 8 searches at once) |
| 503 | `rules` (4.9), `starting`, `timeout` (a search over 2 s) |

`/v1` only gains fields and routes; a breaking change is `/v2`. Clients read `about.api` and `capabilities`.

### 9.3 Torznab

Not in v1. It would let existing automation tools use Sift as an indexer, and it needs the key in the query
string, which those tools log. It can be added later as an adapter over `/v1/search`, off by default
(question 20.6).

### 9.4 What Mote would need (non-binding)

Mote's bridge `/fetch` refuses loopback and this machine by rule, so a Mote plugin cannot reach Sift today,
and that rule should not be loosened. Two possible routes, both changes to Mote's rules 8 and 9 that its
owner would decide:

1. The bridge reads `endpoint.json` itself and offers one token-guarded route that forwards a search to the
   port in that file and nothing else: the page names no address, the answer is size-capped JSON, results go
   through the same reduction as plugin results (info-hash and plain name only).
2. The page calls Sift directly, with Mote's site in Sift's `api.origins`; browsers' private-network rules
   and a pairing step for the token would both need working out.

Route 1 fits Mote's model better. Sift's side needs nothing beyond 9.1 and 9.2.

## 10. Configuration, data on disk, logs

Config: `sift.toml` in the per-user config directory; flags override it. Sections: `egress` (`mode`,
`interface`, `proxy`, `dns`, `forbid`, `i_understand`), `budget`, `rules` (`auto`),
`api` (`port`, `origins`), `store` (`dir`), `bootstrap`. Unknown keys are an error. There is no key for either
filter.

Data directory: `%LOCALAPPDATA%\sift`, `~/Library/Application Support/sift`, `$XDG_DATA_HOME/sift`.

| File | Holds | Sensitive |
| --- | --- | --- |
| `store.redb`, `index/` | accepted torrents | the owner's index |
| `deny.bin` | the do-not-fetch set (4.4) | not listable |
| `install.key` | key for `deny.bin`; owner-only | yes |
| `endpoint.json` | port and token; owner-only | yes |
| `nodes.bin` | DHT node addresses; the interval table (keyed hashes and times) | public infrastructure addresses |
| `rules/` | the signed compiled rule set | obfuscated (4.3) |
| `hashes/` | imported hash sets | no |
| `sift.log`, `sift.log.1` | 1 MiB each, owner-only | see below |
| `sift.lock` | one instance per data directory | no |

Each JSON or binary file of Sift's own is written through a temporary name and renamed; one that cannot be
read is set aside as `<name>.unusable-<time>`, except rule sets and `install.key`, where 4.9 applies.

Logs hold state changes, counters and errors by kind. Never: a torrent name, a path, an info-hash, a peer or
node address, a query, the token. Every line passes a redactor (hex runs of 32 or more, IPv4 addresses) as a
second guard, with tests, as in Mote's `log.rs`.

## 11. Hostile input

Every byte from the network is hostile. Beyond the caps in section 12:

* **KRPC:** a response is accepted only from the address asked, with the transaction id sent (random, from
  the OS RNG), within its timeout. `nodes` entries with private, loopback, multicast or reserved addresses
  or port 0 are dropped. `samples` not a multiple of 20 bytes drops the response. A node that lies about
  `interval` only slows Sift toward itself.
* **Peers:** addresses from `get_peers` are filtered the same way, so a DHT node cannot aim Sift at a LAN or
  loopback address. Slow senders hit a stall timer and a total timer. `metadata_size` is checked before any
  request; data past it ends the connection. The hash (SHA-1, or truncated SHA-256) must match before anything is parsed.
* **Bencode:** depth, size and key-count caps; duplicate or unsorted keys are tolerated when reading only
  because the hash is taken over the raw bytes as received.
* **Poisoning:** anyone can publish a torrent with any name. Sift treats names as claims, shows estimates as
  estimates, and cannot be made to fetch content.
* **Resource attacks:** every table in memory is bounded with eviction; no allocation is sized by a remote
  number without a cap.
* **The API:** query length, clause and depth caps; a linear-time parser; no regular expressions from clients.

## 12. Limits

| Limit | Value | Over it |
| --- | --- | --- |
| UDP packet accepted | 2,048 bytes | dropped |
| `nodes` used per response | 16 | rest ignored |
| `samples` used per response | 100 | rest ignored |
| KRPC timeout | 2 s | counted unanswered |
| TCP connect / handshake / piece stall / whole fetch | 2 s / 5 s / 3 s / 15 s | closed |
| Info dict size | 4 MiB (configurable to 16 MiB) | refused before fetching |
| Bencode depth | 64 | refused |
| Name | 1,024 bytes | refused |
| Path component / depth | 255 bytes / 32 | refused |
| Files per torrent | 100,000 | refused |
| Extra string fields | 512 bytes each | refused |
| Query string | 512 bytes, 16 clauses | `400` |
| Results per page / depth | 100 / 10,000 | `400` |
| Searches at once / time | 8 / 2 s | `429` / `503` |
| Report body | 256 bytes | `400` |
| Rule-set file / update download | 4 MiB / 64 MiB | refused |

"Refused" means refused whole and added to the do-not-fetch set (rule 2 of 4.1). Every row has a test for
the refusing case.

## 13. Platforms

Windows x64, macOS (universal), Linux x64 and ARM64 (static musl). Per-OS facts that are [UNK] until run:
interface binding (6.4), owner-only file permissions on Windows (an ACL, as Mote does), behaviour under
Windows Defender's network inspection. No service installer in v1: a systemd unit, a launchd plist and a
Task Scheduler entry are documented.

## 14. Testing

Tests never touch the public network. On Linux CI the test step runs in a network namespace with only
loopback, so an accidental public send fails the build.

* **Unit:** every pure decision as a table. Access rules (`host_allowed`, `origin_allowed`, token check,
  `egress` checks, address filters, redirect checks, signature verification) each have an accepting and a
  rejecting case. Every limit in section 12 has its refusing case.
* **Filter:** against synthetic rule sets built in the test. Normalisation tested with invented tokens under
  substitution, confusables, separators and mixed scripts. Tests for: no switch exists; order (nothing
  written before the filter ran, checked with a store that records writes); refusal leaves nothing in the
  store, index or log; re-scan and purge; fail closed for each row of 4.9. The real rule set is tested only
  in the private repository.
* **Simulated DHT, in process:** the `Transport` simulator, no sockets, paused tokio time, seeded. Node
  behaviours: honest, silent, slow, wrong transaction id, wrong source, giant or malformed answers, private
  addresses in `nodes`, lying `interval`. Peer behaviours: dead, refuse, slow drip, wrong hash, oversize,
  extra data.
* **Emission proofs:** every simulated run records each byte Sift emits; a checker parses it and fails on
  anything not in 6.2: a query type outside the three, a missing `ro=1`, a `v` key, any response, any
  extended-handshake key but `m`, any peer message but the two handshakes and `ut_metadata` requests. A
  source scan fails on the strings of forbidden messages and on any socket opened outside `Transport`.
* **Egress:** interface vanishing, address changing, proxy closing the control connection, a `forbid` hit:
  sending stops within the stated time in the simulator. The real per-OS binding is proven by hand at M1 and
  recorded as run or never run.
* **Fuzz** (cargo-fuzz): bencode, KRPC message, BitTorrent and extended handshakes, `ut_metadata` message,
  info dict to record, normaliser, rule-set file, query parser, config, manifest.
* **Property:** a stored record round-trips; the index never returns an id the store lacks.
* **Benchmarks** (not gates): ingest and query on 1 M and 10 M synthetic torrents.

Coverage is a gate (lines 90, branches 80 to start; raised, never lowered). "Known gaps" are written down as
Mote does: what was run, where, and what never was.

## 15. CI/CD

### 15.1 `ci.yml` (pushes to `main`, pull requests)

`cargo fmt --check`; `cargo clippy --all-targets --locked -- -D warnings`; `cargo test --locked` inside the
loopback-only namespace; coverage with its thresholds; a dependency check for licences (permissive only)
and advisories; a 60 s smoke run of each fuzz target. A nightly schedule runs the fuzz targets longer.
Concurrency and permissions as in Mote's `ci.yml` (`contents: read`, superseded PR runs cancelled). No Pages
deploy: Sift has no site.

### 15.2 `release.yml` (tag `vX.Y.Z` matching `Cargo.toml`; PRs build only)

Matrix as Mote's `bridge-release.yml` without Android: `sift-windows-x64.exe`, `sift-macos.tar.gz`
(universal, one plain entry), `sift-linux-x64.tar.gz`, `sift-linux-arm64.tar.gz`; each smoke-tested with
`--version`. The `release` job runs in the `release` environment, which alone holds `SIFT_RELEASE_KEY`:
it checks the tag, writes `sift.manifest` (version and a SHA-256 per file), signs it with Ed25519, verifies
the signature against `release-keys.txt`, writes `SHA256SUMS`, and publishes. No key, no release. Release
profile as Mote's, but `opt-level = 3` (speed over size) with `panic = "abort"`.

`sift update` (explicit only): fixed URLs, every redirect checked, signature before parsing, strictly newer
version, SHA-256 of the download, exactly one regular file unpacked, swap with rollback; does nothing in a
debug build. This is Mote's `update.rs` contract.

### 15.3 Rule-set releases

Built and signed in the private rules repository with a separate Ed25519 key (`rules-keys.txt` in the
binary), published as a release asset on the public repository. A rules signer cannot ship a binary and the
release key cannot ship rules.

### 15.4 Git workflow

As Mote: never commit to `main` after the import; branch, PR, green CI. A PR that changes an access rule,
the packet table or the filter's order says so in its description.

## 16. Dependencies (intended; each confirmed by the licence check)

tokio, axum, serde, toml, redb, tantivy, zstd, sha1, sha2, blake3, socket2, unicode-normalization, rand,
reqwest with rustls (rule and program updates only), an Ed25519 verifier (aws-lc-rs, as Mote). No BitTorrent
or DHT crate. No code is taken from any project without a licence (rusty-magnet shows none).

## 17. Milestones

| # | Content | Exit criteria |
| --- | --- | --- |
| M0 | This spec agreed; private rules repository set up | open questions closed |
| M1 | Wire code, `Transport`, simulator, emission proofs, egress and its kill switch | all of 14's network tests green; binding proven by capture on each offered OS; **no packet has gone to the public network** |
| M2 | Parse, filter, do-not-fetch set, store, index, re-scan and purge | filter tests green; storage benchmark run and the engine decision recorded; bytes per torrent measured |
| M3 | First live run, by the owner, through a VPN, with the real rule set in place | 24 h run; every target in 8.5 measured and published; H1 to H6 decided |
| M4 | API, malware signals, hash import, stats | API tests; a second program finds and queries Sift through `endpoint.json` |
| M5 | Release pipeline, `sift update`, rule updates, docs | a signed release installed and updated by hand on Windows and Linux |
| Later | Mote hook, Torznab, IPv6, uTP, encrypted peers | each by its own decision |

## 18. Risks

| Risk | Response |
| --- | --- |
| The filter misses material (4.8) | adult drop, report route, re-scan, plain words in the docs; residual risk stays |
| Legal exposure of the owner or users | open questions listed in 4.10; no conclusions here |
| The rule set leaks or is reversed | accepted and stated (4.3) |
| Interface binding leaks on some OS | proven per OS before it is offered; `forbid` guard; namespace advice |
| A VPN's NAT drops state under load | H4; low default rates |
| Crawlers are unwelcome on the DHT | read-only, honoured intervals, one node, fixed courtesy limits |
| Storage engine choice is wrong | benchmark gate at M2; the index is rebuildable |
| Targets are missed | numbers published as measured |
| The name collides (a dormant `sift` crate, a grep-like tool of that name; trademarks unchecked) | question 20.8 |

## 19. Claims not verified

* That `pieces[0]` or a v2 `pieces root` equals a file hash in the narrow cases of section 5 (derived from
  the BEPs; not tested).
* Per-OS interface binding; the Linux capability requirement.
* Whether any VPN provider's SOCKS5 proxy relays UDP.
* Whether MalwareBazaar offers a hash-only export and under what terms.
* redb's and Tantivy's performance on this workload; the bytes-per-torrent and memory estimates.
* Every [SELF] number; none was reproduced.
* That nodes commonly include the `ip` key in responses.
* The default port's availability.

## 20. Decisions and open questions

Decided by the owner on 2026-12-25:

1. **Legal questions (4.10):** listed there; no milestone depends on them.
2. **Rule set:** written and held in a private repository, the owner the only signer. Still to settle: its
   sources. Recommendation: start from terms already public in other crawlers' default lists, where their
   licences allow it, and ask a vetted organisation whether a list is available to a project like this.
3. **Keeping adult content:** not offered in v1; always dropped.
4. **Automatic rule updates (6.7):** on by default, through the egress only.

Still open:

5. **Offer `direct` egress?** Recommendation: yes, behind the typed acknowledgement, because a VPN-only
   machine or namespace needs it.
6. **Torznab?** Recommendation: after v1, off by default.
7. **Use the MagnetDB dataset (CC BY 4.0) for benchmarks?** It holds real names of the kind Sift filters.
   Recommendation: synthetic data for CI; MagnetDB only locally, only through the ingest filter, never
   committed.
8. **Name.** Recommendation: keep "Sift" as the project name, publish the crate under another name
   (`sift-index` or similar), and check trademarks before the first release.
9. **Passive harvesting of incoming queries (6.8).** Recommendation: keep, as decided; drop it if the
   owner sees it differently.
10. **Coverage thresholds** (90 / 80). Recommendation: start there and raise.

## 21. Sources

Specifications:

* [BEP 3](https://www.bittorrent.org/beps/bep_0003.html), [BEP 5](https://www.bittorrent.org/beps/bep_0005.html),
  [BEP 9](https://www.bittorrent.org/beps/bep_0009.html), [BEP 10](https://www.bittorrent.org/beps/bep_0010.html),
  [BEP 33](https://www.bittorrent.org/beps/bep_0033.html), [BEP 42](https://www.bittorrent.org/beps/bep_0042.html),
  [BEP 43](https://www.bittorrent.org/beps/bep_0043.html), [BEP 47](https://www.bittorrent.org/beps/bep_0047.html),
  [BEP 51](https://www.bittorrent.org/beps/bep_0051.html), [BEP 52](https://www.bittorrent.org/beps/bep_0052.html)
* [RFC 1928, SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928) (read 2026-12-25)
* [Tor's extensions to the SOCKS protocol](https://spec.torproject.org/socks-extensions) (UDP ASSOCIATE not supported)

Papers (figures checked in the saved text):

* [Metadata-Based Detection of Child Sexual Abuse Material, arXiv 2010.02387](https://arxiv.org/abs/2010.02387)
* [MagnetDB, arXiv 2501.09275](https://arxiv.org/abs/2501.09275)
* [TorrentGuard, arXiv 1105.3671](https://arxiv.org/abs/1105.3671)

Projects (their own published numbers; pages read 2026-12-25):

* [bitmagnet](https://bitmagnet.io/)
* [wbpxre150/dht_crawler](https://github.com/wbpxre150/dht_crawler)
* [0xddy/dht-crawler](https://github.com/0xddy/dht-crawler)
* [poonasor/dhtcrawler3](https://github.com/poonasor/dhtcrawler3)
* [nine9123/rusty-magnet](https://github.com/nine9123/rusty-magnet)
* [amiriteorg/qntm-core](https://github.com/amiriteorg/qntm-core)

Other:

* [MalwareBazaar export page](https://bazaar.abuse.ch/export/) (read 2026-12-25: auth key required, no licence stated on the page)
* [socket2 pull request 573, binding by interface index](https://github.com/rust-lang/socket2/pull/573)
* [redb](https://github.com/cberner/redb), [Tantivy](https://github.com/quickwit-oss/tantivy)
* [Mote](https://github.com/JaminB/mote): `CLAUDE.md`, `bridge/API.md`, `bridge/Cargo.toml`, `.github/workflows/ci.yml`, `.github/workflows/bridge-release.yml`
