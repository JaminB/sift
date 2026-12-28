# Sift: project specification (draft 4, 2026-12-25)

Status: a specification; the code has only been started. Licence: MIT, Copyright (c) 2026 Jamin Becker, the same as
[Mote](https://github.com/JaminB/mote), whose bridge this project takes its working rules from.

Evidence labels used throughout: **[SPEC]** read in a BEP or RFC. **[SELF]** a number a project's author
measured and published, not independently checked. **[PAPER]** in a paper's text. **[HYP]** a hypothesis of
this spec, not verified, with the experiment that decides it. **[EST]** an estimate by arithmetic from stated
inputs. **[UNK]** not known.

Draft 4: a built-in WireGuard client (6.4), two processes (3), speed measured as coverage (8.5), a rewritten
malware section (5), and the benchmark any comparison must come from (8.10). No document of this project
calls Sift the fastest, safest or most powerful of anything unless 8.10 was run and says so.

## 1. Summary

Sift is a small Rust daemon a person runs on their own machine. It learns info-hashes from the public
BitTorrent DHT with BEP 51, fetches each torrent's info dict from peers with BEP 9, verifies it, filters it,
stores what passes in an embedded database, answers searches on a loopback HTTP API, and draws the shape of the
network from what it hears. It never downloads or uploads torrent content.

Priorities, in order. Where two conflict, the earlier wins.

1. **Content filtering.** Child sexual abuse material (CSAM) is refused always: no switch, decided in memory
   after the info dict is verified and before anything is stored, indexed or logged, over the name and every
   file path. Adult content is always dropped at ingest. A missing or damaged rule set stops the crawler
   and the search (fail closed). Metadata filtering misses things; section 4.8 shows the arithmetic.
2. **Anonymity.** Sift cannot be invisible: UDP and TCP to strangers show an address. It emits the minimum
   (section 6.2 lists every packet kind), answers nothing, announces nothing, and sends only through an
   egress the owner chose. Until one is chosen it sends no packet at all.
3. **Speed.** The measure is coverage: the share of the torrents the DHT can show that Sift has resolved after
   a day, how long one takes from first sighting to searchable, and packets sent per torrent (8.5). Torrents
   per second is reported and is not the goal: it rewards duplicates and easy finds.

4. **Showing the network's shape.** The interface draws what the crawl already hears (section 10, and
   [DESIGN.md](DESIGN.md)). No packet is ever sent for a picture, and no picture links an address to a torrent.

Main decisions:

| Area | Decision |
| --- | --- |
| Protocol code | Sift's own minimal KRPC, BEP 10 and BEP 9 client. No BitTorrent library: a full client announces, answers and exchanges peers, and Sift must be able to prove it does not |
| DHT role | One node, one socket, read-only (BEP 43), a random node id per run, never rotated within a run |
| Egress | `wireguard` (Sift is its own tunnel client and opens one UDP socket, to the tunnel's endpoint), `socks5` or `direct`, chosen explicitly; `interface` comes later; unset means no network; loss of the egress stops all sending |
| Processes | two: one holds the sockets and cannot write a file, one holds the files and cannot open a connection (3) |
| Address family | IPv4 only in v1; no IPv6 socket is opened |
| Filter | Rule set compiled to keyed hashes, signed, built in plus updates; refusal remembered only in a keyed probabilistic set shared by every refusal reason |
| Malware | Signals from metadata, exact file identity and local hash sets; known-bad matches hidden by default; anything that can run code is labelled, and shortcuts apart from it; words never say "safe" |
| Trackers | none: never asked, never asked for; a magnet carries the hash and the name only |
| Store | redb as the store of record, Tantivy for search, file lists packed with deflate; chosen by a benchmark against SQLite + FTS5 (8.6) |
| API | `/v1`, loopback, bearer token, `Host` and `Origin` checks, found through an owner-only file, no broadcast |
| Interface | Served by the daemon on loopback; plain ES modules with no build step; the look is DESIGN.md's |
| Releases | Mote's pipeline: per-target builds, Ed25519-signed manifest, `release` environment, SHA256SUMS |

The owner's decisions so far, and what is still open, are in section 21.

## 2. Goals, non-goals, and relation to Mote

Goals: index public torrent metadata for local search; refuse what must be refused; reveal as little as the
protocols allow; be fast within stated budgets; show the shape of the network truthfully; stay small (one binary, no server
database).

Non-goals:

* Downloading, verifying or serving torrent content, and seeding or announcing anything.
* A public search site, a multi-user service, or any listener beyond loopback.
* A review queue, a moderation UI, or any view of refused items.
* Building, training or collecting data for a CSAM classifier.
* Hiding that it is a crawler by imitating another client.
* Measuring the network for its own sake: a plate that would need extra packets is not built.
* Trackers in any form: Sift asks no tracker anything, asks no peer or node for tracker lists, and stores none.
  Nor does it scrape torrent sites.
* Being a VPN or shipping one: the `wireguard` egress is a client for a tunnel the owner already has.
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

One binary, two processes. `sift run` starts the **keeper** and the keeper starts the **crawler**, with one
pipe between them.

```
crawler:  discover (UDP) -> dedupe -> peer-find (UDP) -> rank -> fetch (TCP) -> parse + filter + derive
             | pipe: accepted records, keyed refusal marks, counters                         ^ rule set, node cache
keeper:   writer -> store + index -> families and campaigns        api (loopback HTTP) reads store + index
```

| | Crawler | Keeper |
| --- | --- | --- |
| Holds | every socket to the network; hostile bytes; the rule set in memory | every file; the loopback listener; the keys |
| Cannot | create, write or rename a file | connect anywhere, or send a datagram. On Linux it keeps one socket to its own kernel, to read cards and routes (6.4). Root, or an account with rights over the network, could change them through such a socket, so it is opened by a thread that has given up all its rights: the kernel then refuses every change, whoever writes |
| Gets from the other side | at start: rule set, node cache, budgets, tunnel config, the owner's words for `direct` or the proxy with its login (6.4), `egress.forbid`, `install.key`, and copies of the stored-hash filter and the do-not-fetch set; then, in `direct` mode, each second whether packets may leave (6.4) | accepted records; `HMAC(install_key, hash)` of each refusal, computed by the crawler with a key it holds in memory; counters and events as enums |

Why: rule 4 of 4.1 (a refused torrent leaves nothing on disk) and the log rule of section 11 become facts about
which process can do what. The pipe's message types have no field that can hold a refused name, path or hash,
and the keeper writes the log from enum values, so no string from the network reaches it.

**Files by HTTPS** (rows 8 and 9 of 6.2) are fetched by the crawler and verified by the keeper. The keeper asks for one of
a closed list, always or "if newer than this day", and names no address: where the file is, is written in the crawler. The
file comes back in pieces of at most 1 MiB, then a code that says how it ended. This is the one message that can hold any
bytes at all, so the keeper takes it only while a file is asked for and only up to that file's longest length; anything
else ends the crawler. What it has then is of a type that only the check of the signature opens, and a scan holds that. One file is asked for at a
time. The list has the rule set; the files of an update come with #65.

The pipe is the crawler's standard input and output. A message is a length, a kind and a body, and each kind has its
own longest body, checked before any of it is taken in; a record is at most 16 MiB. No torrent
within the default size limit for info dicts makes a longer one. Under a higher limit one can, since text that is no
UTF-8 grows when it is cleaned, up to three times: it is refused whole before it is queued, and marked like any other.
The keeper believes nothing it
reads there: a message that makes no sense ends the crawler, events are let through at 6 a minute and 200 a day and the rest
counted (more would wash the log away), and what is queued between the pipe and the writer of the store has an end (8.2), so a crawler that floods only waits. The two sets
arrive as copies in the start message, which says of each part whether it is there: an empty do-not-fetch set is not a
missing one (4.9). The crawler opens no file, and it gets none of the keeper's environment (on Windows
only `SystemRoot`, which its sockets need) and does not start in its directory.

A record is held to everything a real one keeps to: the limits of 13, checked before memory is taken; text that is
already clean; paths, sums, piece numbers and the number of padding files that go together; nothing left over. What
follows from the names and lengths (7) is not sent: the keeper works it out itself, so a crawler that was taken over
cannot lie about it. File identities are sent, since the keeper never sees the piece hashes; it checks that the files
can have them, not that they are true (5.1). It can lie about the rest, and send a record that no filter has read: that
only a filtered torrent becomes a record is certain in the crawler alone.

**So the keeper filters each record once more before it stores it** (#37), with the rules the crawler has. Without that,
rule 2 of 4.1 would hold only as long as nobody takes over the crawler, the process that reads what strangers send. It is
done in the thread that writes the store, right before the store, and not in the one that reads the pipe, so refusals, events
and the last message do not wait for it while the queue between the two has room (8.2). A crawler that was taken over can fill that
queue with slow records, and then its messages wait.
* **What it reads** is every string of the record, each in every way of rule 3 in 4.1. All text that is kept is in the
  record, already cleaned (7), so it takes no more steps than the first time. What an honest crawler lets through is seldom
  refused here: cleaning puts U+FFFD where a `/` was, and a word can begin behind that. With an invented rule for a word that has to stand alone, `x/ok\ka` passes as
  received and is refused as kept, which is what would be shown.
* **What it cannot see** is what cleaning takes out and the record does not hold: marks for the direction of text, so what stood
  turned around on a screen; the names of padding files; and a second spelling of a name (`name.utf-8` or `path.utf-8` beside
  another one). Only the crawler reads those. Of 30,000 made-up torrents full of such things and of pieces of refused words,
  the crawler refused 208 whose record passes [measured]. So a crawler that was taken over can have such a torrent stored,
  under the words that the record has.
* **What it refuses** is wiped and marked, and the log has no word of it. The marks count against what the crawler may add in an
  hour (4.4), since it chose the torrent. A record of a torrent that is not a hybrid has one of its two hashes only, so there is
  one mark. Under the other hash the torrent would be fetched, and refused, once more.
* **What it costs** is what F costs, a second time: over 203 pairs of torrents and rule sets the second took as long as the first
  (median). With invented rule sets made to be slow, a torrent of 1 file took 0.02 ms, of 10 files 0.3 to 0.4 ms, of 100 files 2 to 4
  ms and of 1,000 files 18 to 42 ms. A dict of 3.4 MiB took 0.9 to 2.1 s with 50,000 names as releases have them, and 3 to 4.5 s with
  names full of signs; the slowest kind found, timed once, took 5 to 9 s [measured, release build, one machine that had other work].
  That is no bound: the budget of 4.2 counts steps, not seconds. At 5
  torrents a second of 100 files that is about 2% of a core. A slow record holds up the writer and what waits behind it for its few
  seconds, and nothing is lost by it but time. When the end is said the writer first commits what was found so far, then filters
  what waits, and commits again (8.2). If the first cannot be done in the time there is, the rest is not filtered. Only one that it is reading at that moment comes before the first commit: when Windows shuts
  down, and ends the keeper after 5 s, that can cost what waited for the commit, which is met again.
* **What it does not do:** a crawler that was taken over can still send a made-up record whose text passes. And both
  processes use the same code, so an input that gets past the one filter by a mistake in it gets past the other.

**What was refused before the keeper does not store.** It drops a record if either of its hashes has a mark in the do-not-fetch set. The log has no word of it: a line would tell that a refused torrent was among these. Without the set or the key
it stores none. The writer looks right before each try to store, so a mark counts that came while the record waited in the
queue or for room on the disk. A mark that comes after the record is in the store takes nothing out: a crawler that was
taken over could empty the store that way.

With a record go two small numbers: how many different nodes sampled the hash (16 at most, and the keeper takes a larger number for 16) and how many peers were named for it. Of
torrents that are stored and were met again there is a message of its own: up to 1,024 hashes, each with how often it was a sample, added up
over a minute. No message has room for an address with a torrent. The keeper drops a hash that it does not know, without a word: the crawler asks
a filter that can be wrong. The node cache goes back in pieces, every 10 minutes and at the end, and the keeper keeps it only if it is
whole and sealed (6.5). It is the only message with addresses. The bootstrap list is part of the start message. **How many info dicts were fetched the crawler does not say:** beside the
number of torrents that were stored it would tell how many were refused, and whether Sift may show that is an open question.

Still to be added to the pipe: the files of an update (#65).

If either process ends, so does the other. A keeper that is gone, however it went, takes the crawler along at once on
Linux and Windows, where the system sees to it (below). On macOS it closes the pipe, and the crawler then has 5 s to
end by itself. A crawler that is gone ends the keeper after its last commit; one that was asked to stop has 10 s and
is then killed. The time the store takes for what the crawler hands over meanwhile does not count, up to 1,024
messages or 32 MiB: as much as its queue holds. When Windows closes the console, logs off or shuts down it ends the
keeper 5 s later, so there the crawler has 3 s, store included. A crawler that says it is done and stays for 2 s is
killed before the last commit, so that it holds no socket while the store writes; the one exception is below. Ctrl+C
is the keeper's to act on: the crawler leaves it alone. The crawler's standard error goes nowhere, since a panic
message can quote what a stranger sent, and a panic outside the filter (4.9) ends the process without the abort that
could leave a memory dump. Ctrl+Z halts both: on Linux, where the crawler does not hear the terminal, the keeper halts
it and lets it go on.

**A crash that Windows holds on to.** An abort (no memory left, a heap that was found broken) goes past everything a
process can ask for: the kernel halts all threads of the crawler and waits for its service for crash reports, which
starts `WerFault.exe` twice. That takes about 0.1 s, and as long as the disk stands still if it does (issue 118): 28.8
s was the longest in the whole sandbox. In a run without the error mode that the crawler sets itself, the sockets
closed after 21.6 s and the process was seen to be gone after 71.6 s; the measurement could not look in between.
Meanwhile the process is there and its sockets are open, but no thread runs, so it sends nothing; what the kernel
holds of a TCP connection it can still deliver, by reasoning and not tried. A keeper that waited for the process would
neither commit nor say anything. So it also looks whether the crawler is halted whole. If it is for 2 s, that is a
crash: the keeper reads what is left in the pipe for 2 s at most, ends the crawler, commits, and ends with the same
words as for any other crash. A panic, a wild pointer and a full stack are not held.

* The flag that says "halted" is one that Microsoft does not describe. If Windows does not know the question, the answer
  counts as no, and the keeper waits for as long as Windows holds the crawler.
* A debugger that halts the crawler for 2 s looks the same: the crawler is ended, and the owner reads "the crawler died".

**When ending it takes long.** On Windows the call that ends a process can itself block while the disk stands still:
18.5 s when it was timed, about 40 s by the length of whole runs, and once the sockets closed 38 s after a call that
had returned at once. All of these were processes that a debugger held. The commit waits 2 s at most for the crawler
to be gone (0.3 s when Windows shuts down), whatever it is ended for. After that Sift commits, says that it is over
and ends, while the old process can still be there with open sockets. Its threads are ended first, so it sends
nothing, by reasoning and not shown. A second Sift can be started in that time.

What the split does not do:

* Not everything is wiped (4.1, rule 4). Wiped are the frames both sides write, the parts of the start message, and a
  record that proves too long for the pipe. Not wiped are what each side has just read from the pipe, the `install.key` in
  use, a record that was sent, and copies on the stack. Out of reach are pages the system moves to its swap file, and a
  memory dump that a debugger or the system's administrator takes.

**The sandbox.** The crawler is treated as if a stranger already ran it. It keeps its two pipes, sockets, memory, threads, a
clock and random numbers. What the OS enforces is per system. The keeper says it in one line when the crawler has started, and
`sift status` will. All of it is in place before the crawler reads the start message, so before the first byte from
the network. None of it needs administrator rights, and none of it changes anything outside of the two processes.

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Open, make, change or list a file | refused twice: Landlock with no exception, and a filter that knows only the system calls the crawler needs | refused for this account's files, and writing to nearly everything: a restricted token at low integrity (exceptions below) | not enforced by the OS |
| Start a program or a process | refused | refused: a job of one process, and a policy | not enforced |
| The terminal | refused; a session of its own | refused: no console, and none to be had | not enforced |
| The keeper: its memory, handles, a signal | refused | refused | not enforced |
| Outlive the keeper | killed with it, as is one that is halted | the job ends with its last handle, which only the keeper has | not enforced; one that behaves ends after 5 s |
| Files the keeper was started with | closed | not handed on | not closed |
| Memory dump of a crash | none | asked not to report it. After an abort `WerFault.exe` is started all the same: no report and no dump was found on a machine as Windows sets it up; one set up to keep dumps was not tried | none |
| Sockets | IPv4, UDP and TCP, to any address; no listening, no broadcast, no joining of multicast groups, no sockets of the Unix kind | not limited | not limited |
| Memory that runs as code | refused | refused | not enforced |
| Windows, clipboard, input | none | refused in the kernel | not enforced |

* **`wireguard` mode, Linux:** once its one socket is open the crawler also gives up `socket`, `connect`, `bind` and any
  send that names an address, so that socket is the only way out. Tested, and to be called by whoever opens the tunnel in
  the crawler.
* **`socks5` mode, Linux:** it stays as wide as in `direct` mode. Each connection to a peer is a new one to the proxy, so
  the crawler needs `socket` and `connect` to the end, and a filter cannot see where a `connect` goes. What was looked at and
  left out: Landlock can hold TCP to the proxy's port from Linux 6.7 on [SPEC, not tried], but not to its address, and
  whoever took the crawler over would listen on that port; refusing further UDP sockets closes nothing while TCP is open. A
  third process that holds the proxy's address and hands over connected sockets would close it. That is not built. So here
  "nothing but the proxy" rests on Sift's code and its tests, and only `wireguard` is held by the system.
* **To whom, Linux:** a filter cannot see an address. In every other mode a crawler that was taken over can connect to a
  program that listens on this machine, Sift's own interface included, and send datagrams to a multicast address where
  the machine has a route for it.
* **The keeper, Linux:** when the crawler has started, the keeper gives up `socket`, `connect`, `bind`, `sendmsg`,
  `sendmmsg`, `sendto` with an address, and `io_uring`, and on x86-64 every call by the numbers of x32, a second
  way to make the same calls that a filter by number would miss. A listener it holds goes on accepting. So the order is fixed:
  every socket of the keeper is bound and listening before the crawler starts. On the other systems the keeper is not
  held, but the same order goes for them, and the split forbids it to connect there too: whatever Sift fetches,
  rules and updates included (6.7), goes through the crawler's way out.
* **A part that is missing.** Without Landlock (an old kernel, a container that refuses it) Sift starts and says so on
  the terminal and in the log: the filter refuses the same calls. Every other part is needed: when the system refuses one,
  or on Windows does not confirm the ones it can be asked about, there is no crawler and Sift ends with a word. A warning
  would be read once and left at that.
* **What the filter does not know fails** with `EPERM` and does not end the process, so that a missing call is found. The
  one exception is a call made the way programs for 32 bits make it: that ends the process.
  Memory use, processor time and holes in the kernel itself are not held.
* **Not held on Windows:** reading what every account may read, which is much of `C:\Windows` and often whole drives beside
  `C:`; reading and writing on a volume without permissions (FAT, exFAT), by reasoning and not tried;
  writing to what is itself marked as of low integrity and open to all users, since low integrity protects only what is
  above it, by reasoning and not tried; listening, and
  connecting to this machine; making named pipes and listing them. It cannot open another program's pipe that has the
  access Windows gives by itself; one that its program opened to all users it can read, by reasoning and not tried. An
  AppContainer would close more of the files, but it cuts off `127.0.0.1`, so that no test could show that its sockets
  work without a packet leaving the machine.
* **`bcrypt.dll`, Windows:** a program that needs it ends in this sandbox before its first line (`0xC0000142`), because of
  the groups the token is held to. So nothing in Sift may link it, and random numbers come from `ProcessPrng` in
  `bcryptprimitives.dll`, which starts there, as those of Rust's standard library do. For the tunnel this takes a copy of
  a dependency (17). A test runs a crawler in the sandbox that begins two handshakes, and another looks for the name of the
  library in that program and in Sift. If the system's generator fails, that is an error; there is no second source.
* **A keeper that something halts** without its notice (`SIGSTOP`, a debugger) keeps its pipe open, and the crawler goes on.
* There is no limit on the number of processes on Linux (`RLIMIT_NPROC`): it counts all that the account runs. The filter
  lets a thread be made and never a process.
* macOS: a sandbox profile is a candidate [UNK, never run] (issue 71). Until then status says "not enforced by the OS".

The cost is one more process. It is taken because what it protects are the first two goals. A third process
for parsing was rejected: Sift's own crates forbid `unsafe` (16.1), so it would add copying for little.

All network I/O goes through one `Transport` trait with these implementations: WireGuard tunnel, OS
socket (bound to an interface, or `direct`), SOCKS5, and an in-memory simulator for tests. No other module may open a socket; a source scan in
the tests pins that.

## 4. Content filtering

### 4.1 Rules that do not bend

1. The CSAM filter has no off switch: no flag, no config key, no build feature, no API. A test scans the
   source for any conditional around the call.
2. Order for every torrent: fetch, verify the hash (SHA-1, or SHA-256 truncated to 20 bytes for a v2 torrent), bounded parse, **filter**, then everything else. Unverified
   bytes are dropped and never filtered or kept. Nothing a filter did not read is stored: an info dict that
   exceeds a parse cap (section 13) is refused whole, never truncated and kept. This is done in the crawler, and the
   keeper filters the record again before it writes it (3).
3. The filter reads the name, `name.utf-8`, every component of every path in `files` and in a v2 `file tree`,
   and every other string kept from the info dict (`source`, `publisher`, and the like). It gets each in every way
   that Sift or a common client may show it: as received; as Sift keeps it (section 7); without `/` and `\`, which
   libtorrent takes out of a part, joining what stood around them; that one as a screen shows it when marks for the
   direction of text turn part of it around, worked out by the whole algorithm of Unicode; and that once more for a
   client that takes out U+200E, U+200F and U+202A to U+202E before and leaves the isolates, as libtorrent does.
   Not covered: Hebrew or Arabic written backwards under a left-to-right override (U+202D), which a screen shows the
   right way round, and a screen whose line runs from right to left.
4. A refused torrent leaves no name, path, info-hash, peer address or reason on disk or in the log. Its buffers
   are zeroed before release. What is kept is in 4.4.
5. No review queue, no quarantine, no "show filtered" option, no export of refusals.
6. The filter also runs at search (4.6) and over the whole store whenever the rule set changes (4.5).

### 4.2 What the filter is

A deterministic rule engine, not a learned model. Stages:

1. **Normalise.** Undo percent escapes and numeric character references, decode, compatibility decomposition, case
   fold, drop accents, map Unicode confusables to a skeleton, drop zero-width and bidirectional characters,
   collapse separators, control characters among them. (dhtcrawler3's PR describes the same normalisation steps
   [SELF].) Vowel signs stay where a script spells with them. The skeleton of an ASCII letter is that letter: Unicode's
   own table takes `m` apart into `rn`.
   * Each reading gives tokens and a separator-free run. In scripts written without spaces every letter, with its
     vowel signs, is a token, so a word there is a sequence of adjacent tokens.
   * **Several readings.** A digit may be a number or a disguised letter. So a name has a plain reading, where digits
     are digits and signs separate words, and others only when they differ from it. In those, digits are letters
     inside a word, everywhere but in a number at its start, in every word that holds a letter, or everywhere; signs
     separate or are letters, but circles may separate where other signs are letters; `1` is an `i` or an `l`; and a
     capital that looks like another letter than its small form is either. A rule matches when any reading does. A
     rule's own text is always brought into the plain reading. Release names with numbers mostly have 4 to 9 readings.
     The most is 49, for a name that has all of that at once, and 124 when it also has escapes and is not UTF-8.
   * **Escapes** (`%7A`, `&#122;`) are undone, and a name that had any is also read as it was written.
   * **Words pulled apart.** The engine also looks up as one token every two adjacent tokens, and every piece of a
     stretch of one-character tokens up to the length of the longest token rule. A word in three pieces or more
     that are not single letters is found only by a window over the run. A rule can say that it does not match two
     tokens that were joined. Counted on the words of five books in the public domain: of 608,218 pairs of neighbours
     2,591 make another word of the same books, and nearly all of those words consist, like `into`, of two common ones.
     With the 11% of the words that do so marked, 43 are left. So the rule compiler (4.3) splits each
     term in two in every place, once it is expanded, marks it when both halves are in an ordinary word list, and says which
     entries it marked. A marked term that is written apart is then missed.
     The mark is only for single words. The windows of an entry with a wildcard are never looked up in joined tokens, only
     within one, so such a term is missed when it is written apart, unless it is a window over the run; and a word of a
     sequence that is itself pulled apart is missed too. The compiler names the entries with a wildcard and
     does no more: a window over the run would find them, but also inside other words, which is another rule.
   * **Names that are not UTF-8** are read with their bad bytes as separators, and again as Windows-1252 and as
     Windows-1251. Any other encoding (GBK, Big5, Shift-JIS, EUC-KR) is not read, so its words are lost. What
     cannot be read must not pass as if it had been, so **a torrent with a name that is not UTF-8 is refused**, also
     when a readable `name.utf-8` or `path.utf-8` stands beside it: a program that does not know that key shows the other
     one. The key `encoding`, by which some programs say what the names are in, does not help. It lies in the torrent file
     outside the info dict, so a peer never sends it, and the hash does not cover it. **What this costs:** torrents made
     by older programs on a system with another encoding are refused, mostly Chinese, Japanese, Korean and Russian ones,
     and those with a UTF-8 form beside the old one too. How many that is, is [UNK]. The engine counts them, as one number
     for the whole run that belongs to no torrent (4.4), so that the first live run shows whether the rule has to be
     looked at again.
   * **One table.** Every fact about characters comes from one table in the source, generated by
     `scripts/normaliser_table.py` from the files of one Unicode version (18.0.0). The crawler, the search and the
     rule compiler use the same code; its version goes up with every change of any result, and is part of the
     rule-set file.
   * **Costs.** Many Cyrillic and Greek letters become ASCII letters, so a word of another script can fall together with
     a different one in Latin letters. A plain number can read as a word (`8411` as `ball`), and two words as the one
     they make together (`car pet` as `carpet`). Not undone: `rn` for `m`; look-alikes Unicode does not list (`+` for
     `t`, `Я` for `r`); letters turned upside down, reversed, doubled, left out or masked (`qu*kkel`); `6` for `b` and
     `9` for `q`; a capital `I` for `l` at the start of a word or among capitals; both looks of `1` in one word or in
     neighbouring words of a sequence; an inner digit of a rule, when the name also disguises another inner letter
     (`quok5vel` as `qu0k5vel`), since a name is read with all its inner digits as letters or with none; letters used as digits; hiragana for katakana; traditional for simplified
     Chinese. A number glued to a word (`quokkel20`) takes a window.
2. **Match.** Rules are of five kinds: a token; a sequence of up to 8 adjacent tokens; a combination (a token, a
   sequence, a window or a chain of one class together with one of another class anywhere in the same torrent: in scripts
   written without spaces every word is a sequence); a window (a fixed-length piece
   of a token at its start, at its end, or anywhere, or a piece of the run form anywhere); and a chain (up to four
   windows in order within one token, with anything between them). Rule classes and their contents are not
   described further in this document or anywhere in the public repository.
   * **Not there**, since no source pattern has needed it: a chain over several tokens, a window of the run that must
     lie at its start or end, a wildcard in a word of a sequence (`foo* bar`), and a window of fewer than 3 characters
     or of more than one word. The rule compiler refuses an entry that needs one of these, and says why. It never
     leaves one out or makes it weaker.
   * **Paths.** A word can be cut in two by the `/` of a path. So the filter is told how deep each part stands, and
     reads it behind the end of the part before it, and the first one behind the torrent's name, which is the directory
     it lies in: `quok/kel` is `quokkel`. It does so in each of the ways of 4.1. A torrent of one file has no directory, so
     its name is read once and not behind itself. It is read behind itself with a second name that differs
     (`name.utf-8`), since a program may take one for the directory and the other for the file, and with an empty
     directory beside the file, whose name is read as well.
   * **A work budget.** What a torrent costs is counted in steps, not in time, so every machine decides alike. One
     that takes more than 2,000 million is refused whole. On a fast desktop of 2023, used by other builds at the same
     time, a step took 0.3 to 0.8 ns in the quieter hours and up to 1.2 in the busiest. So the worst of these torrents take 1.3 to
     1.5 s there by that, and up to 2.4 s when the machine is busy (60 kinds of names, four rule sets, the time for one
     name times the names that the budget or 4 MiB allows). Timed whole, with a busy machine and at low priority, a dict of names full of
     signs took 3 to 4.5 s and the slowest kind found 5 to 9 s (3). None of these is a bound in time: a step has none. The largest
     ordinary torrents, whose names fill an info dict of 4 MiB, take 130 to 1,700 million with sets that the limits of
     4.3 allow and that are made of the pieces of just their names, so that each piece costs what it can: a test counts 14
     such kinds of names against six such sets, and the next kind at three lengths. The most are names of made-up words of
     which hardly one comes twice, and names with escapes, signs, numbers and letters with two looks all at once. *One
     kind goes over:* names of about 40 random hex digits or more, each read as digits and as letters. With a set that
     names nothing in them, all for which there is room fit. With one made of just their pieces, a torrent is refused
     from about 51,000 files with 40 digits (SHA-1), 23,000 with 64 (SHA-256) and 7,000 with 128 (SHA-512), the worst
     found. With the size limit raised to 16 MiB (13), one of 100,000 files with names as long as releases have can go
     over.
   * **Outside the budget** is what works out the ways of 4.1, before the filter reads a string. It grows with the length
     of the names alone: at most 0.7 s for 4 MiB of names full of marks for the direction of text (measured), and 0.003 s
     for 4 MiB of plain ones.
3. **Decide.** Any match refuses the torrent. There is no score and no threshold to tune. The answer is yes or no:
   which rule it was, where, and whether it was a rule at all or the budget is said nowhere. How long the answer
   takes does depend on the names, and need not be hidden: only this machine could measure it, and it has the names and
   the rule set. A peer sees neither the answer nor when it was given.
4. **Optional refuse-list.** A file of info-hashes supplied by an operator who has lawful access to such a
   list from a vetted organisation. Sift does not ship, fetch or generate one. The file is read into the keyed
   set of 4.4 and may then be deleted.

No model is trained and no training data is assembled: the data that would be needed is held by vetted
organisations (the paper's set came from Project VIC [PAPER]) and is not something this project may collect.

### 4.3 Shipping rules without publishing a search guide

A readable term list in a public repository is a guide for the people it is meant to stop. Decision:

* The readable source of the rule set is never in the public repository, in an issue, in a test, or in this
  spec. It lives in a private repository with the owner as the only signer.
* What ships is a compiled set: each distinct text of the rules is a SHA-256 hash of the set's key and the normalised
  text, truncated to 64 bits, with what follows from it. The engine hashes the candidate tokens, sequences and windows
  of each torrent and looks them up. The key is a salt: it makes tables that were made for one set useless for the
  next. A plain hash is enough for that, and SHA-256 is there anyway: in the whole engine BLAKE3 was no faster.
* **This is obfuscation, not secrecy.** The key is in the file, so whoever has it can try texts against it. What that
  gives away:
  * Every text of up to 8 letters and digits can be read out by trying all of them, without a word list: 2.8 million
    million tries, some hours on one thread [EST from the times below]. Longer ones fall to a list of words, and phrases
    to its combinations. So most single words of the rules can be recovered by anyone who sets out to.
  * Without a single guess the file shows how many texts, windows, chains and pairs of classes there are; how long the
    longest text is, how many words sequences have and which lengths windows have; for each rule its class and whether it
    refuses alone; and for a chain how many windows it has, which chains share one and where they must lie.
  * It does not show the length of a single text, which rules are always on and which are for adult content, or which
    terms are marked as made of two ordinary words (4.2), until the text itself is guessed.

  So the hashes stop casual reading and the indexing of the list by search engines. They do not stop a determined
  person, who needs no list from Sift anyway.
* **One bitmap for the whole set** says of most candidates that no rule can name them, so they need not be hashed with
  SHA-256. It is a quick keyed hash of all texts mixed into one row of bits, and nothing is there for a single text, not
  even its length. It does help who guesses: a guess is first tried on the bitmap. With the code of Sift that took 9 ns
  for a text of 8 letters and a SHA-256 hash 80 ns (measured), so guessing is about 10 times as fast as against the hashes
  alone, and up to 100 times with code written for it [EST], since about one other text in 100 gets past the bitmap. That
  is a constant factor on something that hides terms only from a casual reader anyway.
* **The file** (`crates/sift-filter/src/rules.rs` has the layout) is checked whole before any of it is used: its format,
  its digest, the version of the normaliser it was made for, the oldest Sift that may use it, and then every number in
  it. Anything else refuses it, and so does a file without a rule. The digest finds damage only; who made the file is
  for the signature. It does not say which rules are always on and which are for adult content, since the engine treats
  both alike.
* **Every length of window costs every name**, so the lengths of a set may count to 48 at most: one of windows at the
  start or the end of a token counts once, one of windows anywhere in it or in the run three times.
* **What a name can hold without being refused is limited too**, since names full of it would cost up to the budget. At
  most 4,096 different windows may be such that finding one says nothing yet: all but those that refuse alone wherever they
  lie in a token, or in the run. And at most 1,024 different beginnings of chains, which are rows of windows that another
  one must follow. The engine asks which chains go on with what a token has and does not try each, so it does not matter
  how many begin alike. Both limits hold for the whole set, in the compiler and when a file is read. *What can still be
  written:* `*zorb*(vel|vek|vem|ven)###*` has one beginning and 4,001 windows, and 28 entries that differ only in the
  first word, all of one length, fit together; two such entries with different ends do not. `*###*vel*` takes 1,000 of
  the 1,024 beginnings and `*vel*###*` one. Entries without `*`, and those of the kind `*zorb*`, count for neither.
* **Sources.** The private repository holds 18 always-on patterns taken from bitmagnet (MIT) and an adult
  class taken from bitmagnet and from LDNOOBW (CC BY 4.0). Every build that ships a rule set, and the docs,
  carry both notices (`sift licenses` prints them; `NOTICE` is in each release). Those entries are public in
  their own repositories, so hashing them hides nothing: it keeps one file format and keeps a readable list
  out of this repository.
* **Wildcards.** bitmagnet's entries use a small syntax, read from its parser (`internal/keywords/parser.go`):
  `(`, `)` and `|` group and separate alternatives; `?` makes the character or group before it optional; `+` allows
  the character before it once or more; `#` is one digit; `*` is any number of letters and digits, also none, and never
  crosses a separator; a space is one separator; `\` takes the next character as it is. An entry matches whole words. A
  group in a group and `?` behind `*` are errors there too; an empty alternative is one unless it is the last, which is
  passed over there and refused here.
  There is no wildcard for exactly one character of any kind. A keyed hash can only match fixed text, so the rule
  compiler translates each entry: groups, alternatives, optional parts and digits are expanded into every
  alternative; `*` at an edge becomes a window over the fixed text beside it, and one in the middle a chain of the
  windows on each side, both within one token.
* **The rule compiler** is `crates/sift-filter/src/compile.rs`, a pure function, and around it the program `sift-rules`,
  which is no part of a release: the owner builds it from this repository. `sift` holds no way to make a rule set or to
  read readable rules, and a source scan keeps it so. `cargo build` at the root builds `sift-rules` too, so a release builds
  `-p sift` and packs nothing else.
  * *Input:* lines of `id`, `source`, `kind` and `pattern` with one tab between them, in UTF-8, with LF or CRLF and with or
    without a byte order mark. The kinds are `word` (one word), `phrase` (two or more with one space between them) and
    `glob` (the syntax above). There are no comments and no empty lines: what is passed over is a rule somebody believes in.
    No two ids are alike.
  * *Classes:* each entry refuses alone. The input does not say which entries are always on and which are for adult
    content, since the compiled set could not say it either and the engine treats both alike. No kind makes a combination
    (4.2) yet.
  * *Patterns are read like names.* Each alternative, once expanded, is brought into the plain reading of 4.2 and no other: a
    digit in it is a digit. Capitals, accents and most look-alikes are the letters they are in names, and the entries of
    which nothing but ASCII is left though they were written with other letters are named. A letter with two looks (4.2:
    Greek capitals such as the one drawn as `N`, and a few more) is refused: names use it for either, and the
    pattern does not say which was meant. What the plain reading would drop is refused as well, since the rule would become a
    wider one: a sign that can stand for a letter (`$` for `s`), any separator but the space, also inside one character (`⒈`
    is `1.`), and a mark without its letter, also beside a `*`.
  * *Exactly or not at all.* An entry that cannot be said fails the whole build and is never left out: `+`; fewer than 3
    characters in a piece of fixed text beside a `*`, counted as a reader sees them, so a Hangul syllable is one and a vowel
    sign none; more than 4,096 alternatives, or 240,000 in all entries together, the same ones counted each time; more
    than four windows; a `*` in an alternative of several words; an alternative without text; two spaces side by side or one
    at an edge; and whatever the grammar does not know. A text without `*` may be shorter than 3 characters: it is matched
    whole, so it is exact, and the compiler names the entries that have a text of such words only, since many names hold it
    by accident; so it does with a text of digits only (`###`).
  * *What it says:* every fault at once, each by file, line, id and reason, never by text. When a limit on the whole set is
    passed it names up to five entries, those that took the most of it. A list of ordinary words that has something in it
    and no word is a fault; an empty one is not, and is said. An id is printed, so it must not say the term. After a build: the ids of the marked entries (4.2), of those with a wildcard, which are missed when
    written apart, and of those named above.
  * *Evidence:* the tests hold compiled entries against a reference that tries everything on the pattern as written and
    shares nothing with the compiler but the normaliser. A long run compared 1.6 million names with 133,000 generated
    patterns and found no difference (#31).
  * *Not the same as in bitmagnet*, by the rules of 4.2: a word also matches when two neighbours make it; a space stands for
    any run of separators; and in scripts written without spaces a word ends at each letter, so that `*` spans none there.
* A window is short, so its hash falls to trying every string of that length (36^5 is about 60 million [EST]).
  Windows and chains are the weakest part of the obfuscation and are used only where a source pattern needs them.
* Tests use synthetic rule sets built in the test from invented tokens. CI never sees the real set's source.
* The compiled set is signed with a rules key separate from the release key (16.3), carries a version and a
  minimum-binary version, and a baseline is compiled into the binary.
* **The signature** is Ed25519, 64 bytes behind the compiled set, over exactly the bytes before it. It is checked before
  anything in the file is read, its version included. The public keys are in `rules-keys.txt`, which is built in: 64 hex
  digits a line, and one of them must fit. A point of small order is no key: anybody could sign for it. While that file
  has no key, no rule set counts (4.9). The baseline is signed and checked in the same way. Tests make their keys when
  they run; the code that lets one count does not compile in a release build.

### 4.4 What is remembered about a refusal

The problem: a refused hash must not be fetched again, but a stored list of hashes refused for this reason
would be a directory of the material.

Decision: one **do-not-fetch set** for every reason a torrent is not stored (always-on filter, adult filter,
over a cap once fetched and verified, malformed, operator refuse-list, user report). It is a Bloom filter over
`HMAC-SHA256(install_key, info-hash)`, where `install_key` is 32 bytes from the OS RNG in an owner-only file.

* **Both hashes are marked**, the SHA-1 of the info dict and its SHA-256 truncated to 20 bytes, whatever kind of
  torrent it is and whatever it was refused for. A hybrid is found under either, and would otherwise come back under the
  other one; a dict that could not be parsed does not say whether it is a hybrid.
* It cannot be listed, and no entry records a reason. Someone holding the file, the key and a candidate hash
  can learn only "this install declined that hash for some reason", and roughly when: which generation, and for the
  latest marks, up to 65,536, their order. So whoever has both files can test a whole list of hashes against them.
  Without the key a list of hashes is no help, but the file still shows when each generation began, how many marks are
  in each, how many came since it was last written anew, and so roughly how many torrents were refused. The key and the
  set lie in one folder; the key guards a copy of the set alone.
* Sized at 16 bits per entry, in filters that double: 1 million entries, then 2, then 4. That is 7.3 million in a
  generation and 14 MiB, about a fifth of what 5 torrents a second come to in 90 days. A full filter is wrong for
  0.05% of other hashes, so a full generation for about 0.14% and four of them for about 0.5% [EST]: that share of
  acceptable torrents is skipped until the generation drops out. The whole set is at most 56 MiB, in each process.
* **What the crawler may add.** The keeper takes at most as many new marks an hour as the budget brings torrents at the
  targets of 8.5, all of them refused (18,000 at the defaults), and none once the generation is full. The log says so,
  once an hour. What the keeper's filter refuses of the crawler's records (3) counts as the crawler's. Marks of the keeper's
  own (report, refuse-list, new rules) are always taken; the log says when they go past what the generation was made for.
* **What this does not stop.** The keeper cannot check a refusal, since a mark says nothing about its torrent. So a
  crawler that was taken over can bar torrents it chooses, at 18,000 an hour up to 7.3 million in a generation, which takes
  17 days. The 0.5% above are the good torrents barred by accident, not a bound on this. The log says once a day when a
  day brings more than 216,000 new marks, half of what the budget could fetch. The set is made for a fifth. A crawler
  that stays below the line needs 34 days and is noticed only when the generation is full. To undo it, stop Sift and
  delete `deny.bin`; everything refused is then fetched, and refused, once more.
* **A mark that is not taken** because the generation is full goes to the crawler's retry filter (below) for 7 days, so
  that torrent is fetched, and refused, about once a week and not at every sighting. A mark over the hourly limit is still
  in the crawler's own copy until its next start.
* Generations: a new filter every 90 days, the oldest of four dropped, so a rule that was too broad stops
  costing anything within a year. A refused torrent met again after that is fetched, and refused, once more. This is
  so for every reason: marks that stayed longer for one reason would give that reason away.
* **A wrong clock.** A time of day counts only after it went on evenly for an hour of running time; a jump of more than a
  minute in either direction starts that hour again. So a machine without a battery, whose clock is wrong at each start
  and corrected soon after, ends no generation by it. A wrong time that stays for over an hour ends one each time it
  happens, and one from before 2026 none. **A Sift that never runs for an hour at a time never ages its marks.** Then the
  set can fill and stay full: at the full rate after 17 days of running time in all. Over two years at that rate it would
  keep 7.3 of 315 million marks. All later refusals go to the retry filter only, which each start empties, so those torrents
  are fetched, and refused, again in every run; and no good torrent that is barred by mistake is ever let go.
* **The file.** Whole filters under a keyed seal, a count, then room for 65,536 new marks, each shortened to 16 bytes with
  a keyed check. New marks go into the next free places together, every 10 seconds and at the end of a run; when the room
  is full the file is written anew (11). Its length never changes in between, so a shorter file is damaged. A crash loses
  the marks of the last 10 seconds and of the time that the write itself takes, and those torrents are fetched, and
  refused, once more. Damage in the last 256 marks
  looks like such a crash, and those marks are dropped. The count says how many marks were safe before the last write, so
  marks that are gone from the end are noticed, but not those of the last write itself. In both cases, and when the file is missing beside its key, Sift starts and
  the log says so. An older copy put back while Sift was not running is not noticed.
* **A list that cannot be saved.** Another program may hold the file for a moment, as a backup does. Marks then wait in
  memory, in the set itself, so they take no more of it, and a new try comes every 5 seconds. After 60 seconds of running
  time without a success the crawler is stopped and Sift ends with the error. The log has the first failure and the
  recovery. The commit at the end is tried for 10 seconds, or for one when the system is shutting down;
  what the writer refuses after it (3) is saved behind the store, and tried for as long again,
  or once only when the marks or the store could not be saved before.
* **What it costs the disk.** At most 8,640 syncs a day of a few pages each. The file is written anew every 65,536
  marks: at 5 a second, every torrent refused, 6.6 times a day, which is 0.4 GB for a full set of 56 MiB [EST]. At one in
  five it is a fifth of that.
* **The crawler's view** is a copy in memory, built from the pieces that come through the pipe. The crawler adds its own
  refusals to it at once; a mark only the keeper knows of (report, refuse-list, new rules) is sent to it. The file is not
  mapped into memory: that needs `unsafe`, and a file cut short by another program would end the process.
* **Unreachable hashes are not in this set.** Most fetches fail because no peer answers (8.1), so they would
  fill it and keep good torrents out for months. They go to a separate in-memory retry filter: no attempt
  for 24 hours after 2 failed rounds, then 7 days after each one that follows. It is never written to disk. It forgets a
  torrent 14 days after its last failed round. It is a table of fixed size (16 MiB, 4.2 million torrents) in which each
  torrent has two rows to go to; a full one takes a torrent for another about once in 4,096 times. That mostly only delays it: by a day or a
  week, and for longer while the other one keeps failing. A restart empties the table.
  **Its limit is 4 million such torrents within two weeks.** Up to there a model gives about the failed rounds that the
  waits allow, 6.8 a second at 4 million; the code itself gave 8.4 when it was measured, where the waits allow 6.6. Beyond it, the shortest waits are let go first, so most newcomers are forgotten
  before their second round and tried at every sighting: at 5 million the model gives 50 to 170 rounds a second instead of
  8 [EST]. The budget still holds, but is spent on dead torrents. M1 measures how many there are (18).
* **A size over the limit that a peer only claims** is no refusal: any peer could bar any torrent that way. It ends
  the connection and counts as a failed round, so a torrent that really is too large goes to the retry filter too and
  is not tried without end.
* Counters are kept as numbers only (shown in `/v1/stats`): they name nothing. The content filter has one, whichever of
  its rules it was, and beside it only how many torrents had a name that is not UTF-8 (4.2).
* Candidate hashes not yet fetched live in memory only. Sift keeps no on-disk backlog of unknown hashes.

### 4.5 Rule updates, re-scan and purge

When a newer signed rule set arrives: the crawler pauses; every stored torrent is read and filtered with the
new set; matches are deleted from the store and the index and added to the do-not-fetch set; only then does
the new set take effect for search and the crawler resume. A re-scan cut off by a crash starts again at the
next start, and search stays closed (`503`) until it completes.

Deletion is honest about its limits. After the commit no read finds the torrent any more, but **its name, its files and
its hash are still in the bytes of `store.redb`**, in pages that are free, until redb happens to use them again; nothing says
when. A test shows that they are there. Tantivy drops deleted documents at a merge. A purge therefore forces a merge of the
affected index segments, and `sift compact` writes the store into a new file, which holds only what is stored (tested over
all its bytes), and takes the old one away. In the index (8.6) the torrent is found no more from its next commit on. That is 30 s later at most when the index is up to date. While it
catches up it is later: a new index with many torrents is made first (8.6), and only then hears what was deleted meanwhile. Until then whoever searches gets an id for which the store has nothing. Its words stay in the files until a merge that Tantivy makes by
itself, which may never come, or until the purge asks for it: then every file that has something of a deleted torrent is written
anew and the old one removed. Then the ids in the index are held against those in the store: with one that should not be there, or twice, the index is made
anew before the purge counts as done. A purge that was asked for is noted in `index.purge`, so a Sift that is started again goes on with it by itself. Where the index
was given up (4.9) its files go, and the purge is done with that. In a folder that Sift did not make (8.6) it removes nothing, and the purge stays open. A test looks for the words in the files before and after. The disk may still hold the old file's blocks: Sift does not write over them.
A deletion also removes the copy that an upgrade keeps (8.8), which has the torrent too. Backups and filesystem snapshots are outside Sift's reach; the
docs say so.

**Open (#38):** a purge does not write the file anew by itself, so names that new rules refuse stay in its bytes until
`sift compact`. Rule 3 of `CLAUDE.md` wants nothing refused on the disk. Whether a purge has to end with a new file is
decided there: that takes about half an hour with 10 M torrents [EST], as much room again as is in use, and nobody can
search meanwhile.

### 4.6 At search and on report

* A record can have been stored under older rules, so whatever takes one out of the store to show it, or anything made of it,
  gives it to the filter first, with the rules of now (`Sieve::once_more`). Today only the
  search index takes records out, in a thread of the keeper, and shows nothing: it takes the text as it was filtered when it was
  stored. So after a change of rules the index holds names that the present rules have not read, until the re-scan of 4.5 (#38) has
  gone through them. A scan lists each line that takes one out, so that no other comes unseen. The filter reads what the record has, and so not what cleaning took out (3): a torrent that new
  rules would refuse only for that stays, also after the re-scan of 4.5 (#38), which reads the same record.
* Each result page passes through the current filter before it is returned (cheap: at most 100 items). A hit
  is purged as in 4.5 and left out.
* A query whose own text the filter refuses returns an empty result, exactly like a query with no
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

The always-on list is small: 18 patterns. A list that size catches the names that use its terms and nothing
else. It will miss a lot, and the adult drop (4.7) carries more of the load than the always-on rules do.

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
| No rule set that can be used (below) | does not start | `503 rules` |
| Re-scan after an update not finished | paused | `503 rules` |
| `install.key`, the do-not-fetch set or `files.bin` unreadable; `install.key` missing beside one of the two, or not the one it was made with | does not start; the file is left as it is and never replaced by a guess | allowed |
| `store.redb` damaged as a whole, of a newer Sift, open to other accounts, or held by another program for 5 s | does not start; what is in it is left as it is, and Sift says what can be done | nothing to search |
| Single torrents in `store.redb` damaged (8.6) | goes on without them; counted | those are left out |
| The do-not-fetch set or the store cannot be saved (a full disk) | tried again every 5 s; after 60 s it is stopped, and Sift ends | until then |
| `index/` missing, damaged, of another store or version (8.6) | goes on | what the new index has by then; the answer has to say so (#37) |
| `index/` cannot be written (a full disk) | goes on, until the store fails too | what it had |
| `index/` damaged for the third time in a run, or Sift ended in it three times | goes on | none until the next start; its files go |
| `index/` was not made by Sift, or is a link (8.6), or a purge finds that its mark went | goes on | none until the next start; the folder is left as it is |
| Filter panics on an input | that torrent is refused; counted. In the keeper too, where it is not counted | that item left out |

**Which rule set is used.** There are two: the file `rules/rules.bin` and the one built in. One that is missing, too
large, damaged, cut off, without a rule in it, not signed with a key of 4.3, made for another version of the normaliser or
for a newer Sift is refused, and stays where it is. Of what is left the newer is used, the file when both are the same
version, and never one that is older than what was used before:

* `rules/seen` holds the version of the newest set that was ever used. It is written before the crawler starts, and when it
  cannot be written the crawler does not start. So a set that is deleted, or replaced by an older one, is not followed by a
  weaker one, whether that is the old file or the built-in set. A damaged `rules/seen` ends the start.
* Only the version is compared. A set with the same version and other contents is used, if its signature is good: that
  would be a mistake of the owner's, who signs both.
* The built-in set takes the place of a file that is refused only if it is not older than that version. If there is a file
  that cannot be read and no `rules/seen`, nothing says how new it was, so there is no rule set.
* **What this does not stop.** Whoever can write in the data directory can delete `rules/seen` as well, or put back an old
  one, and then use an older signed set or the built-in one. They cannot make a set of their own. They could as well
  replace the program.
* The log has one line for each set that is refused, with the reason, and one with the version in use. Neither says a rule.
* **While no key and no set are built in** (until the first signed set exists) no set can be used, so `sift run` ends with
  these words and starts no crawler.
* There is no API yet, so today a start without a rule set ends Sift. With the API (9) the keeper stays, to say `503 rules`.

**A panic in the filter** refuses the torrent it was reading, and the crawler goes on. The release is built with
`panic = "unwind"`, and there are three places that stop a panic: around the reading of one torrent, around redb and around Tantivy (both below). The engine
it happened in is thrown away, which wipes what it held, and so is the message, which can quote a name. Not wiped is what
the standard library leaves behind when it puts a long message together (seen with names from 137 bytes on), and what
stood on the stack: that stays in the crawler's memory until something else is written there. The torrent is
marked like any other. A panic anywhere else ends the process, in the crawler without a word and in the keeper with its
place in the source: the hook that each process sets when it starts sees to that, also in threads. A second panic while
the first is cleaned up ends the process too.

**A panic in redb** counts as damage. redb trusts a file that was closed well, and stops with a panic at some that were
changed since. All of the store's work with it goes through one function that catches this. The file is then closed, no
transaction that was open is used on, and it has to be opened again before anything else. Where that fails, Sift ends
with words that name `store.redb` and say what can be done: put a copy back, or move the file away and begin a new
store. Running out of stack, which redb also can at such a file, still ends the process at once.

**A panic in Tantivy** counts as damage too, and the index is made anew. It has three threads of its own, where nobody can catch one. (A fourth, which would
pack the texts that an index keeps, is turned off: this one keeps none.)

* The thread that takes torrents in, and the one that merges, hand it back as an error. The hook knows them by their names, says
  nothing, and the index is made anew. A panic of Sift's own code in the thread that keeps the index still ends the keeper.
* In the third, which writes the lists of files, a panic ends the process, whatever a hook does. The hook then writes one byte into
  `index.fell` and says that it was in the search index, that the next start makes a new one and that no torrent is lost. The next
  start does so. After three such ends without a good one in between the files of the index are removed and there is none in the run that follows, so that Sift does not end again
  and again. The start after that makes a new one.
* Any other thread whose name is not on a list of Sift's own is treated as that third one, so a new version of Tantivy cannot bring one that ends every run without a note.
  A scan of the sources looks that each thread of the keeper has a name of that list. A test panics in threads of these names and of an unknown one, in a process of its own.
* The files are mapped into memory (8.6), and a place on the disk that cannot be read then ends the process at once, without a word.
  So each start reads all files first, with calls that can fail. What goes bad while Sift runs is not covered.

The other way was that a panic ends the crawler and its hash is marked before the next start. It was not taken: then the
keeper would have to be told of every torrent before it is read; and whoever finds a name that panics could end every
crawler with it, again and again under new hashes. Running out of memory or of stack still ends the
process at once, and then nothing is marked. That the engine has no such input is for the fuzzer to look for (15).

### 4.10 Legal

This spec gives no legal conclusions and is not legal advice. Questions it leaves open, whose answers depend on
where Sift is run: whether names, paths or info-hashes of such material are themselves regulated; whether the
do-not-fetch set changes that; whether finding an item creates a duty to report, to whom, and what may be kept
for it; and whether distributing a compiled rule set raises any issue. An answer could require changing the
design. Whoever runs Sift is responsible for the law where they are.

### 4.11 Renamed copies: refusal by file identity [HYP]

A name filter is beaten by renaming, but some files carry an identity a new name does not change (5.1).
Proposal: when either filter refuses a torrent, the crawler marks each of its files of 1 MiB or more as
`HMAC(install_key, identity)` in a second keyed set, `files.bin`, built and aged like the do-not-fetch set
(4.4): unlistable, no reason kept. A later torrent is refused when marked files make up at least half its bytes.

* **False positives:** a file wrongly refused once is refused under every name until its generation ages out.
  Accepted under goal 1.
* **Poisoning:** someone can wrap an innocent file in a torrent with a refused name so that the file is
  marked. Limits: a file already in a stored torrent is never marked; one mixed-in file does not refuse a
  larger torrent; marks age out. What is left: whoever publishes first can keep a new innocent file out of
  Sift indexes for up to a year, gains nothing else, and cannot see whether it worked.
* **Reach:** only where an identity exists [UNK how often].

What the code has today works out identities only for a torrent that passed the filter; this section would need them for a
refused one, only as keyed marks.

Decision: built only if M3 shows at least 5% of resolved torrents have an identity for their largest file (a
count, no names). Otherwise this section is removed.

## 5. Malware signals

Sift never downloads content, so it cannot scan a file. It can say only what the metadata shows. It never
says "safe", "clean" or "verified".

### 5.1 File identity

Two torrents claim the same file, whatever it is called, when they give it the same identity:

* **v2:** SHA-256 over a tag for this kind, the file's length and its `pieces root` [SPEC, BEP 52]. The root does not
  depend on the piece length.
* **v1:** SHA-256 over a tag of its own, the piece length, the file's length and the piece hashes that cover it. Only
  for a file that starts on a piece boundary, and that ends on one, or is the last, or is followed by nothing but
  padding up to the next one (BEP 47); every torrent of one file qualifies. Padding is what the record leaves out, and
  also what it keeps and flags (7). The same file cut at another piece length is a missed match, never a false one.

The first 128 bits are kept. v1 and v2 identities are never compared with each other; a hybrid has both.

**The last piece.** Padding is zeros, and they are in the hash of the piece. So in v1 a file whose end nothing follows
and the same file with padding behind it have different identities, unless it ends on a boundary: one hash cannot be
worked out from the other. A missed match again. Leaving the last piece out would find both, but call files the same
that differ at the end.

**What equality proves**, and for whom. Two torrents with the same v1 identity for a file give the same bytes to every
client that checks the v1 hashes; two with the same v2 identity, to every client that checks the v2 hashes. One kind
says nothing about the other: a hybrid can have the root of a genuine installer and the piece hashes of another file of
that length. It shares the v2 identity of the genuine one, and a client that knows only v1 gets the other file. Beyond
that, somebody who makes both files can make two different ones with one identity, since v1 rests on SHA-1, for which
two files with one hash can be made, and 128 bits can be met after about 2^64 tries. To imitate a file that somebody
else made in the same kind of hash is not known to be possible.

**What it does not prove:** that there is such a file. Hashes are claims like the rest, and copying those of a
well-known file into a torrent costs nothing. So the number of torrents with one identity is a number of claims (8.7).
The keeper gets identities from the crawler and never sees what they were made of, so of a crawler that was taken over
it can check only that the files could have them (3).

**Hybrids that contradict each other.** Two hybrids with the same v2 identity, the same piece length and the same
padding behind the file, but different v1 identities, cannot both be honest. They are not one family, and neither lends
the other a mark or takes one from it by that v2 identity. The padding is the same where the file ends on a piece
boundary or is not the last file of either torrent. Which of the two lies cannot be told. For the same reason a hybrid
never joins two others: that a v1 torrent shares its v1 identity and a v2 torrent its v2 identity does not make those
two the same. Nor does a contradiction show between a hybrid and a torrent of one kind. Within one torrent it shows
only if two of its files agree in one half and not in the other; the record then says that its halves differ. That a
record does not say so proves nothing.

**Which are kept:** those of files of 1 MiB or more and of every file on the list of 5.4, for at most 64 files of
a torrent. The file that the record calls the largest comes first, since families and campaigns go by it; then programs
and installers; then the others on that list; then the rest. The larger first each time, and
files of one length by their hashes, so names do not change what is kept, and the order of the files does only where
several are the largest. A symlink has none: what it leads to is another file. Whoever adds 63 programs that are at
least as large still keeps a smaller one out: lengths are claims and cost nothing. The label of 5.4 does not rest on
identities and counts every file. A torrent the filter refused has none. How many DHT torrents have an identity for
their main file is [UNK] and is counted at M3; where there is none, 5.3 cannot act.

The hash of a whole file, as hash sets have it (5.2), is used in two cases, and kept whole beside the identity: a v1
torrent of one file no longer than one piece, with no padding (`pieces[0]` is the file's SHA-1), and a v2 file of at
most 16 KiB (its root is the file's SHA-256). There are more, such as a last file that fits in one piece, which are
left alone. In a hybrid the two hashes can be those of different files, like the identities.

### 5.2 Signals from one torrent

A signal says what was seen and in which file, never what the torrent is. Nothing seen does not mean harmless: a
program inside an archive with an ordinary name shows nothing, and whoever reads these rules can get around them. They
find what is done to many torrents without care.

| Signal | Points | Seen when | Left out, because honest torrents have it |
| --- | --- | --- | --- |
| Named as media, but something else | 60 | the name is a media release's and the largest file, or half the bytes, is a program, installer, shortcut, link, script or document with macros (libraries count for the half only); or it has something to start and no media or archive at all; or a file to start has such a name itself. Where only the largest file has such a name and is media, the half does not count: a program can bring a film about itself | names that are only a title: nothing tells "Glass Road" the film from the program; beside media, scripts that open in an editor, unless a `.js` has such a name itself; `chm`, which is a book as well |
| Something to start beside media | 25 | such a name, with media in it, and a program, installer, shortcut or script that opens by itself | links to an address; scripts that open in an editor, which courses are full of; `autorun.inf`; documents with macros; the programs of a Blu-ray disc (`BDMV/JAR/00000.jar`, with its index and film where they belong, and not the largest file) |
| A second ending | 40, macros 15 | `x.mp3.exe`, in the name of something to start or of the largest file: the ending of a film, song, picture or text before the real one, also behind spaces or in letters that only look alike | archives (`x.zip.exe` unpacks itself); packages named by domain (`com.quill.mp3.apk`); libraries and links; `table.html.js`, unless it is the largest file |
| A long gap in a name | 40, macros 15 | 10 or more characters that show nothing, in the name of something to start or of the largest file, if that can run code | the same in any other file |
| Text written backwards | 60, else 10 | U+202E, or other marks for direction by which a name with no letter written from right to left is shown with another ending than it has. 60 for a program, installer, script, document with macros, shortcut or link; 10 for a library and in any other name | the other marks where there is such a letter, since Hebrew and Arabic names need them; marks that change no ending, as in a path copied out of a window of Windows |
| Control characters in a name | 10 | in the name of something to start or of the largest file, if that can run code | any other name: old names in a wrong encoding have them |
| Archives with a password file | 45 under a media name, else 20 | `rar`, `zip` or `7z` with half of the bytes, and a text, link or picture of at most 1 MiB called "password" in one of 14 languages; 20 too if the torrent has that word in its own name, as a film can | a "readme", which every second archive has; words that have one of those inside ("desenhar") |
| A shortcut far too large | 45 | a shortcut of any kind over 1 MiB; an ordinary one has a few KiB | |
| Too small for a film | 15 | the name says 720 lines or more, and all video in it is under 2 MiB | subtitles alone; a packed film with a sample beside it |
| Two names that disagree | 60, else 10 | a torrent can give a path as `path` and `path.utf-8`, and its own name likewise; by one of the two the file runs code or is a shortcut, by the other not, or it is of another kind. 10 if the worse of the two is a library or a link | names that differ in anything else, as those in old encodings do |
| Hashes that contradict each other | 40 | the halves of a hybrid differ (5.1); no honest program makes that | |
| One program under many titles | 60 | a campaign (5.3) | |
| A program that others give titles of media | 1, or 0 where that would make 40 | the plain signal of 5.3 | |
| The odd one out of its title | 40 | see 5.3 | |
| Known file hash in an imported set | the band "known bad" | the two cases of 5.1 | |
| Uploader-claimed hash (`md5sum`, `sha1`, `ed2k`) in an imported set | decided with the import (#52) | a claim, weak either way | |

**A media release's name** has a season with an episode, or three of: a year, lines (`1080p`), a source (`BluRay`), a
video codec, an audio codec or book format. Two are enough if one is the lines, the source, or a format in brackets. With
a word of software or a version among them ("Quill 1080p H.264 AAC Capture 2023") it takes four, one of them the source.
A program whose own name has even those (a ripper, say) is still taken for a release. This is stricter than the guesses
of 7, and the warning rests on it alone. Letters, digits and brackets that only look like the plain ones count as those.
The depth of colours (`10bit`) is no source here: encoders are called so.

**Empty and tiny files.** An empty file counts for nothing: it cannot run, and people mark torrents with empty files
called like web sites. A song, film, book or archive under 16 KiB does not count as media, and archives under 2 MiB do not
explain a film that is too small. Otherwise one byte would lower the first signal to the second. That only makes it
dearer to hide: lengths are claims too.

**Gaps that are known.** A folder called like a film with a `setup.exe` in it, in a torrent that is not called so: a rule
for it would have to tell folders of films from those of games. Two spellings of one name that differ in more than the
kind of file, such as a second ending in only one of them: the signals read the kept one. A word for a password in other
languages or spellings than those of the list.

**Held to honest torrents.** The tests have a table of 64 torrents as honest people make them (programs, games, systems,
films, courses, music, books, other scripts), all invented. 58 get no signal. Three get "unusual" for a program beside a
film, a course or a film about that program, two for archives with a file beside them that is called after a password. One
is a false alarm that is left: a program called `Quill.PDF.exe` is suspicious. How often each signal comes on real
torrents is [UNK] until the first live run (#43).

**Kept and worked out.** The record keeps what the signals are made of: names, lengths, attributes, whether the halves
differ, and for the torrent's name and each path whether a mark for direction, one that hides the ending, or a control character was taken
out of it. For each file it also has what kind the other spelling of its name would make it. Only the crawler sees those,
so it has to say; the keeper checks only that they can go with the cleaned name. Everything
else the keeper works out from the record and, for 5.3, from the others in the store, and no signal, score or label comes over the pipe. A torrent's page works
them out when it is shown. Searching and sorting need them at hand, so the index holds a copy (`risk`, `code`) with the number
of the rules it was made by (`RULES` in `risk.rs`); when that is an older one, the index's copy is made again from the store. So
a better rule needs no new crawl. Not kept: which characters that show nothing were left out, and where the marks stood.

Hash sets are local files only: a live lookup would tell a third party what this install saw. MalwareBazaar's
export page was read on 2026-12-25: every export needs an auth key, the page states no licence, and whether a
hash-only list exists is behind a login [UNK]. So v1 ships no hash set and fetches none, and
the "known bad" band of 5.4 stays empty until the owner imports one:
`sift hashes import <file>` loads SHA-1 or SHA-256 values the owner obtained, and the store is checked again
after each import.

### 5.3 Signals across torrents

The keeper counts each stored torrent in a few groups (table `crowd`, 8.6): one for each program it claims, by identity
(5.1), and one for its title. Three rules read them. The rules are in `crowd.rs` in `sift-core`; the store only counts rows.

1. **Campaign.** One program under many titles: the same identity is the main payload (the largest file, or
   at least half the bytes) of stored torrents with at least 5 different titles that name media (a film, a show, an
   album, a book), which are then at least 5 torrents. Every torrent that carries it under a media title is marked
   together, and so is each later one. A torrent with that program under a title that does not name media gets a plain
   signal, "at least 5 torrents that are called like different films, shows, music or books claim this program as their
   main file", and that never makes it more than "unusual": otherwise anyone could smear a genuine program by publishing it
   again as five films. The cost: one bad program spread under many software titles is not pointed out at all.
2. **A warning spreads only by the flagged file itself.** A torrent takes a campaign mark only by claiming that exact file
   by its identity, and later a known-bad mark by that or a known hash (#52). Never by a similar name, a similar size, a
   shared title, or by sharing some other file with a marked torrent. So adding a harmless file to a flagged
   torrent marks nothing else, and a fake built around a flagged file marks only the fake. **Common files:**
   an identity found in more than 20 stored torrents where it is not the main payload (a runtime shipped with
   many programs) marks only the torrents where it is the main payload; the others show the plain signal and are not
   hidden. So nobody can shield a bad program by packing it into many other torrents. The cost is stated:
   something bad that is bundled that widely is pointed out, not hidden.
3. **Odd one out.** Among at least 5 stored torrents of one media title (7), a torrent that holds something to start or
   archives with a password file when at least four fifths of the others hold none. Fewer than 5 copies: no comparison.
   A different size, quality or format alone is never odd. In effect it lifts "something to start beside media" (5.2) from
   unusual to suspicious: the rest is suspicious by itself.

**What counts.** *A program* here is what a person would start, as "something to start beside media" has it (5.2): not
scripts that open in an editor, libraries, links, documents with macros, `autorun.inf`, or the programs of a Blu-ray
disc. Many honest torrents share those, and else five small torrents would turn a file of theirs against all of them. *A title names
media* by the strict rule of 5.2, applied to the torrent's own name, not by the guesses of 7. The title is what the guesses
find in that name alone: with the name of the largest file, which 7 falls back on, any films with an `a.exe` would
be called "a". It is read as what the name says, not as what lies in the torrent: with an episode ("S01E02"), lines, a video codec or a source in it as
the name of a film or show, and else as one of music or a book. So a program that is called like an episode has the title of that series.
Two titles are different when their keys are (7): another year, season or quality is no other title. Where a name of
media has no title in it ("1080p Glass Harbor 2011 BluRay"), the whole name counts as one for a campaign, since such names
can still be told apart. For the odd one out it counts as none: nobody knows whether two torrents called "1080p BluRay 2011" are of one film. A file is a program by the names it has in the
torrent at hand, so a film is not marked when others call its bytes a program.

**Hybrids** (5.1). By a v1 identity a hybrid is one of all that have it. By a v2 identity, one that shows its whole v1 half
could be contradicted by another, so it takes a mark only from torrents that nobody can contradict: those that are v2
alone, and hybrids that do not show it, since their file ends within a piece. Its own claim counts for these in turn. That
finds less than it could: a campaign of two v2 torrents and three such hybrids with one v1 half marks no hybrid. The torrents of a hybrid's
two halves are never added up, so it joins no two others. But a program that is common by one half is common, since
whoever shares that half cannot contradict the hybrid there. When several files of a torrent are the same program, that goes for
all of them, or their order would decide.

**Marks follow the facts.** No mark is stored. Each is worked out from the rows of the torrents that are there now, whenever
a torrent is shown or indexed. So one commit marks a million copies by writing one torrent, and nothing can be left half
marked by a kill.

* *A torrent is deleted:* what rested on it goes. When a campaign has 4 titles left, the marks of those are taken back.
  Otherwise a warning would stand whose reason nobody can look at, which no new file could make again, and which kept
  something of a torrent that was purged. The cost: whoever deletes four fakes and keeps the fifth has it without this mark.
  Its own signals stay, and a fake whose main file is a program under a film's name is suspicious by those alone.
* *A torrent is seen again, or met again:* nothing changes. One torrent counts once.
* *The store is written anew:* the rows are held against the torrents, and made again when they differ. Then nobody
  knows whose marks were wrong, so the index is built anew.
* *A better rule* for names, or for what is started, changes the rows: it needs a new schema (8.8).

**What a write costs is bounded, whatever strangers send.** A torrent is counted in at most 3 groups for each of the 64 files that keep
identities, and one for its title. For a program at most 5 titles and 21 other rows are looked at, whatever number
there is; for a title at most 1,000 torrents that hold something and 1,000 that do not. Beyond that the odd one out
finds less, never more: a title with 252 or more torrents that hold something has no odd one, however many hold nothing.

**The index hears of it, at once or in a round.** It has a copy of the signals (5.2), so when a verdict changes, the torrents that can
have other marks by that have to be indexed again. A commit looks for them in up to 1,000 rows of `crowd` and puts them on the list for the index.
When it would take more, a round begins: with each commit the next 2,000 torrents of the store, by id, go on the list,
whether their marks changed or not. More changes on the way have it go round once more. A program that becomes common changes few marks, so of that only
those hear that are called like media, and, where there is no campaign, only the hybrids among them.

No list of the groups that changed is kept. It would have no end (60 commits, each of 50 hybrids with 64 programs, left 12,479 groups in
one), somebody would have to go last in it, and it would hold digests of programs and titles whose torrents are gone (4.5). A round is one number.

What that costs, and what a gang can do with it: whoever makes enough verdicts change once in each round keeps the rounds going for ever, since one
change too many for a commit has the round go round once more. Five torrents are enough that make a campaign of a program 1,100 stored torrents have, or 21 hybrids
named as media with 64 programs each. Then an index reads about 2,000 torrents every 10 s, about 17 million a day, and with changes in each commit
as well up to 3,000. It writes only those whose score or band is another than the one it has.
For 3,000 torrents of the usual size that is about 0.25 s of its time in 10 s when none is another and 0.8 s when all are [EST from the numbers below]. Large ones cost more, up to 23 ms to read and 60 ms to write
anew (measured, below), so what one follow does here is bounded: once 8 MiB of text were written anew, it leaves the rest their old numbers and goes on with those the next time. Names and paths
that are only read count with a twelfth of their bytes, about what they cost beside writing. That took 0.6 to 1.4 s where it was reached, and 2.6 s once (below), every 30 s and whatever a gang sends. New torrents and deletions are not held to it and come at once.
The marks of others still arrive: each torrent is told of before two rounds are over, and the index passes over none, though with many large ones it is behind by as many times 30 s as there are 8 MiB.
That holds while fewer than 2,000 new torrents arrive with each commit. They get the highest ids, so with more, about 200 a second,
a round does not end while that lasts, and a torrent it has passed is not told of again until it does. The budget of the crawl gives about 5 a second. A round takes 500 commits with 1 M torrents, about an hour and a half, and 5,000 with 10 M,
about 14 hours. Without a gang, too, a campaign with more than 1,000 stored copies takes a round. Until then results are ranked by the
old copy; what a torrent's page shows is right at once. Where no index reads the list, it comes to one row of 16 bytes for each torrent,
which `store.max_gb` does not count.

**Measured** with 1 M invented torrents (`bench/src/crowd.rs`; one run with and one without the marks, one after the other on
the same machine, about 10% busy at the start of each): the rows take 32 bytes a torrent. A commit of 50 torrents and 200
sightings took 63 ms instead of 57. The worst torrents found, with 64 programs that are each a campaign, took 98 ms for 50
instead of 29. For a title that 3,000 torrents have it was 18 ms instead of 8. The signals of a
torrent took 0.07 ms, reading it included, and 0.5 ms for the worst.

What a hybrid finds common by its other half was added after that run. A verdict without a campaign then takes up to 21 rows
more. With 100,000 torrents, two runs each on a busier machine, 50 torrents of 64 programs took 78 and 83 ms, and 61 before; the
signals of the worst torrent 0.8 ms, and 0.7 before; a usual commit 49 and 59 ms, and 43 and 56 before. In these runs single
commits took up to 25 s, on a busy disk. In the run where the length of the file was printed, two such commits came
when redb doubled its file, as 8.6 has it. The rows of 5.3 bring that moment nearer.

The rounds were put in place of a list of groups after that. With 100,000 torrents, two runs each of before and after in turn on a busy machine, no
commit became slower that these runs could show. A commit that turned 100,000 stored copies into a campaign, in a store of 208,000,
took 7 ms, and 103 more of 4 to 5 ms each ended the round; no index was there to read the list.

**What the index makes of it**, measured for #36 (`bench/src/rounds.rs`): 99,562 invented torrents with 33 files each on average, of which 98,932 claim one of
two programs, so that one film more or less changes the marks of them all. The store commits three times, then the index follows, as every 30 s. One run on
2 cores at lowest priority, the machine 55% busy before and 27% after:

| Each time the index follows | Told of | Written anew | Time: middle / longest | For one told of, by the middle | Folder at most, bytes a torrent |
| --- | --- | --- | --- | --- | --- |
| A crawl, no round | 308 | 0 | 0.09 / 0.13 s | 0.28 ms | 337 |
| A round that changes no mark | 5,985 | 0 | 0.45 / 0.49 s | 0.08 ms | 294 |
| The same and a crawl | 6,459 | 0 | 0.63 / 2.6 s | 0.10 ms | 296 |
| A round that changes all, eight in a row | 5,763 | 5,450 | 1.1 to 1.7 / 23 s | 0.19 to 0.29 ms | 628 |
| The same, about 830 more at once in each commit, and a crawl, four in a row | 7,300 | 6,286 | 1.6 to 1.8 / 22 s | 0.22 to 0.24 ms | 626 |

The index had 298 bytes a torrent before and 301 after these twelve rounds, once nothing was merged any more, so it does not grow with them. In between it had up to twice as much, about what it has while it
is made (8.6). At the end the score of each torrent in it was the one the store gave. In nine of the twelve rounds the longest time was between 6 and 23 s. That was most likely the disk: while the last rounds
ran, a sync of 4 KB by another program in the same folder took 12 and 13 s too, and none took half a second in the 100 s after the end.
A second run with the bound of 8 MiB, which none of these rounds reached, had 0.6 s where no mark changed and 1.2 to 1.9 s in the middle of the first eight that change all, and single times up to 41 s. The review of #36 ran it again and timed each sync: its slowest follows, of 34 and 35 s, were one sync of 30 and 31 s each and little else [measured], so it is the disk and not the work.

**Large torrents**, measured for #36 (`sift-bench large`) with words that are all different, two runs on Windows 11, 2 cores at lowest
priority, with other work on the machine. Both values are given where they differ

| A torrent | Bytes in the index | When new | Written anew | Only read | Longest follow: written / read |
| --- | --- | --- | --- | --- | --- |
| 200 words of 6 letters | 1,631 / 1,597 | 0.12 / 0.14 ms | 0.16 / 0.19 ms | 0.03 / 0.05 ms | 0.9, 1.0 / 0.7, 0.9 s |
| 32,768 words of 3 letters | 6,380 | 10 / 14 ms | 12 / 15 ms | 1.4 / 1.8 ms | 0.6, 0.8 / 0.4, 0.5 s |
| 32,768 words of 7 letters, the most that fit | 286,000 / 322,000 | 130 / 37 ms | 54 / 28 ms | 3.4 / 2.5 ms | 2.6, 1.0 / 1.0, 0.7 s |
| 32,768 words of 60 letters, of which 256 KiB are taken | 278,000 | 59 / 46 ms | 60 / 56 ms | 22 / 23 ms | 1.4, 1.2 / 1.1, 1.3 s |

Without the bound on the bytes the last kind took 330 ms to write anew and 2.1 MB in the index (one run, by the review of #36).
The 8 MiB, with what reading counts, are about 5,500 torrents of the first kind and 20 of the last.

**What a gang can do all the same.** All of this counts claims, and claims cost nothing (5.1).

* *Have an honest torrent marked:* not one whose title does not name media. But a film that honestly has a program beside it
  is marked when somebody publishes that program under five film titles (unless more than 20 torrents
  have it beside something), or four more torrents of the film without one. It was "unusual" already.
  It can happen without a gang, too: names that begin with the same word that says nothing count as one title ("Disc 1 2011 [FLAC]", "Disc 1 2012 [FLAC]",
  or "Movies 2011 ..."), so among enough of them an honest one with a program beside it can be the odd one out.
* *Keep its own from being marked:* begin each name with the same word that says nothing ("Movies 2011 1080p BluRay Marble" is called "Movies"), so that all have one title; claim a common program in the other half of a hybrid, for one that lies beside a film; claim it in a second file
  with the same v2 root, for a program beside a film whose campaign is known only from torrents with v2 alone; change one byte of the program for each title; cut it at another piece length; use names that
  do not look like releases; add a larger file; pack the program beside something in 21 torrents, which frees those that have it beside a film,
  not those that are it; or publish enough torrents of a title with programs that none is odd, each of which is then "unusual".
* *Look like more titles than there are:* one film written in several ways ("Glass Harbor", "Glass Harbour", "NEW Glass Harbor") counts as several. So
  a program needs no five films to become a campaign, only five names. It has to be the main file of torrents named as media all the same.
* *Slow Sift down:* see above.

**What the titles get wrong.** Fakes named as episodes of one series count as one title, however many there are, so they make no campaign by themselves.
Two different episodes also count as two copies of one title for the odd one out. A season without any mark of a picture stays in the title
("Mara Vell S24 2011 [FLAC]"), since there it can be a model or a number. Albums of one singer written "Singer - 1999 - Album" are one title
when the name has the mark of a picture as well (a concert "1080p BluRay"). A program's version can look like an episode ("1.2x64"): in a name that has
the marks of a film too, the title ends before it. That joins programs whose names are the same up to there, so it can hide a campaign and makes none.
An honest game named like an episode can be the odd one out among the films of that series. Most names of programs do not name media (5.2) and have no title at all.

So a mark says what was seen. That there is none says nothing, and no word says that somebody looked and found nothing. How
often each rule is right, or wrong, on real torrents is [UNK] until the first live run (#43).

### 5.4 What is shown

**The labels.** Facts about the kinds of files, by their endings; they add nothing to the score and count every file.
Each is shown with its kinds, how many files there are of each, and is searchable as `code:`.

A file whose two spellings are of two kinds counts for both.

* **"can run code"**: a program, an installer, a script, a document that can hold macros, or a library. On a compiler and a
  game alike.
* **"has a shortcut"**: apart from it, since so many torrents carry a link to a web site that "can run code" would stand on
  most of them and say nothing. It has two kinds. "A shortcut that can start a program" (`lnk`, `scf`, `desktop`,
  `appref-ms`, `settingcontent-ms`) can start any program with any arguments: it is shown as plainly as "can run code", and
  counts as something to start in 5.2. "A link to an address" (`url`, `webloc`, `inetloc`, `library-ms`,
  `searchconnector-ms`) opens a web site or a place on another machine: it is shown quietly.

The endings are in one list, `code.rs` in `sift-core`, which 5.1 uses too. Dots and spaces at the end of a name do not
count, since Windows drops them, and numbers at the end are a version, no ending: `libquill.so.6` is a library. A file
without an ending is a program if the torrent marks it executable (BEP 47). Left out are: `doc`, `xls` and `ppt`, which can hold macros but mostly do not; archives and disc
images, whose names do not say what is in them; `html`, `svg` and `pdf`, whose scripts the program that shows them
keeps in; `bin` and `dat`, which can be anything; and source code that must be built first.

The score is the sum of the points of 5.2, 99 at most, and is never shown without its signals. Each signal is a sentence
made of fixed words, with the file beside it. The sentence "Sift reads only names, sizes and hashes. What a file really holds
it cannot see." stands beside every band, and first of all beside "none".

| Band | Reached by | Words shown | In results |
| --- | --- | --- | --- |
| none | score 0 | "no signs in the file list" | as any other |
| unusual | score 1 to 39 | "unusual" and each signal by name | as any other |
| suspicious | score 40 to 99; a campaign; odd one out | "suspicious" and each signal by name | ranked lower (8.7); the magnet needs one more step (9.2) |
| known bad | a known file hash matched | "matches a known-bad file hash" | left out by default, counted, shown on request (9.2); the magnet needs the same step |

Risky torrents are stored and marked, not dropped: dropping them would hide the warning. TorrentGuard
reported that 30% of torrents published on portals were fake, from the authors' earlier work in that period
[PAPER]; that is not a measurement of today's DHT.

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
| 1 | DNS A query for a bootstrap or update host name | the resolver named in config, through the egress | only when a name (not an address) is configured and no node is known, or none has answered for a minute, or what is known after 10 minutes is of fewer than 256 /16 networks (6.5): then once, and again after a pause that grows from 1 minute to 1 hour, or 30 s after the loss at the earliest if the way out was lost before the answer (6.5); or for 8 and 9 | egress address; the name |
| 2 | KRPC `find_node`, `ro=1`, random target | DHT nodes | bootstrap, walking past nodes without BEP 51, at most one question in 16 while there are others to ask (8.2), and a known node now and then while nobody answers (6.5) | egress address and port; this run's node id |
| 3 | KRPC `sample_infohashes`, `ro=1`, random target | DHT nodes | discovery (BEP 51) | as 2 |
| 4 | KRPC `get_peers`, `ro=1` | first the node that sampled the hash, then at most a budgeted lookup | finding peers. Never with `scrape=1` (BEP 33): libtorrent then answers with the bloom filters and no peers (`dht_storage.cpp`, read 2026-12-26), and a second question for them is not worth it (8.3) | as 2, plus interest in that info-hash |
| 5 | TCP connection set-up and close | a peer | BEP 9 runs over a peer connection | egress address |
| 6 | BitTorrent handshake | that peer | required first message | the info-hash (it already serves it); a random 20-byte peer id made for this connection; only the extension bit set |
| 7 | BEP 10 extended handshake holding only `m: {ut_metadata}`, then `ut_metadata` requests | that peer | BEP 9 | that Sift wants metadata; nothing else: no `v`, `p`, `yourip`, `reqq`, `metadata_size` |
| 8 | HTTPS GET of the signed rule set: a TCP connection to `github.com`, and one to `release-assets.githubusercontent.com` or `objects.githubusercontent.com` when it is sent on there. On each a TLS handshake and one request | those hosts, through the egress | goal 1 (6.7); can be turned off | the host: egress address, time, which file, a day (6.7), `User-Agent: client`, and the build of TLS by its first message. Who watches the way: below |
| 9 | HTTPS GET of the release manifest and build, only when the owner runs `sift update` (#65) | the same hosts, through the egress | none; it is asked for | as 8 |
| 10 | SOCKS5: a TCP connection for the relay and one for each of row 5, 8 and 9, on each the greeting, the login if the proxy asks for it, and one request; and datagrams to the relay with the SOCKS5 header in front. Or WireGuard handshake, data and keepalive packets | the configured proxy, or the tunnel's endpoint | only in `socks5` or `wireguard` mode; these are then the only packets on the machine's own network, and rows 2 to 9 travel inside them, in `wireguard` mode row 1 too | whatever the owner arranged with it. The proxy, and whoever is on the way to it, read all of it: nothing of SOCKS5 is encrypted, the login included |
| 11 | HTTP answers | loopback clients | the API | nothing leaves the machine |

The operating system may emit ICMP errors or TCP resets for packets arriving at closed ports; Sift cannot
stop that and opens no listening port that would invite traffic. In `direct` and `socks5` mode a connection that Sift is done with ends
with a reset, which is part of row 5: a regular end would let the system go on sending what the peer has not confirmed, for
minutes and also after the way out was lost.

**Who watches rows 8 and 9** sees the addresses, the time, how many bytes went each way, and in the first message of TLS the
name of the host in the clear: without it (SNI) these hosts do not know which certificate to show. That message also looks like that of
`rustls` with these settings, which other programs send as well, but few of them from a machine that is also on the DHT. In TLS 1.2 the
certificate is in the clear too. The path is not, but the size of the answer can tell which file it was. So whoever sees the way between
the egress and GitHub can guess that a Sift is there. In `wireguard` mode the owner's own network sees none of it; in `socks5` mode it sees
all of this, since nothing of SOCKS5 is encrypted, and in `direct` mode as well.

### 6.3 What Sift never sends

`announce_peer`; `ping`; any KRPC response or error to an incoming query; a KRPC `v` key; a get_peers token
back to anyone; tracker announces or scrapes (HTTP or UDP); a request to any peer or node for trackers
(`lt_tex`) or peers (PEX); local service discovery or any multicast or
broadcast; UPnP or NAT-PMP; `interested`, `request`, `piece`, `have`, `bitfield`, or any answer (including a
reject) to a peer's own `ut_metadata` request; a listening TCP port; uTP; any IPv6 packet; telemetry, crash
reports or usage counts; a DNS query through the system resolver.

Each line is enforced by test: the simulator records every byte emitted and a checker reads it back against
the table in 6.2 (section 15, which also says what that check does not cover).

"Random target" in 6.2 means drawn anew for each question: none is used twice in a run. A target is never an info-hash Sift
heard of, or near one, which would tell a node what Sift is interested in, and never near its own id.

### 6.4 Egress

`egress.mode` has no default.

| Mode | Behaviour | Fails closed how |
| --- | --- | --- |
| unset | No socket is opened except the loopback API. `sift setup` and `sift doctor` list interfaces without sending anything | by definition |
| `wireguard` | Sift is the tunnel client. `sift setup` imports a WireGuard config the owner got from a provider or their own server (Sift ships no tunnel and no account). The crawler opens one UDP socket, connected to the endpoint's address, and runs a WireGuard implementation and a TCP/IP stack in its own memory. Needs no admin rights and no system VPN | By construction: every packet of 6.2 is built inside the tunnel, and with no handshake nothing can be encrypted, so nothing is sent. No route, firewall or interface state is involved. On Linux the kernel also refuses the crawler any other socket (3). The endpoint must be an address. A config that names a host is refused, with the words to look the address up by hand: Sift never uses the system resolver (6.5) |
| `interface` (not in v1) | Every socket is bound to the named interface and its IPv4 address | At start and every 2 s Sift checks the interface exists, is up and holds that address; if not, all sending stops within one check, in-flight connections are closed, and nothing resumes until it returns and stays for 30 s |
| `socks5` | TCP by CONNECT; UDP by UDP ASSOCIATE through the same proxy | If the proxy refuses UDP ASSOCIATE or the control connection ends (the association ends with it [SPEC, RFC 1928]), all sending stops. Sift never falls back to a direct socket. That rests on the code and its tests: the system does not refuse other sockets here (3) |
| `direct` | The default route: the owner's own address, or that of a VPN the system runs | Requires `egress.i_understand = "my address is visible"`. It does not fail closed: when the system's VPN drops, the system may send from the owner's own address before Sift sees it ("A VPN of the system", below) |

Decided by the owner on 2026-12-27: v1 ships `wireguard`, `socks5` and `direct`. `interface` waits until someone needs it.

**A VPN of the system.** In `direct` mode Sift looks at the machine's own cards and routes for signs of a VPN. It sends
nothing for it and asks no service what its address is.

* **The keeper looks**, every second. The crawler cannot: on Linux its sandbox shows it neither. The keeper asks the
  system for its list of cards and its IPv4 routes: on Windows and macOS by plain calls, on Linux through one netlink
  socket to the kernel, which it opens before the crawler starts and before it gives up making sockets (3). Only for how
  long packets may leave goes over the pipe, each second: 5 s at most, and zero is a no. No name of a card and no
  address goes there, into the log or onto the terminal, since a card can be named after its owner or an employer.
* **The sign.** The terminal and the log say which way out it is, and so will the interface (#59): Sift's own tunnel, the proxy, "a VPN
  seems to be on", "no VPN was seen", or "whether a VPN is on is not known". The last two say that nodes and peers see the owner's
  address, or may, and name `wireguard` and `socks5`; the last also says that a VPN Sift cannot tell can go without Sift stopping. Seeing one is a guess [HYP], and no word says what it is worth.
  After 20 changes in an hour a state is told only once it has lasted a minute, but that a VPN is gone is told at once
  unless the last thing told says so. So while one comes and goes, "seems to be on" is never the last word.
* **What counts as on.** Of all the IPv4 addresses that Sift may contact (12), Sift works out how many go into a card
  that is a tunnel, by the most exact route, then by its cost, on Linux by the rules that say which table is asked first, and on Windows without the default routes of a card for which they are switched off. At most
  65,536 may be left out: a VPN always leaves out its own server, and one that leaves out more is not known. No VPN was seen if at
  least half go by an ordinary card. Everything else is not known, as are two routes that nothing tells apart. IPv6 is not
  looked at, because Sift does not use it.
* **What counts as a tunnel.** Never the name of a card. On Linux what its driver calls itself (`wireguard`, `tun`, `ovpn`, `ovpn-dco`, `xfrm`,
  `vti`); on Windows a virtual card that carries bare IP packets, and OpenVPN's older driver by the name it gives itself; on macOS a
  point-to-point card of the kind `utun` and `ipsec` are. **Not known, by design:** PPP, which is a line at home as well as the VPNs built
  into Windows (IKEv2, L2TP, PPTP, SSTP) and many of an office; a virtual switch of Hyper-V with all of the machine behind it; the card of a container. A VPN
  on the router, or on the machine around a virtual one, cannot be seen from inside.
  **So Sift goes on sending when such a VPN goes**, those built into Windows included: what was never seen as on is not missed.
* **Rules of Linux that are not followed.** One for some receivers counts for exactly those, and not at all if Sift contacts none
  of them. One for a sender's address that this machine does not have never counts. Not known is what comes of a rule for a sender's address
  that it does have, for an account, a port or a protocol, and of one that jumps to another rule.
* **Where the sign is wrong.** "On", and yet Sift goes around it: a VPN program that leaves out single programs (split tunnelling by
  program), or a firewall that marks or redirects packets; neither is in the routes. "On", and it leads nowhere: a card whose other end
  is gone, a network of one's own, or a program on this machine that sends on by the ordinary card, such as a filter for advertising. "No VPN was seen", and there is one: IPsec
  by policy, which has no card and no route. Nothing Sift reads shows these.
* **When one was seen and is gone**, or it cannot be told any more, all sending stops and every connection is closed,
  until it is seen again or the owner runs `sift go-on`. That one was seen is kept as an empty file, `vpn.seen`, so it
  also holds after a restart, or when the machine starts before its VPN. `sift go-on` takes the file away, with Sift
  running or not; the next VPN that is seen brings it back. So the word counts for one loss, and there is no setting
  that turns the stop off. It is written before the first packet may leave, so a slow disk delays the start; if that
  fails, Sift sends while the VPN is on and tries again after each look. If the file cannot be written, the stop holds
  until it can be and `sift go-on` takes it away, or until Sift ends. Where no VPN was ever seen nothing is held: the
  owner said that the address is visible. That none was seen follows only from a data directory that is there and has no
  such file. If it is gone or cannot be looked into, the stop holds.
* **A look that fails** is tried three times, then nothing is known, and what was seen before does not stand. **A keeper
  that says nothing** stops the crawler as a no does: a yes counts for 5 s from the beginning of the look it comes from,
  however long it was on its way, and until the first one nothing leaves.
* **Packets can leave from the owner's own address** between the moment a VPN goes and the stop: up to about 1 s, and up to 5 s if the
  keeper hangs. The stop lowers the risk and does not remove it. `wireguard` and `socks5` have no such gap.

**How `direct` works.**

* The keeper hands the crawler the owner's words, not a yes, and the crawler reads them again: without them, letter for
  letter, there is no way out to open. Settings that name a tunnel too are refused.
* One UDP socket for the run, one TCP socket for each connection and one UDP socket for each question about a name, all IPv4.
  The system picks the ports, but for the questions about names. None listens.
* Ready: the system knows a way to the network. Sift asks it by connecting a UDP socket of its own to `192.0.2.1`, an address
  set aside for documents, which looks the way up and sends nothing. It asks every 2 s, and within 0.1 s when a packet or
  a connection fails. So a machine whose routes leave out that address cannot use `direct`.
  The crawler knows of that one address only. That a VPN whose routes leave it out is gone, the look of the keeper has to see
  (above). Run by hand on Linux, in a
  network namespace with two made-up cards: a new way, another address and a lost card were each noticed within 2 s, in the
  sandbox too.
* Lost: there is no way. All sending stops, and every connection is closed at that moment, which costs each one
  reset. Datagrams not read yet are thrown away. How long it lasts and what the system says is told as for the tunnel. It is ready
  again when there is a way.
* Another address of this machine than before, as when a VPN comes or goes, is a loss too, though a short one: what was open
  is broken. The keeper's last yes does not count for the new address, nor does the next one, which can come from a look before the change: Sift goes on with the second.
  The filter of addresses then refuses the new address too (12), also as a node that is known already and as a peer that waits.
* Between two looks the system sends as it likes.
* When the system has no socket to spare, the look says nothing and changes nothing. Each connection takes one, and
  nothing raises the system's limit of open files. macOS allows 256 for a program unless told otherwise, Linux often 1,024. With a
  budget of connections above the limit the attempts beyond it fail at once and count as peers that could not be
  reached; the socket for datagrams is there from the start and goes on.
* Names: the question of 6.5 goes to `egress.dns` and nobody else, over the default route as everything here. So a resolver
  in the owner's network is asked there, also beside a VPN of the system, and asks onward by its own way.
  * Each question has a socket of its own, which hears only that server, and a port that Sift draws from 16,384, since some
    systems hand ports out in order. It is opened inside the same gate, and a loss closes it at once.
  * A resolver on this machine is refused: `127.0.0.0/8` when the config is read and again when the crawler gets it, and any
    other address of the machine before each question. For that Sift tries to use the resolver's address as its own, with a
    socket that sends nothing and is closed at once. The system allows it only for an address the machine has, a second one
    on the same card too, and must say that it does not have it. Any other answer leaves it open, and the lookup fails.
    Tried by hand with a second address on one card in Linux and with the addresses of a Windows machine; on macOS only
    `127.0.0.1` and an address nobody has were tried, by a test. With `net.ipv4.ip_nonlocal_bind` set to 1 Linux allows
    every address, so every resolver is refused, and names cannot be looked up in this mode.
  * Not noticed: a forwarder in a container or a virtual machine here, which has an address of its own, and a resolver that a
    VPN client on this machine serves at an address no card has, as Tailscale does at `100.100.100.100`. Each asks onward by
    its own way.
  * What can go wrong after the question was handed over counts as silence, also when the system says that the server is not
    there: a made-up ICMP packet ends nothing early. What goes wrong before that (no route, an address that cannot be
    asked, no socket to spare) ends the lookup at once: it is this machine's own word and not that of a packet, and
    there is no second server to try. Sift then looks at the way out, and whoever wanted the name asks again later.

**A proxy of the owner's.** `socks5` takes one proxy, chosen by the owner. Whoever runs it sees which nodes and peers Sift
contacts, and what it sends them, which is not encrypted. Sift ships no list of proxies and looks for none in v1. A finder for free ones waits for what
Mote measures: how many of them relay UDP, without which nothing can be crawled.

**How `socks5` works.**

* **To whom.** Every socket is told the address of `egress.proxy` or of the proxy's relay, and nothing else. The proxy is
  named by an IPv4 address. A host name is refused: to look one up a packet would have to go around the proxy. The owner
  looks it up by hand, as for a tunnel's endpoint.
* **The relay's address is hostile input.** The proxy answers UDP ASSOCIATE with an address and a port. Taken are the proxy's
  own address, and `0.0.0.0`, which stands for it; Sift always sends to the proxy's address, on the port named. Refused are any
  other address, port 0, IPv6 and a name: else the proxy, or whoever changes its unencrypted answers, could aim Sift at
  anybody. The cost: a proxy whose relay has another address, or that names one of its inside, cannot be used [UNK how many].
* **What Sift tells it of itself:** nothing. The address in UDP ASSOCIATE is all zeros, which RFC 1928 allows, and not this
  machine's address on its own network.
* **Ready:** the proxy has given a relay that is taken. Sift asks for it at the start. **Lost**, each with a reason of its own in
  the log: no connection to the proxy; no relay within 10 s; the login refused, or wanted and not there; UDP ASSOCIATE
  refused; a relay at another address; an answer that is no SOCKS5; the connection that the relay hangs on ended, or said
  anything more; nothing came back from the relay for 20 s after a datagram was sent. A login refused on the connection
  for a peer is a loss too, or it would be tried again with each peer.
* **A silent proxy is noticed from the silence alone.** Sift sends nothing to ask: no keepalive, no probe. While it sends
  nothing there is no telling, and no harm. The 20 s begin with the first datagram that nothing followed, and anything whole
  from the relay ends them, once it is read: so whoever holds the way out reads all the time, as the second guard needs too. Two things look the same: a proxy that is gone, and nodes that all stay silent. The second is
  taken for the first, which costs a new relay and what was open. That connections fail while the relay works is no loss:
  each counts as a peer that could not be reached.
* **At a loss** all sending stops and every connection is closed at that moment, as in `direct` mode, and the state stays "lost"
  until a new relay stands. Only the connection that asks for it is made meanwhile. Pauses between tries begin at 1 s and
  double, up to 60 s, or up to 10 min after an answer that was a no (login, no UDP, relay, no SOCKS5). A refusal of UDP
  ASSOCIATE that gives no lasting reason, a general failure (code 1) among them, is no such no. The pauses begin anew once a
  relay has given something back. After a no that is not enough: then a relay has to have stood for 10 min as well, with no
  login refused. Else a proxy that takes the login for the relay and refuses it for the peers, as one with a limit on
  sessions may, would get it every second.
* **A login that is refused is tried by few.** With a new relay one connection for a peer tries the login alone, and the
  others wait until the proxy took it from one. From then on they go side by side, so a proxy that refuses it later can get
  it once on each connection that is just being made, at most `connections` of them (12, 128 unless set otherwise), before the loss closes them.
* **From the relay** only datagrams from its address count. Dropped are pieces of a longer one (`FRAG` not 0), other than zeros in
  the reserved bytes, a source that is no IPv4 address with a port, and what is shorter than the header. The source is
  the proxy's claim: it can invent any answer of any node, as every way out can. The second guard looks at what is inside.
  For 3 s after a relay was replaced, as long as the guard believes an answer, it is shown what still comes from the old one.
  Nobody else gets that, and it is no sign that the new one works.
* **The login** (RFC 1929) stands in a file of its own, which `egress.proxy_login` names: the user name on the first line, the
  password on the second, in UTF-8. The file must be owner-only like `tunnel.conf`, and Sift does not start with one that is not.
  `proxy.login` in the data directory is a fitting place; on Linux and macOS the owner sets its mode to 0600, on
  Windows a file made there is for its owner alone as it is (tried on one machine). The login is never in
  `sift.toml`, the log or an error. It is offered, and sent only when the proxy asks for it, on every connection.
  **It reaches the proxy unencrypted, and so does everything else:** whoever is between this machine and the proxy can read
  the login, use it, and see which torrents Sift asks about. A login used nowhere else is the least to choose.
* A proxy on this machine (`127.0.0.0/8`) is taken. What that program sends, and where to, is outside Sift's control.
* The time limit for a connection (13) covers up to four round trips to the proxy: to connect, the greeting, the login and the
  request, the last with the proxy's own attempt in it. In `direct` mode it covers one, to the peer.
* The filter of addresses refuses the proxy's own address too, or a node could have the proxy connect to itself (12).

Facts and unknowns:

* Tor cannot carry the DHT: its SOCKS port does not support UDP ASSOCIATE (Tor's SOCKS extensions spec).
  Sift refuses a Tor proxy for crawling and the docs say why. Whether any given VPN's SOCKS5 proxy relays UDP
  is [UNK] per provider; `sift doctor --egress` tests it against the proxy itself only.
* **`wireguard` is the mode M1 builds first** and the docs recommend. Parts: boringtun for the protocol
  (BSD-3-Clause; 0.7.1 on crates.io, 2026-05-01; its repository says it is being restructured and advises
  against relying on it for now) and smoltcp for
  TCP/IP (0BSD). onetun (MIT) joins the same two without root, so the combination exists; it calls its UDP
  side experimental and gives no throughput figure. Sift's load is light [EST]: 200 datagrams a second and,
  at 5 torrents a second of about 50 KB each, 250 KB/s. Shown in tests and by a measurement on one machine (issue 18): the two
  hold 512 connections at once and carry many times that load. [HYP] until M1: a capture on the machine's own
  interface shows only packets to the endpoint.
* **When the tunnel counts as there.** Ready: the endpoint answered a handshake that Sift began. Lost: nothing was
  heard for 25 s after something that calls for an answer, in which two handshakes, at 15 s and 20 s, went unanswered
  too; or for 8 s after the socket reported an error (one error
  alone proves nothing, since an ICMP packet can be made up); or the session is 3 minutes old and was not renewed.
  Sift renews it every 2 minutes, also when it has nothing to send. While the tunnel is lost, only a new handshake
  leaves, at most every 5 s and without end; no sign of life that the config asks for (`PersistentKeepalive`) does. The
  5 s hold for what leaves: a socket that took nothing for a while gets the last handshake only.
* **Only Sift begins a handshake.** One that the endpoint begins is dropped unread: whoever recorded it could send it
  later, and it would set back the age of Sift's own session, which would then end without having been renewed. The
  cost: an endpoint that was started again knows no session and cannot say so, and Sift finds out when nothing has
  answered for 15 s. What it sends in that time is lost, but it is no loss of the tunnel, and connections go on if the
  other side is still there. Measured in the simulator: answers again after 15 to 17 s under steady traffic, and at
  once after a quiet time. Copies of other old messages change nothing either, however many come.
* **After a sleep** of the machine the session is too old, and nothing is sealed with it, whoever asks first. The tunnel
  is lost and comes back with the first handshake that is answered.
* **After a change of network** the system may keep the socket tied to an address this machine no longer has: Linux does,
  for good. What brings the tunnel back depends on the sandbox (3).
  * *Windows and macOS:* while the tunnel is lost Sift connects the same socket to the same endpoint again, every 20 s
    with a handshake, which takes the address the machine has then. The source port seen outside may change with it.
  * *Linux:* the sandbox refuses `connect` once the socket is open. It has to: a filter cannot see the address, so a
    crawler that was taken over could otherwise aim the one socket at anybody and show the owner's address. Sift asks
    once, hears no, goes on with handshakes over the old socket, and says in the state of the tunnel that a new address
    needs a new crawler. When the tunnel has been lost for about a minute in that state, the crawler ends with a reason
    of its own and the keeper starts another at once, with growing pauses. That is no crash and does not count as one.
    An endpoint that was only silent costs such a start too: nothing tells the two apart. Not built yet: until then the tunnel stays
    lost and sends nothing, and the owner has to start Sift anew (#128).
  * Run by hand: on Linux without the sandbox, between two network namespaces, connecting again was enough. The tunnel was
    lost 8 s after the address was gone and back 10 s after a new one was there, or 15 s after when there had been none
    for 35 s. On Windows only the choice of the new address was tried, on one machine. On macOS it follows from the
    system's source and was not tried, nor was the new crawler on Linux.
* **A loss is final for what was under way.** Every connection breaks, waiting packets and unread datagrams are thrown
  away, and name lookups fail. The tunnel says how long it has been lost and whether the system complains (no network) or
  the endpoint is silent, for the keeper to show and log.
* **Nothing inside answers a stranger.** Only a datagram to Sift's one UDP port, a name server's answer and a segment of
  a connection Sift began are looked at. A ping, a connection from outside, any other protocol and IPv6 are dropped
  without a word.
* **No fragments.** Sift sends none: a packet longer than the tunnel's MTU is dropped, and TCP keeps below it. One that
  comes in is dropped and counted, since putting them together needs memory a stranger can fill. The cost is an answer
  longer than the tunnel carries [UNK how many nodes send one; the count will say].
* Packets are filled up with zeros to 16 bytes, as WireGuard says. The UDP port nodes see is chosen at random for each run, that
  of each TCP connection and each DNS question for each one.
* **What `sift setup <file>` takes.** A text file in UTF-8, or in UTF-16 with its mark, with one `[Interface]` with `PrivateKey`, `Address`, `DNS` and `MTU`, and one `[Peer]` with
  `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs` and `PersistentKeepalive`. Refused: `PreUp`, `PostUp`, `PreDown` and
  `PostDown` (Sift runs nothing), a second peer, an `Endpoint` that is a name or IPv6, `AllowedIPs` that together leave
  out any IPv4 address, a file without an IPv4 `Address`, more than 8 `DNS` addresses, a key that is not 32 bytes of base64
  or is all zeros (for `PresharedKey` zeros mean none, as in WireGuard), a value given twice, and any unknown key: other keys can mean another protocol, whose tunnel would never come up. Passed over, and said:
  IPv6 entries, names under `DNS`, a second IPv4 `Address`, an `MTU` over 1,420 (1,420 is used), no `DNS`, and
  `ListenPort`, `FwMark`, `Table`, `SaveConfig`, `ExcludedApplications` and `IncludedApplications`. An error names the line and never what is in it.
* An `Endpoint` on this machine (`127.0.0.0/8`) is taken, since some networks let a tunnel through only by way of a relay
  program. Setup says what that means: Sift then sends only to that program, and what the program sends, and where to,
  is outside Sift's control.
* Setup copies the file as it is to `tunnel.conf` in the data directory, owner-only, and shows the lines `sift.toml` needs. It
  asks before it replaces a tunnel that is there, does nothing while Sift runs, and leaves the original, saying that it
  still holds the key. It sends nothing, so it cannot say whether the tunnel works.
* Costs of a TCP stack of Sift's own: smoltcp has no selective acknowledgements or timestamps (little matter
  for 4 MiB at most); hostile segments reach a younger stack than the OS's, so it is fuzzed (15) and lives in
  the crawler; its SYN looks like no common OS, which adds to 6.1's "recognised as a crawler". Its
  retransmission timer starts at 1 s (its source), so a dead peer costs two SYNs within the 2 s connect timeout.
* GotaTun, Mullvad's fork of boringtun, states independent audits and is MPL-2.0, which the permissive-only
  licence check would refuse (question 21.13).
* `interface` binding is per OS (`SO_BINDTODEVICE`, `IP_BOUND_IF`, `IP_UNICAST_IF` plus the address). That it
  keeps every packet on the interface when the default route points elsewhere is [HYP]; the mode is offered
  on an OS only after a capture proves it there.

* **Second guard, no extra packets.** DHT responses may carry the requester's address as the responder saw it
  (the `ip` key, BEP 42 [SPEC]). If any response reports an address inside `egress.forbid` (the owner's home
  address or prefix, optional), Sift stops sending at once and says so. It works only after the first
  packets, so it backs the binding up and does not replace it.
  * Every datagram is shown to the guard before anything else is done with it, also one that comes in during a loss of the way
    out or is thrown away unread at one. In `wireguard` mode that is what the tunnel still opens.
  * Believed is only the answer to an open question: from the address that was asked, with the id that was sent, once, within
    3 s. A refusal counts as an answer. Else a stranger who knows Sift's address and port could send guesses at the owner's
    address, one in each packet, and Sift falling silent would confirm the right one.
  * A node that was asked still has one guess for each question, and Sift falls silent for all if it is right. Whoever runs many
    nodes has many guesses. Not setting `forbid` takes that away, and the guard with it.
  * At most 4,096 questions are kept, answered ones included; the largest budget asks 1,200 in 3 s. One too many is
    not sent, and counted: an answer nobody can look at would be a hole in the guard.
  * The stop holds until Sift is started again, also when the network changes, and closes every connection. The log says that
    it happened, without the address.
* A Linux network namespace whose only route is a kernel WireGuard interface gives the same guarantee from
  the kernel, with the OS's own TCP stack, and works with `direct`. It needs root to set up and exists on one
  OS, so it is documented, not built in.

### 6.5 DNS, IPv6, bootstrap

* Sift never calls the system resolver. Bootstrap entries are `ip:port` or names. A name is resolved only
  through the egress: in `socks5` mode by a domain-typed destination, so the proxy looks it up (the answer of a node
  asked by its name says from which address it comes, a stranger's claim that has to pass the address filter),
  otherwise by Sift's own A query to
  `egress.dns` (in `wireguard` mode the config's `DNS`, inside the tunnel), which is then required. Without it,
  names are refused. The tunnel and `direct` share one piece of code for it, and one set of tests. Each server has 2 s and
  the list is gone through twice, each time with another id and another source port. The question goes over UDP alone: an answer
  marked as cut short counts as none, and the next server is asked; one over 2,048 bytes is not read, nor one that lacks
  a record it promises. Aliases are followed in whatever order the records come. An address in an answer is a stranger's claim and
  passes the address filter like any other; when none is left, the name counts as one without an address.
* The hosts of rows 8 and 9 are looked up in the same ways, once for each connection and never kept. In `socks5` mode the proxy gets the
  name, and with it the port 443, and which address it chose is its word alone: that the host is the right one shows by its certificate.
* After the first run, start-up uses the node cache (`nodes.bin`: up to 2,000 DHT node addresses) and asks no
  DNS at all. The bootstrap list is used only when no node is known, or when for 60 s nobody answered anything, or a
  machine that was off for a year could never start again (with 2,000 dead nodes in the cache it takes more than 10 minutes to come to full speed); and when 10 minutes after the start or later the known nodes are of fewer than 256 /16
  networks. Then they can all be of one gang, which answers, so that nobody would be missed. **It is asked for seldom:** after the first time there is a pause of 1
  minute before the next, then of 2, 4 and so on up to 1 hour, so 9 times in an outage of 4 hours. The pause is short again only
  when nodes of 8 /16 networks have answered since, so that one stranger cannot shorten it, and not before 2 hours after the last pause was over: a way
  out that was up for 10 s and down for 70 s in turn had it asked for every 2 minutes before, and 10 times in 6 hours with this.
* **A loss while the names are being looked up** is no attempt: nobody could answer. So the list is asked for again when the way out is back, unless a node answers first, and the pause does not grow. Otherwise a first start on an
  unsteady line sat idle for up to an hour. From the loss on there are at least 30 s, so a line that comes and goes has each name asked for twice a minute at most, and only while it is lost during every look-up.
* The nodes in the cache answered themselves and are one per /24. One that a single other node named (8.2) is among them only
  if that was a known node that was asked for others, and as the first of its /16. Once there are 2,000, a new one that answered takes the place of the oldest of
  the /16 that has most of them, or of its own /16 if that has as many: one every 5 s at most, but at once if its /16 has fewer. So a crowded /16 can fill
  places that are free, and never pushes out one of a rarer /16.
* **An outage costs no node.** A node is forgotten when it was silent twice in a row, and a silence counts only if a node of another
  /16 has answered since the question was sent: otherwise it can be the way out that is silent, as when a tunnel is up and carries
  nothing. So the file is not replaced by an emptier one because of an outage. When nobody has answered for 10 s, and 10
  questions at least, nobody is asked for samples; one known node is asked with `find_node`, with a pause that grows to 30 s, until one answers.
* The same file holds the interval table: a keyed 64-bit hash of each sampled node's address, its
  next-allowed time and the day it was first heard, up to 1,835,008 entries. The time is reckoned from the day's clock when the
  file is written, since the clock of a run can stand still while a machine sleeps. The file is sealed with `install.key`: one
  that was changed, cut off or made under another key is refused whole. A day's clock that is turned forward between two runs shortens
  the waits that are left by as much; one that is turned back lengthens them, to 6 hours and 23 minutes at most. The same hash is its key in memory. An address
  has at most four places in it (8.4). When it is full, sampling waits for entries to expire; none is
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
  node's limits. Limits are kept by Sift per address, not per id and not per port (8.4), and the BEP 51 `interval`
  survives a restart through the node cache.
* **Source port:** chosen by the OS per run.
* **Peer id:** 20 random bytes per connection, no client prefix.

### 6.7 Unasked requests

One kind: the rule-set check, once a day (plus up to an hour of jitter), a conditional GET of a fixed URL on
the project's release host, every redirect checked against a fixed list of hosts, size and time capped, signature
verified before use, through the egress only and never before one is chosen. Reason: a stale rule set harms
goal 1, and goal 1 outranks goal 2. `rules.auto = false` turns it off; `sift rules update` and
`sift rules import <file>` do it by hand. Program updates are never automatic.

What is there of it is the fetch itself, for this and for updates. The schedule, the switch, the commands, the comparison of versions and the writing are #66,
and nothing asks for a file until then. Without a way out the crawler answers every wish with "no way out".

* **Where to:** HTTPS only, to a host and path written in the program. A redirect can choose one of the three hosts of row 8 and
  nothing else: another host, another port, an address, `http` or a form that programs read differently ends the fetch, and
  so does a fourth redirect.
* **TLS** 1.2 or 1.3, by `rustls`. The certificate has to be for that host, valid now, and from an authority on Mozilla's list as it
  was when Sift was built: the crawler can read no file, so the system's list is out of reach, and one that the owner or his company added
  there does not count. Nobody is asked whether a certificate was taken back, since that would be a packet to one more party.
  TLS hides which file is asked for and keeps others from handing out an old or a wrong one unnoticed. That a file may be
  used, only its signature says.
  * *A wrong clock* breaks it. On a machine whose clock is far off no certificate is valid, and every fetch fails with "certificate"; one
    that is turned back takes a certificate that has expired since. Sift asks nobody for the time.
  * *Any authority on the list* can make a certificate for these hosts. Sift does not look whether it is in the public logs (Certificate
    Transparency), nor does it hold the hosts to authorities of their own. Whoever has such a certificate and stands on the way learns which
    file is asked for, and can withhold it or hand out an older one that was signed. He cannot change what is in it: that is under
    the signature, and an older version is refused (4.9).
* **No link between two fetches.** Each connection serves one request, and all that TLS draws is drawn anew: no ticket or session is kept or
  asked for. No cookie, no referrer, nothing from the environment (a proxy named there is not used).
  Sift sends back no mark the host gave: an `ETag`, or the second in a `Last-Modified`, could be made for one install and
  recognised from another address. It asks with a day of its own choice instead, "if newer than midnight of that
  day". The host learns that day. It should be the same for all who look daily, so #66 has to take it from the date of the last look and not from an
  answer, two days earlier for clocks that differ, and ask without one now and then.
* **A lost way out** ends the fetch at once, also when it is back a moment later, and between two redirects. Nothing is
  tried again by another way.
* **The log** gets one of a closed list of reasons. No header, path or byte of an answer has a place in it.

### 6.8 Passive listening: decided

Other nodes sometimes send queries to Sift's port despite the read-only flag. Decision: Sift parses them and
takes any info-hash in a `get_peers` or `announce_peer` as a candidate, and answers nothing. It costs no
packet. Sift does nothing to attract such traffic. The volume is expected to be small [HYP; counted in
stats].

Anybody can send such a question, under any address, and name any hash. So a hash that is known only from one waits in a short
line of its own, 256 at most, and one question in four of the lookups is about these, which are one in 16 of all (8.2). At 200 questions a second that
is about three. When 256 wait, further ones are left out, so somebody who sends many keeps those of others out. Each is looked up once a day, and at most 4,096 a day; when nobody has peers
for it, or those named have nothing, that is no failed round of the retry filter: otherwise two packets would keep Sift from a torrent for a day. A question alone changes
nothing for a hash that nodes sample: it is then asked about like any other, with its lookup. Only once others were asked because of a stranger does that day bring no second
lookup, and then only nodes that sample the hash are asked. So the bound of 8.4 on who learns of a hash holds.

## 7. Metadata

Names and paths are hostile input: arbitrary bytes, any length, control characters, bidirectional overrides,
path traversal, terminal escapes, HTML. Sift never uses one as a filesystem path, never prints one to the
console or log, stores a cleaned UTF-8 form, and returns them only as JSON strings. A client that renders
them must treat them as text.

| Field | Source | Stored | Notes |
| --- | --- | --- | --- |
| info-hash as sampled (20 bytes) | DHT; must equal the info dict's SHA-1 (v1) or its SHA-256 truncated to 20 bytes (v2) | yes | key; a hybrid found under both hashes is one record |
| info-hash v2 | SHA-256 of the info dict, computed locally | yes, for v2 and hybrid | whether v2 hashes appear on the DHT is not stated in BEP 52 [UNK] |
| `name`, `name.utf-8` | info dict | cleaned; raw bytes not kept | `name.utf-8` where there is one, else `name`. The filter reads both, and the same for `path`. Of the spelling that is not kept, the record says only what kind of file it makes it, if that is another, and whether it had marks for direction (5.2) |
| `length` or `files[]` (`path`, `path.utf-8`, `length`) | info dict | yes, compressed | |
| `file tree`, `meta version`, per-file `pieces root` | info dict (v2) | paths, lengths; roots only as file identities | |
| `piece length`, piece count | info dict | yes | the `pieces` string is not kept |
| file identities (5.1) | derived from `pieces root`, or from `pieces` for an aligned v1 file | 128-bit digests, for at most 64 files; the hash of a whole file in two cases; whether the halves of a hybrid were seen to differ | for families, campaigns and 4.11 |
| `private` | info dict | yes | a private torrent met on the DHT is stored and marked |
| `source`, `publisher`, `publisher-url` when inside the info dict | info dict | cleaned strings, capped | |
| per-file `attr`, pad files, symlinks (BEP 47) | info dict | flags | pad files left out of the list and the counts: only what fills a gap (shorter than a piece and up to the end of one) **and** has a name that programs give to padding, `.pad/<number>`, BiglyBT's `.pad/<number>_<size>`, `.____padding_file/<number>` of older libtorrent, or BitComet's `_____padding_file_<number>_…` without a file type at its end. Any other file marked or named so is kept and flagged, since clients that ignore the mark download it as an ordinary file |
| `md5sum`, `sha1`, `ed2k`, `filehash` | info dict | only whether one matched a local hash set | uploader's claims |
| `similar`, `collections` (BEP 38) | info dict | counts only | |
| other keys | info dict | cleaned key names only | never values; with more than 16 the torrent is refused |
| total size, file count, largest file, depth, extension histogram | derived | yes | the 32 most frequent extensions |
| content type guess (video, audio, book, software, archive, image, other) | derived | yes | by extensions and size shares |
| title, year, season/episode, resolution, codec, release group, language hints | derived from names | yes | guesses; marked as such in the API. Seasons only for video. Years from 1900 to 2035, since a later number is mostly part of a title ("Orbit 2077 1080p") |
| family keys: main file identity; (title key, size) | derived | yes | exact and likely families (8.7) |
| risk score, signals, labels of 5.4 | derived (5) by the keeper | only a copy in the index, with the number of the rules | worked out from the record (5.2) and, for 5.3, from the rows of the others in the store |
| metadata size, format (v1, v2, hybrid) | derived | yes | |
| first seen, last seen, times sampled, distinct sampling nodes | observed | yes | Distinct nodes are told apart by address, in memory, until the torrent is fetched, and up to 16. After that a sighting only counts as sampled once more: to tell its node from earlier ones would take an address kept with the torrent (10.1) |
| peers returned by `get_peers` | observed | a count only, with time | how many addresses one node named, 50 at most in practice. A claim of that node and no count of the swarm. There are no estimates of seeders and leechers (8.3, H2) |
| peer and node addresses | observed | **never** stored with a torrent; peers never on disk at all | |

**Cleaned** means: bytes that are not UTF-8, control characters, and a `/` inside a part of a path become U+FFFD; tabs
and line ends become spaces; characters that turn the direction of text, and invisible ones except the two joiners,
are left out (fillers, variation selectors and tags among them). Whether there was a mark for direction, one that hides the ending (5.2), or a control character is kept for 5.2, for the name and for each path. Where the cleaned text differs from the
bytes received, the filter reads both (4.1).

**Allowed**, as BEP 47 has it: a symlink without `length`, which counts as 0, and a padding file without `path`, if it is
marked and fills a gap.

**Refused as ambiguous**, because two programs could show two different names or lists: a key that Sift reads there
twice; a name that is in one directory of a v2 tree twice, as a file and as a directory for instance, or out of the
order BEP 52 demands; both `length` and `files`; a v2 file that is also a directory; a hybrid whose two lists differ, padding that is kept included; a number of piece
hashes that does not fit the lengths; a `meta version` Sift does not know.

**Cannot be obtained this way:** trackers, comment, creation date, "created by", web seeds, the top-level
encoding (all live outside the info dict, which is all `ut_metadata` yields [SPEC]; Sift does not look for
trackers any other way, and a client given the magnet finds peers through the DHT); who uploaded it; where
it was published or its category there; true swarm counts; whether the content matches the name; anything
about the content itself.

## 8. Speed

### 8.1 What limits a crawler

Three limits. All the arithmetic is [EST] from the inputs named.

**Discovery is capped by the network, not by the budget.** libtorrent's defaults give at most 20 samples per
answer and a sample interval of 21,600 s (its settings reference). If `Ns` nodes answer BEP 51, asking each
once per interval takes `Ns / 21,600` queries a second. `Ns` is [UNK]; the 2013 count was about 20 million
nodes of every kind [PAPER]. For `Ns` = 2,000,000 that is 93 queries a second and 1,852 samples a second, and
a faster crawler finds nobody new to ask. For 10,000,000 it is 463, over the hard maximum: the budget binds.

**One sweep sees most of what can be seen.** With `D` live hashes, a node holding `num` returns 20 of them,
so a hash is missed by all its holders with probability about `exp(-20 x Ns / D)`; replication cancels out
(holders are `r x Ns / N`, mean `num` is `D x r / N`). `D` = 20 million, `Ns` = 2 million: 86% in six hours,
98% in twelve. `D` = 40 million: 63%, then 86%. `D` is [UNK].

**The interval table bounds that sweep.** Of 2,000,000 nodes it holds 1,835,008, so at most those are asked in six hours: 84% instead
of 86% for `D` = 20 million (a table of 1,000,000 would show 63%). Addresses that never answer take places too, for an hour each.

**Peers are the bottleneck.** One author found about 83% of TCP connects never completed and 15% failed at
the handshake, and more BEP 51 workers raised queries 44% and metadata not at all [SELF]. Another got 840
successes against 7,942 failures [SELF]. Model: attempts a second = slots / mean time a slot is held. With
128 slots, a 2 s connect timeout and 1 s for anything that connects: 128 / (0.83 x 2 + 0.17 x 1) = 70
attempts a second. At the first author's 2% success that is 1.4 torrents a second; at the second's 9.6%,
6.7. So the 4.7 a second below need 6.7% of connects to succeed (4.7 / 70), and the choice of peer matters more than
anything else in this section.

The model holds in the simulator within a tenth, which a test checks: with 83 dead peers of 100 and a fixed wait of 2 s it had 74.6 attempts a second,
where the model gives 70.8 for the 81% that did not connect. With H12 (8.3) the wait is shorter, and the same 128 connections made 164 to 168 a second there
[simulated]; that number follows from the simulator's round trips and dead peers, which are made up.

**The UDP budget binds first at defaults.** A budget of 200 queries a second gives about 190 in the mean, since the send rate
has slower rounds (H4, 8.4; simulated). Per resolved torrent Sift sends about `1.1 / y` queries (one `get_peers` and a
share of a sample query per candidate), where `y` is the share of candidates that end up resolved: 40 needs `y` of
2.75% with no fallback lookups at all. Published runs imply 0.8% to about 10% [SELF, ratio EST]. This target is the
one most likely to be missed. The ceilings at the defaults [EST]:

| What | At most | From |
| --- | --- | --- |
| Queries a second | about 190 | the budget and its slower rounds |
| New hashes asked about a second | about 170 | 190 / 1.1 |
| Connections tried a second | about 70 with a fixed wait of 2 s, more with H12 | the slot model above |
| Info dicts a second | about 4.7 | 190 / 40, which is 2.75% of 170 |

They do not all hold at once. To ask 1,835,008 nodes in six hours takes 85 of the 190 queries, which leaves 105 for
`get_peers`: with the widest sweep it is about 105 hashes and 2.9 dicts a second.

**A fetch needs three round trips, not more.** Connect; both handshakes sent in one flight and both answers
back; up to 32 pieces asked for at once (the count follows from `metadata_size`), which is all of a dict up to
512 KiB. Asking one at a time costs 3 plus the piece count, typically 1 to 4. At 150 ms a round trip that is 0.45 s
against up to 1.05 s: small beside dead peers, and free.

**A larger dict: at most 32 requests unanswered,** the next with each piece that arrives. Transmission holds 64 and
rejects the rest at once, which would end the fetch of every dict over 1 MiB; it answers what it holds every 0.5 s.
libtorrent answers about ten at once and the rest at ten a second. With 32, a dict of 4 MiB takes 4 to 8 s from the
first and about 11 s at most from the second at 0.3 s a round trip [EST, from their sources; never measured]. One of
16 MiB takes the first 16 s or more, over the limit of 13.

### 8.2 Pipeline

| Stage | Work | Queue out | When the queue is full |
| --- | --- | --- | --- |
| A discover | `sample_infohashes` walk, one RPC per node (the target does not change the samples, so each RPC both samples and walks [SPEC]) | candidates, 50,000, and 128 of one /24 | the /16 with the most loses its worst |
| B dedupe | what waits, is asked about or is fetched; do-not-fetch set, stored-hash filter, retry filter | to C | n/a |
| C peer-find | `get_peers` to the sampling node; budgeted lookup as fallback, 4,096 of which wait | ranked, 5,000 with the questions under way | C asks nobody until one is fetched, so none is dropped |
| D rank | order by expected success: which torrent (below), and which of its peers (H3) | to E | n/a |
| E fetch | connect, handshakes, size check, pieces, hash check | verified dicts, 256 | fetch workers wait |
| F parse, filter, derive | one dict at a time, on the one thread it has | records, 1,024 | F waits |
| G write | single writer, group commit | n/a | n/a |

Rules that keep it from deadlocking (a known failure of bounded queues with feedback loops in another
crawler's issue tracker): the graph is strictly forward; no stage ever sends to an earlier one; A to D drop
instead of blocking, since candidates are replaceable; only E to G block, since a verified dict was paid for.
Feedback (reputation, rate control) travels as shared counters, never as queue messages. A to F run in the
crawler and G in the keeper; the pipe between them (3) is F's queue.

**One loop runs A to D** and everything that is sent as a datagram, on one thread; the workers of E are tasks beside it, and F
has a thread of its own, on which it reads one dict at a time. The loop never waits for E, F or the pipe, so packets are taken in all the time. Counts,
sightings and the node cache go to the pipe once a minute through a task of their own; while that one waits for a slow keeper they are added
up, for 131,072 hashes at most, and more are left out.

**G has a queue of its own in the keeper**, of 64 MiB, between the pipe and the one thread that writes the store. A commit can take seconds and a full disk is tried for a minute (4.9);
meanwhile refusals, events and the last message are read on. When it is full the pipe waits, and with it F and E, and nothing is thrown away. Only a Sift that is
ending waits for no room there: what is left out was never told as stored, and is met again. The one thread filters each record again before it stores it (3). After the end was said it begins with no record later than the time that is left for the disk (4.4), and with
none after 1 s if that is less; one that it did not read, or that came when there was no room or no writer any more, is wiped, neither stored nor marked, and met again. The node cache needs no room, and one waits at most: the newest. When the store could not be saved for a minute, Sift ends and says why, as with refusals.

**Shutdown order:** stop A and C (no more UDP); close E's connections with a 2 s deadline; F reads for a moment longer (below); G commits
what was refused, then the store as it is, then filters what still waits and commits that, then what the writer refused meanwhile, then writes the node cache, and then has the thread of the index stop; exit. The index comes last since it loses nothing: it commits what it has taken over, and the next start goes on from there. It is
waited for no longer than what is left of the 10 s for the store, and 1 s at least. After that the process ends without it, also in the middle of a purge or of a
follow, which on a disk that stood still took 35 s (5.3); that is as the hard kill below. One sync that is under way cannot be called off, though: a system may keep the
process until its disk has answered. On loss of egress, A, C and E stop at once and
F and G drain. After it everything goes on by itself, but for a tunnel on Linux whose machine has another address (6.4, #128): open questions are forgotten and count against nobody, the rate starts anew, and names of the list that were being looked up are given up and asked for again (6.5). If a loss was over before
the loop looked, it counts as one all the same. The way out itself is opened again every 10 s if the system refuses it at the start. The store commits every 10 s if there is anything to commit, or sooner when 16 MiB wait. A record that is slow to filter (3) makes a commit later by as long as it takes, since one thread does both. A hard kill loses at most the last group commit and never leaves the index ahead of the store
(at the next start the index goes on from the mark in its last commit, 8.6). The index follows every 30 s in a thread of its own, which reads what the store has committed; the thread that writes the store tells it
nothing, and passes on what the index says that it has, and what the log has to say of it.

**F at the end.** 64 MiB of dicts can wait for F (8.4). The three kinds that were tried, of 4 MiB each and all allowed by the limits of 13, took 185, 258 and 611 ms to read and filter [measured, release build, one machine],
so 64 MiB of them take 3 to 10 s, and the review of #24 reckoned with up to 38 s for the worst [EST]. Names full of signs take longer than that with rule sets made to be slow: 3 to 9 s for one dict (3), so 1 to 3 minutes for 64 MiB of them [EST]. For those the 38 s below are too low. The keeper waits 10 s for the crawler, and 3 s when Windows shuts down (3). So after a stop F begins no dict later than 1 s, and waits for the one it is reading until 2 s
at most. The rest is given up: wiped, not stored and not marked, since nobody knows what it is, and met again. A thread that is still reading after the 2 s cannot be halted; it has nobody to tell and ends with the process, which does not wait for it, and
its dict is then not wiped but goes with the memory of the process. The node cache goes out behind this, whatever waited. Time in which the keeper is slow to take what F hands over counts too. Only a stop has this limit: after a loss of the way out F reads all that is there.

**Dicts that take long, while Sift runs.** F reads one after the other, so whoever sends such dicts holds up the others. What bounds it is that he has to send them: F gets through 6.5 MiB a second of the slowest kind above, and 1.7 by the 38 s, so to keep it busy
takes 14 to 55 Mbit/s without a pause, and each torrent is read once, whether it is kept or refused. No other dict waits for more than what is there before it, so 38 s: that is 64 MiB at most, and half of that in dicts over 512 KiB, and the turns by /16
(stage C) decide whose torrents are fetched. The workers wait meanwhile, and A to D go on. Nothing is lost by it but time.

**The walk of stage A.** A node waits to be asked in one of three lists. In the first are those that two others named, from
different /16 networks, those that answered in an earlier interval, and the first ones of a run. In the second are those that one other
node named. In the third are those apart: a known node named them when it was asked for others. The first list goes first, then the second. A chain
in which each node was named only by the one before it ends after two steps,
once 500 nodes are known to answer or 5,000 were asked, whichever is first: naming costs nothing, so a host can invent nodes, or have many that name
each other. A node that answered before goes first, but no chain begins anew with it. The lists hold 65,536 nodes together and 4 of one /24; when they are full, one of the first or third takes the place of the latest of the second,
and others are left out. When all are empty, a known node is asked with `find_node` for a random target. Its /16 is drawn first,
each as likely, and then the node, so that 1,500 nodes of eight /16 have eight voices. That is done once a second, and up to 60 times a
second while that brings new nodes. That is also how a run goes on after a restart, when every known node has its interval still
running. Within a list, whoever came first goes first (H10).

**Who may say how much.** In a DHT of millions far more nodes can be asked than there is time for, so whoever names most decides who is asked. Three
rules see to it that this goes by how many addresses somebody has, and not by how often he wants to be asked:

* A node that wants to be asked again before 6 hours are over is asked, and its hashes are taken, but the nodes it names count once in 6 hours.
  65,536 such nodes are remembered; while the table is full, what others of that kind name does not count.
* All nodes of one /16 together may name 256 new nodes a minute. In the runs below this changed nothing; it is there for a /16 in which all 65,536 hosts answer. An honest node that shares its /16 with a host that uses this up is
  still asked, but what it names is lost for that minute.
* One question in 16 goes to the third list, or to a known node that is asked for others when that list is empty; if it cannot be sent at that moment, the next one that can. Whoever fills the
  first two has no part in it.

Measured with 2,000,000 honest nodes, 40% of which never answer, at 200 queries a second, from minute 10 to 30. The hostile
hosts answer at four ports each, want to be asked again at once, and name their own nodes and invented ones:

| Hostile hosts | Share of queries to honest nodes without the rules | With them |
| --- | --- | --- |
| none | 100% | 100% |
| 240 in one /16 | 5.0% | 99.8% |
| 960 in one /16 | 0.0% | 99.3% |
| 240, each in a /16 of its own | 0.3% | 98.8% |
| 960 in 240 /16, which agree on whom they name and name 15 of their own | 61.8%, and in number a seventh of what it was | 98.4% |
| 3,600 in 240 /16, the same | 53.8%, and in number a tenth | 96.7% |
| 240 /16 with 3,840 hosts each, all of which answer | 0.0% | 67.6% to 97.7% by the seed (six of them), and in number about half of what it was or more |

Hosts that have a /24 each can all be known, so they were measured apart, over six seeds, and name each other so that each is soon named from two /16.
Before a crowded /16 had to make room for a rarer one (6.5) such a gang could hold three quarters of the known nodes:

| Hostile hosts | Share, one host in a /24 | Share, up to 15 in a /24 | Number, of what it is without them |
| --- | --- | --- | --- |
| 2,000 in 8 /16 | 98.0% to 99.8% | 97.8% to 99.9% | 95% or more |
| 1,980 in 60 /16 | 99.1% to 99.6% | 99.5% to 99.9% | 99% or more |
| 3,600 in 240 /16 | 95.6% to 97.4% | 96.2% to 97.5% | 95% or more |

A node cache of 2,000 nodes of which 0, 5 or 20 are honest and the others of 8 or 60 /16 is left behind: honest nodes get 71% of the queries or more in the first half
hour and 99% or more after it (5,000,000 honest nodes). With none it takes the bootstrap list (6.5), whose nodes must be honest.

What is left:

* Whole networks in which everybody answers. Whether some of them are among the first that are known is luck, and it lasts.
* A file full of hosts of 256 /16 networks or more, none of them honest. The bootstrap list is not asked for then.
* With 200,000 honest nodes there is time to spare, and hostile hosts get some of it: up to 42% of all queries, while the honest nodes are asked as often as
  without them.
* Voices by /16 weigh a host that answers for a whole /8 as much as a DHT whose nodes are all in one /8, as they are in the simulator. There such a host
  brings a sweep from about 6,000 questions to as many as 57,000, all in time to spare: every node is still asked once, and as many hashes are found. When a /16 counted for up to 4 or
  8 of its nodes this was cheaper, but in 4 and 10 of 12 runs with a gang among 200,000 honest nodes the walk stopped at two thirds of them.
* An address that was invented can be somebody's machine. 256 addresses that a gang names again and again get 23 packets a minute together at most, and 8 each in two
  hours.

Measured in the simulator (4,000 nodes of every kind, 63% of which give samples; 200 queries a second, 10 minutes) against the formula of
8.1:

| Hashes | Formula | Found |
| --- | --- | --- |
| 23,013 | 88.6% | 88.2% |
| 46,030 | 65.7% | 64.8% |
| 92,010 | 42.6% | 41.9% |

**Stage B.** A hash that waits, is being asked about or is being fetched is not taken twice; another node that samples it is
counted, and may be asked as well (below). The do-not-fetch set comes before the stored-hash filter: of a refused hash nothing is said, not even
that it was met. A hash can be refused while it waits, with the other hash of a hybrid for one, so each is looked at again before a question
about it and before it is fetched. One that is stored was met once more (7: last seen, times sampled), and that goes to the keeper.

**Stage C: who is asked, and in which order.** Hashes, nodes and peers can all be invented at no cost, and each invented one costs Sift
questions and connections. So, as in the walk, nothing goes by how much somebody says:

* **The /16 networks take turns.** Next is the network that had the fewest questions lately (what it had counts half after 10 minutes), and of
  its hashes the first one of each /24 before the second of any, the newest first among equals. Hashes after the 20th of one answer, which is what libtorrent gives at
  most, and those of a node that gives samples again within 6 hours, come after those of all others.
* **The torrents to fetch are ordered the same way**, by the /16 of the node that named the peers. Of one network those with more peers go first, but
  more than 3 count for nothing, since invented ones are free. With that rule in place it made no difference whether 1, 3 or 8 counted.
* When the queue of hashes or of lookups is full, the /16 with the most in it loses its worst, whether that rests or is ready. Nobody else loses anything.
* **The walk's part.** The walk has one question in four, and more when nobody else has one. While the hashes that wait are of fewer than 2,048 /16 networks it has three
  in four: whoever answers first after a start would otherwise fill the search for peers before others are heard. It costs an honest crawl of 30 minutes 1% to 4%
  of its torrents, all of them in the first five. It ends after an hour at the latest, since a DHT can be small.
  The hour begins with the first answer, and anew after the way out was lost: who answers first is then as much a matter of luck as after a start.
* A lookup has one question in 16, and more only when neither the walk nor a sampler has one.
* **Enough is enough.** While 5,000 torrents wait to be fetched, counted with the questions under way that may each bring one more, stage C asks nobody. So it asks as many questions as
  are needed for those that are fetched, and nothing that was found is dropped. After the hour above the walk then asks no two in a row either: at 20 fetches a second that is 46
  questions a second. **Within the hour the walk is not slowed**, and asks about 190 a second, inside the budget. That reaches other people's nodes for hashes there is no time for, and it is
  what gets Sift past a gang: 3,600 hosts, a /16 each, kept 95% of the walk and more for the half hour that was measured when it was slowed from the start, and so did 9,472.
* **Up to four nodes that sampled a hash are asked in a round**, each of another /16, those of the least busy networks first. They are asked before any
  lookup, and also when the peers that one of them named turn out to have nothing. A round in which no fetch failed has failed only when all that are known were asked. When more than four sample it, the one whose
  network has the most waiting is left out. One whose /24 has its 128 places already is passed over, and if no other is left the hash is let go. That is no failed round, **unless a fetch failed in it**: then it counts, however it ends, or a dead torrent
  would be fetched with every sighting. So an honest node whose /24 is full does not protect its torrents.
* A lookup begins with the nodes the sampler named, or else with 4,096 nodes that answered in this run, at most 32 of a /16. It takes the
  nearest six of an answer, asks at most three of them, and nobody twice of one /16. So whoever invents nodes right beside a hash gets
  three of its eight questions and not all of them.
* One /16 gets at most 256 questions a minute from stage C. A node that somebody named and that did not answer is left alone for an hour, also about other hashes;
  131,072 of these are remembered, and while there are more only samplers are asked.
* Of a torrent 32 peers are kept: 4 ports of an address and 4 addresses of a /24 at most.
* Silence counts against a node or a torrent only when somebody else answered after the question. Otherwise it is the way out that is silent, and the round is
  given up without counting.
* One call moves at most 64 hashes from ready to resting and back, so it takes well under a millisecond, whatever waits.

Measured with 2,000,000 honest nodes and 20,000,000 hashes, up to 200 queries a second and 20 torrents taken a second. A model without packets.
Half of the swarms have one peer that is named, a quarter three, an eighth five, and so on. All of the gang answer, at four ports of each host, want to be asked again at once, and name
50 peers that do not exist for every hash. The share of the torrents taken whose peers exist, in windows of five minutes from the start, the lowest and highest of eight seeds:

| Hostile hosts | 0 to 5 | 5 to 10 | 10 to 15 | 15 to 20 | 20 to 25 | 25 to 30 |
| --- | --- | --- | --- | --- | --- | --- |
| none; 240 in one /24 or in one /16 | 100% | 100% | 100% | 100% | 100% | 100% |
| 240, a /16 each | 89 to 98% | 96 to 98% | 97 to 99% | 97% | 96 to 97% | 96% |
| 960 in 64 /16, a /24 each | 85 to 97% | 100% | 99 to 100% | 99 to 100% | 99 to 100% | 99% |
| 2,000 in 40 /16, a /24 each | 89 to 95% | 100% | 100% | 100% | 99 to 100% | 99 to 100% |
| 3,600 in 240 /16, a /24 each | 66 to 87% | 97 to 100% | 96 to 100% | 97 to 100% | 96% | 96% |
| 3,600 in 240 /16, 15 to a /24 | 75 to 91% | 97 to 100% | 96 to 98% | 98 to 100% | 96% | 96% |
| 2,400 in 800 /16 | 51 to 65% | 100% | 93 to 100% | 87 to 94% | 87 to 89% | 87 to 95% |
| 61,440 in 240 /16, a /24 each | 54 to 74% | 92 to 96% | 95 to 96% | 95 to 98% | 96 to 99% | 96 to 100% |
| 240 whole /16, of which honest nodes know 960 hosts | 94 to 100% | 92 to 99% | 96 to 99% | 96 to 98% | 96 to 99% | 96 to 97% |
| 240 whole /16, all known | 50 to 57% | 92 to 95% | 91 to 92% | 93 to 96% | 94 to 96% | 92 to 96% |
| 3,600, a /16 each | 7 to 24% | 84 to 89% | 58 to 69% | 81 to 90% | 47 to 59% | 65 to 83% |
| 9,472, a /16 each | 2 to 15% | 9 to 15% | 40 to 43% | 9 to 13% | 68 to 76% | 37 to 39% |

The last two rows, and the walk's part that goes to honest nodes, for the second half hour:

| Hostile hosts | 30 to 35 | 35 to 40 | 40 to 45 | 45 to 50 | 50 to 55 | 55 to 60 |
| --- | --- | --- | --- | --- | --- | --- |
| 3,600, a /16 each | 57 to 68% | 56 to 70% | 64 to 68% | 59 to 72% | 50 to 70% | 70 to 88% |
| 9,472, a /16 each | 72 to 78% | 33 to 34% | 78 to 81% | 34 to 36% | 78 to 81% | 33 to 34% |
| 3,600, a /16 each: the walk | 68 to 70% | 70 to 72% | 70 to 73% | 71 to 74% | 72 to 75% | 73 to 76% |
| 9,472, a /16 each: the walk | 58 to 61% | 60 to 62% | 60 to 65% | 63 to 65% | 63 to 67% | 65 to 68% |

The swings have the ten minutes after which what a network had counts half, and are probably due to it; that was not tested. After the hour both rise, to 95% or more from minute 85 on (one seed, two hours).

The share of stage C's questions, and of the walk's, that go to honest nodes for the same:

| Hostile hosts | Stage C: 0 to 5 | 5 to 10 | 25 to 30 | The walk: 0 to 5 | 5 to 10 | 25 to 30 |
| --- | --- | --- | --- | --- | --- | --- |
| 240, a /16 each | 90 to 99% | 96 to 98% | 96 to 97% | 84 to 94% | 97% | 96 to 99% |
| 960 in 64 /16, a /24 each | 92 to 97% | 95 to 98% | 99% | 56 to 77% | 99 to 100% | 99 to 100% |
| 2,000 in 40 /16, a /24 each | 90 to 93% | 96 to 97% | 99% | 31 to 43% | 99% | 99% |
| 3,600 in 240 /16, a /24 each | 63 to 81% | 91 to 94% | 96 to 99% | 5 to 17% | 82 to 93% | 97 to 98% |
| 3,600 in 240 /16, 15 to a /24 | 82 to 90% | 87 to 90% | 94 to 95% | 36 to 61% | 72 to 80% | 92 to 94% |
| 2,400 in 800 /16 | 59 to 65% | 92 to 96% | 87 to 88% | 18 to 30% | 91 to 93% | 93 to 94% |
| 61,440 in 240 /16, a /24 each | 49 to 69% | 79 to 85% | 95 to 96% | 2 to 6% | 3 to 4% | 87% |
| 240 whole /16, of which honest nodes know 960 hosts | 93 to 100% | 87 to 99% | 90 to 98% | 73 to 100% | 19 to 100% | 76 to 100% |
| 240 whole /16, all known | 47 to 52% | 74 to 82% | 89 to 90% | 2 to 3% | 2% | 35 to 36% |
| 3,600, a /16 each | 7 to 28% | 88 to 90% | 85 to 90% | 2 to 11% | 60 to 64% | 67 to 69% |
| 9,472, a /16 each | 3 to 22% | 23 to 25% | 27 to 30% | 2 to 10% | 3% | 58 to 62% |

A gang that goes away after 10 minutes leaves nothing behind that lasts: with 3,600 hosts in 240 /16, 96% or more of what is taken from then on exists. How many hashes an answer has (5 or 100) made no difference. One that names 16 nodes in place of peers, all invented in one /24, got up to 83 packets a minute sent there.
That is a model of one kind of gang; an earlier measurement had 90. The limit is 120 a minute for a /24 (8.4), and stage C sends at most four an hour to an address there, one for each of its places.

What is left:

* **The first five minutes.** With 3,600 hosts in 240 /16 a seventh to a third of the torrents taken in them are invented, and with whole networks up to half. A start begins anew each time, since only the nodes are kept (6.5).
* **Hosts in thousands of /16 networks.** Turns by /16 weigh a network with one host as much as one with a thousand. 3,600 hosts, each in a /16 of its own, against the honest
  nodes' 7,812 leave 7% to 24% of the torrents in the first five minutes and 47% to 90% after them, and 9,472 leave 2% to 15% in the first ten and 9% to 81% later in the hour. Only that the walk is not slowed
  in that hour helps against them. It takes addresses in more networks than most providers have.
* The walk's own table above holds when the walk asks alone. With stage C beside it, it takes longer to get past a gang: with 3,600 hosts in 240 /16 it is
  5% to 25% honest for the first five minutes, 82% or more in the next five and 96% or more from minute 10 (24 seeds). With whole /16 networks that answer it stays low for longer (last table).
* A turn for each /16 also means that an honest network with many nodes is asked less about each of them than a small one.
* **Barring a torrent.** Two failed rounds bar a torrent for a day (4.4). For that, everybody who sampled it before the round ended has to lie, or the four places have to be taken by
  networks that have less waiting than the honest ones. 240 hosts, a /16 each, that give nothing but 2,000 torrents that exist, barred up to 11 of them in
  30 minutes (up to 6 when a round was forgotten after a failed fetch), and 24 and 32 in an hour; it was 278 to 839 of them when a lie was enough (measured before stage E, with fetches that only failed or succeeded). 60 hosts with 500 torrents barred up to 6, and 3,600 hosts with 20,000 up to 27. Torrents that only the gang has sampled so far are among these: nobody else could be asked. It can be repeated, and a later sighting by
  an honest node helps only after the day is over.

**Stages D and E: which peer, and the workers.** There is one worker for each connection of the budget (128), and it has one connection at a time. It takes
a torrent only when it has nothing to do, and tries its peers one after the other until one gives the dict.

* **The order of the peers.** First whoever gave a dict the last time, then whoever gave one and has failed once since, then those nobody knows, then those that connected and gave none, then those that
  did not connect within a shortened wait, then those that did not connect at all. Among equals the order in which the node named them stays. Only what a connection of Sift's own showed counts. After a dict
  one miss is forgiven: a good peer that somebody names for an invented torrent cannot give it, and falls behind only the other good ones; the second miss in a row puts it where its last connection does.
  So naming good peers for invented torrents does spoil them, two torrents for each peer, until they give a dict again, and a gang's own peer wastes two connections for each good dict it gives.
* **What is remembered:** 500,000 peers by address and port, in 4 MB of memory and never on disk, with no word of any torrent. A /24 has 8 places, under a key made
  per run from the same random numbers as everything else, so that a run in the simulator repeats from its seed. When they are taken, the oldest of those of least use goes, and one of less use than all of them is not taken in. So invented peers push out nobody who gave something.
* **The wait for a connection** is four times the median of the successful ones, from 0.4 to 2 s (H12). Each /16 has one voice in that median, its latest, and the last 256 of them count;
  below 32 the wait is 2 s. One attempt in 16 always waits 2 s, and the median of the last 17
  /16 networks that connected in such an attempt counts too: the longer of the two medians decides. So Sift notices that its way out became slower, since whoever connects after the usual wait is heard only there.
  With round trips that went from 80 to 800 ms the wait was right again after 7 to 9 s when busy and 13 to 15 s when not [simulated]; it takes 9 such connections, about 1,600 attempts when 9% succeed.
  A gang in many networks can bring the wait down to 0.4 s and no further, and only while the full attempts agree. With most of the 17 it can hold it at 2 s, which costs what H12 gains and no more.
  After a loss of the way out it begins anew, also when no worker had a torrent at that moment.
* **What counts as failed** (4.4): a peer that was named had its chance and gave nothing, and none was left out. A silence is a chance only if somebody else, peer or node, answered
  after the attempt began. The round goes on to the next node that sampled the hash.
* **Not to be had** is something else: a peer rests because of another torrent or another port of its address, cannot be reached from here, Sift had no room, or the torrent's time was over. Nothing is known against the
  torrent then. The next node that sampled it is asked too, or whoever is asked first could keep the others from being asked by naming one such peer. It is no failed round unless a fetch failed in it. Otherwise whoever names a good peer
  for made-up torrents would bar the ones it has. After two such rounds within an hour the hash is let alone for one, in memory only and for 65,536 hashes, so that nobody makes Sift ask about it without end; one that only a
  stranger asked for (6.8) is not among them. A torrent waits 5 s at most for a peer that rests.
* **A silence after a shortened wait** (H12) may only mean a slow peer. The peer rests as after any silence, but keeps a better place than one that was silent for 2 s. For the torrent it can be the first failed round, which bars nothing;
  in the round after a failed one every peer gets 2 s, and only that one can bar it.
* **Given up** is only what Sift ended itself: it stopped, the way out was lost, or a peer was silent while nobody else answered. No other node is asked then, and it counts against nobody.
* **A torrent has 30 s.** After that no further peer is tried; the one under way has its own 15 s, so a worker is held for 45 s at most. Without a limit 32 peers that send a piece every 2.9 s held one for 480 s.
  In the simulator limits of 10, 20, 30 and 60 s and none gave 9.5 to 9.7, 9.9 to 10.1, 9.8 to 10.3, 9.9 to 10.1 and 9.9 to 10.1 dicts a second when busy, and 2.3 each when not. So from 20 s on it costs nothing there, and 30 s leaves time for two slow peers.
* **A lost way out, or the end of the run,** closes every connection at once. Their torrents are given up, and it counts against neither them nor the peers.
* **Memory first.** The room for a dict is taken once its size is known and before a piece is asked for. Without room for 3 s the torrent is let go as not to be had, and its other peers are not tried: they would find no room either.
  Dicts over 512 KiB have half of the budget (8.4), so 8 connections that promise 4 MiB each fill it, for 15 s at most each. A gang that always has 8 such peers under way, about 40 addresses, can keep large dicts out. Small ones it
  cannot, and those are nearly all.
* **The dict** is compared with its hash as a whole before anything else looks at it. Then it waits for the filter in memory that is wiped (4.1), with its worker, if
  256 wait already.
* Of a dict that the filter refuses, the reputation of its peer hears nothing: that would be a trace of the refusal beside an address.

### 8.3 Scheduling hypotheses

Each is [HYP] with its deciding experiment. None is claimed as new; bitmagnet may already do H1. The first
test of each is the simulator, whose node and peer mix is set from M3's counts.

| # | Hypothesis | Experiment (simulator first, then one live run) |
| --- | --- | --- |
| H1 | Asking the node that sampled hash H for its peers first finds peers in 1 RPC instead of a lookup, and tells fewer nodes | UDP packets per torrent with peers found, H1 on and off. **Simulated: 1.7 questions with it and 3.9 without among 60,000 nodes** (below) |
| H2 | Ranking by peer count, times sampled and peer reputation raises connect success | connect success rate, ranked against arrival order. The part of BEP 33 is decided: no second question with `scrape=1` (below) |
| H3 | An in-memory reputation by IP:port helps, since live hosts appear under many hashes | as H2, with and without. **Simulated: with H12, 7% to 11% more dicts a second when more torrents wait than there are workers, and 14% to 15% fewer connections for the same dicts when not. Without H12 the gain when busy is weak** (below) |
| H4 | Additive-increase, multiplicative-decrease on the answered ratio finds the path's limit without a hand-set rate | answered ratio over a 1 h run; no collapse like the conntrack exhaustion one author reports at 500 q/s [SELF] |
| H5 | A second peer is worth starting only if the first has not connected within the usual connect time, and the loser is closed at once (one author measured 4 at once as 6.2% worse than 2 [SELF]) | torrents per connect: one, two at once, two staggered. **Simulated: 0% to 3% more dicts when busy, none when not. Not built** (below) |
| H6 | Refusing on the advertised `metadata_size` before fetching saves most oversize cost | bytes fetched and discarded. **Simulated: 2.5 to 5.1 times as many without it** (below) |
| H7 | Supporting encrypted peer connections raises handshake success | handshake failures by cause; decided before any work on it |
| H8 | A different allocator bounds RSS growth of the kind one author saw (166% from glibc arenas [SELF]) | RSS over 24 h per allocator |
| H9 | A peer whose address and port are also a DHT node that answered Sift accepts TCP far more often than others: it was reachable unasked over UDP, and many clients use one port for both. Costs no packet; held in memory only | connect success for such peers against the rest. **Not built**: the simulator cannot say whether it is true (below) |
| H10 | When more nodes may be asked than the budget allows, asking first where the last answers held the most hashes not seen before (per node, and per 12-bit prefix for nodes not yet asked) finds more new hashes per query than arrival order | new hashes per query, both orders, at 25 and 200 queries a second. **Simulated: 0.4 to 1% more at 25 and 0.9 to 1.5% at 200 when each node is asked once, 0.7% and 2.8% when nodes are asked again.** Not worth remembering every hash for, so arrival order stays. The simulator's hashes are spread evenly; a real DHT may differ |
| H11 | An honest node's samples lie near its own id (about 20 shared leading bits in a network of millions). A node whose samples do not is inventing or relaying them; hashes heard only from such nodes go to the back of the queue | share of such nodes; resolved share of their hashes against the rest |
| H12 | A connect timeout of four times the median successful connect, between 400 ms and 2 s, frees slots without losing peers: at 0.8 s the model of 8.1 gives 153 attempts a second from the same 128 slots | torrents lost and slots freed against the fixed 2 s. **Simulated: 2.4 to 2.6 times the dicts a second when busy, 2% fewer torrents when not** (below) |

**H1, measured** in the simulator, 10 minutes at up to 200 queries a second, the mean of three seeds: `get_peers` that arrived and were about hashes that exist, for each
torrent of which a peer was found that has it. One torrent in eight has no peers at all, so 1.14 would be the best.

| Nodes, hashes | Lost each way | H1, no lookup | H1, lookup of 8 | Lookup only |
| --- | --- | --- | --- | --- |
| 4,000, 8,000 | 0 | 1.53 | 2.13 | 2.39 |
| 4,000, 8,000 | 5% | 1.54 | 1.91 | 2.55 |
| 60,000, 120,000 | 0 | 1.32 | 1.74 | 3.87 |
| 60,000, 120,000 | 5% | 1.36 | 1.66 | 4.01 |

So H1 holds here. The lookup after it does not pay here: with it no more torrents were found in the same time, but 0.3% to 0.5% fewer among 60,000 nodes.
It stays, with one question in 16, for hashes whose node is gone and for those of 6.8; `lookups = 0` turns it off, and the first live run decides (#44).
All nodes of the simulator are of a few /16, so the walk's larger part of the first minutes (8.2) would never have ended in it, and was left out.
What these numbers cannot tell: the shares of node kinds are made up, sampled hashes never go stale, and every node that samples a hash has its peers unless there are none. If real nodes
sample hashes they have no peers of, a lookup is worth more. They compare two crawlers and predict no yield.

**H2 and BEP 33.** A second question with `scrape=1` would bring the filters from which a node's seeders and leechers are estimated. It is not worth it:

* *For the order of fetching it brings nothing.* The node counts the same peers in the filters that it names in its answer. In the simulator the two agree for
  every torrent with fewer than 50, and the order stops counting at 3. The filters know more only of swarms of 50 and more, which are first anyway. The price would be one more question for each torrent
  with peers, 1.5 to 2.5, all to the nodes that have the most to answer already (one question in 2 s).
* *As a number to show,* asked only for torrents that passed the filter, it would cost little: one packet each. But it is what one node says, once, at the time of
  the fetch; it is never asked for again (8.8), so it would be shown for months; and anybody can make it any number for his own torrent. A list sorted by it would put the liars first.

So there are no seeder and leecher fields, and nothing sorts, filters or prunes by them. How many peers were named (7) comes for nothing and is shown as that.

**H3, H5, H6, H9 and H12, measured** in the simulator with the crawler's own workers, 128 connections and seeds 1 to 5, from the lowest to the highest of them.

*Busy:* 4,000 nodes, 40,000 torrents, 100,000 peers; fetching begins after 240 s, when 5,000 torrents wait, and that queue stays full; 5 minutes are counted, from the 300th second on.

| | Attempts a second | Dicts a second | Attempts per dict | Connected |
| --- | --- | --- | --- | --- |
| neither | 71 to 72 | 3.62 to 3.87 | 18.5 to 19.7 | 8.5 to 9.0% |
| H3 | 71 | 3.74 to 4.11 | 17.4 to 18.9 | 8.1 to 8.9% |
| H12 | 165 to 168 | 8.61 to 9.45 | 17.7 to 19.4 | 8.4 to 9.3% |
| both | 164 to 168 | 9.53 to 10.52 | 16.0 to 17.5 | 8.2 to 8.9% |

*Not busy:* 2,000 nodes that all tell the truth or are silent, 4,000 torrents, 10,000 peers; everything found is fetched at once; 15 minutes.

| | Attempts a second | Dicts a second | Attempts per dict | Seconds a torrent takes, 9 of 10 |
| --- | --- | --- | --- | --- |
| neither | 9.8 to 10.0 | 2.32 to 2.46 | 4.0 to 4.3 | 9.1 to 10.1 |
| H3 | 8.0 to 8.6 | 2.32 to 2.45 | 3.3 to 3.7 | 4.9 to 5.4 |
| H12 | 9.8 to 10.1 | 2.28 to 2.41 | 4.1 to 4.5 | 4.8 to 5.4 |
| both | 8.3 to 8.7 | 2.28 to 2.41 | 3.4 to 3.8 | 2.7 to 3.0 |

* **H12 pays most.** The price is peers that take longer than the wait.
* **When the way out becomes slower** without a loss, from 80 to 800 ms a round trip, Sift gave 3.5 to 3.7 dicts a second when busy, against 3.4 to 3.7 where it was slow from the start, and 2.2 against 2.3 when not (seeds 1 to 3).
* **H3 alone is weak when busy:** 3% to 7% more dicts seed by seed, less than the seeds differ among themselves. With H12 it is 7% to 11%. It pays more the more often the same peers come up: with 5,000 peers, 4,000 torrents and no H12
  it was 31% to 43%. With H12 nearly all that was found there was fetched in time, and H3 changed the number of dicts by 2% less to 1% more.
* **H5 was dropped.** A second peer needs a connection of its own. When busy that is one less for another torrent: 64 torrents with a second peer after half the wait
  had 9.5 to 9.7 dicts a second and with two at once 9.5 to 9.8, against 10.3 to 10.5 for 128 torrents with one each. Only with connections that nobody else needed at that moment was it 0% to 3% better. These figures and those of H9 are from before the wait had its fair voices (8.2) and a kept hybrid was stored under both of its hashes, so they compare only with each other. When not busy, a second peer took 9 of 10 torrents from 2.6 s to 1.7 s, but brought
  no more dicts, and two at once brought 12% to 13% fewer with a fifth more attempts. A second sooner is worth nothing to a crawler, and it tells one more peer. (Seeds 1 to 3, as for H9; both were built for this and taken out again.)
* **H6** cut what was fetched for nothing from 40 to 89 MB down to 12 to 25 MB in 15 minutes. "Without" means a limit of 16 MiB, with which dicts over 4 MiB count as fetched for nothing.
* **H9 was dropped until there is a real number.** With a 50th of the peers being nodes too it brought 0% to 3% more dicts, and with a quarter of them, up more often than others or not, 2% fewer to 3% more.
  Whether a real node's peer accepts connections more often only the first live run can tell (#43).

What these numbers cannot tell: the kinds of peers and their shares, the round trips and how often a peer has more than one torrent are made up. They compare two ways of doing it and predict no yield.

Considered and rejected:

* **Visiting a spaced subset of nodes** so that neighbours' overlapping stores are not sampled twice. With 8
  holders each returning a quarter of its store, a spaced quarter of the nodes sees 1 - 0.75^2 = 43.8% of
  hashes and a random quarter 1 - (1 - 0.0625)^8 = 40.3%; over a full sweep, 90.0% against 86.5% for random visits with repeats [EST]. The
  gain is a few points and falls to nothing as stores grow, and the interval table already stops a node being
  asked twice. H10's ordering would get the useful part, which is about 1% in the simulator.
* **Splitting a dict's pieces across peers:** dicts are a few pieces; a second connection shows the address
  to one more party for no gain.
* **uTP and hole punching** to reach peers behind NAT: both need Sift to take part in ways 6.3 forbids.

### 8.4 Budgets and courtesy limits

Budgets are the owner's to lower. Courtesy limits protect others and cannot be loosened.

| Budget | Default | Hard maximum |
| --- | --- | --- |
| UDP queries per second | starts at 25, rises to 200 | 400 |
| TCP connections in flight | 128 | 512 |
| Metadata bytes in flight | 64 MiB | 256 MiB |
| Lookup fallback per hash | 8 queries | 16 |
| Memory | 256 MiB target for the first day, 440 MB with 10 M torrents (8.6) | n/a |

| Courtesy limit | Value |
| --- | --- |
| BEP 51 `interval` | honoured, never under 60 s, kept across restarts |
| Queries to one address | one every 2 s, plus up to 1 s at random; and per BEP 51 interval at most one sample request to a node plus one `get_peers` for each hash it returned |
| Queries to one /24 | one every 0.5 s, plus up to 0.25 s at random |
| Connections to one address | 1 at a time, and 1 s after each; after one that never came about (refused, too slow, or given up before it connected) none for 10 minutes; after one that did and brought no info dict none for 1 minute, and none for that hash again |
| Connections to one /24 | 8 at a time, and a place is free 1 s after its connection ended: so at most 8 a second to a network that refuses at once |
| New connections per second | twice the budget of connections, 300 at most |
| Attempts per hash | 2 rounds, then the retry filter (4.4): 24 hours, then 7 days |

A budget over its hard maximum is an error in the config, and the crawler refuses it once more. No key, message or
environment variable exists for a courtesy limit, and a source scan keeps it so.

**Who learns of a hash in a day.** The attempts above and the budget for lookups together bound it: the nodes that sampled the
hash, and at most two rounds of `lookups` others in 24 hours. That is 16 by default and 32 at the highest setting. The emission
check counts them (15). At most four nodes that sampled it are asked in a round, each of another /16. A round that Sift ended itself, as for want of room, is no failed one unless a fetch had failed in it, but once others than samplers were
asked the hash has no other lookup that day; the same goes for one that a stranger asked for (6.8), and for a late round (H12) after a failed one. 4,096 such hashes are remembered, and beyond that such a round counts as failed.

**Per address, not per port.** A port costs nothing, so a host could name 65,535 of them, or somebody could name them for
a host he wants to bother. But an address can be several people behind one router. So the long limits (the interval, the
rest after a failure, the hash that is not tried again) give an address four places, by port modulo 4: two nodes behind one router are mostly told apart,
and an address with every port is worth four.

**Per /24.** 250 hostile nodes in one would each be asked every 2 s, 125 queries a second. With the limit they get two, 1%
of the default budget. An honest /24 with a hundred nodes needs a tenth of one a second. Someone with many /24s still
gets that much for each.

**No answer to a sample request.** From an address and port that answered before in this run it counts as the longest
interval, 6 hours: the node may have answered, and the answer been lost. From any other it counts as 1 hour. Most of those are no nodes, and four
packets to made-up ports would otherwise shut out the good node of that address for 6 hours. A node known to answer may
also be asked while its place is held by nothing but such a silence of another port, whichever of the two came first: the silence
of a port that somebody made up takes neither the place nor the day of first contact from the port that answers. What this gives up: a node whose
very first answer is lost may be asked again after an hour, though it wanted six. An interval that is missing, negative or enormous is
read as 6 hours, and one under 60 s as 60 s. Up to a sixteenth is added at random.

**A full table refuses** and never drops an entry whose time is not over. Only the list of (place, hash) that brought no
dict forgets by itself: it holds the last million at least, a day at 12 a second [EST]. It passes over up to 1 in 200 others.

**The send rate (H4).** The share of nodes that answer says nothing by itself, since most never do. It is compared with the share
at 0.7 times the rate, which a slower round measures, 5 to 11 rounds after the last one, drawn at random each time. A round has at least 300 queries and 200 answers, or 2,000 queries,
or 30 s. Clearly fewer answers than expected in two rounds in a row: 0.7 times the rate. If that brings no better share, the nodes have
changed and not the path, and the new share is the one expected. Otherwise 5 a second more. Under 1 answer in 50 it falls to 5 a
second and waits there for answers. A lost way out starts over at 25. The pause between two queries is random, from
none to twice the mean. From second to second the rate shows no period either: in simulation the number sent is never more like itself 15 s to
2 minutes later than an autocorrelation of 0.1 (with a slower round at every eighth place it was 0.9 after 40 s). A machine that slept catches up on 50 ms at most.

**What the second round costs.** With one bad round as the sign, a way out that fails for 2 s in every 30 held Sift at about 60
queries a second of 200; with two it is 190. In return more is lost at a real limit before Sift gives way: about 10% of the queries instead of 6% at a
limit of 100 a second, 5.5% instead of 3% at 300, and 29% instead of 19% at 15, where one step of 5 is a third of the limit. A router that cuts Sift off
for 20 s at every excess loses 48% instead of 31% [simulated, all of them].

**Metadata in flight** is counted from the promised size, before the first piece is asked for, until the dict is parsed. Dicts
over 512 KiB get half of the budget at most (one alone may have more), so peers that promise 4 MiB and send nothing
cannot hold up the small ones. They can hold up the large ones (8.2).

H1 depends on the per-address limit: a node that returns 20 samples is asked about them over at least 40 s, never in
a burst. A flat few-a-minute limit would push most hashes to the lookup fallback, which costs more packets and
tells more nodes.

### 8.5 Targets against published figures

Published: about 1.3 to 1.5 torrents/s at 150 queries/s, so roughly 100 queries per torrent [SELF, ratio
EST]; about 7/s at about 250 lookups/s with about 2 GB of memory [SELF]; 100 to 1,000 a minute with about
1.3 GB (bitmagnet's docs). None was measured under the same conditions as another.

**The panel.** To know what it has not seen, the crawler follows every hash whose keyed hash falls in one sixty-fourth of the space: first sampled
when, its latest three sightings by the hour, and whether it was decided. A hash that is not sampled for a day is forgotten. The key is made for each run and nobody is told, or somebody could invent hashes
that are all followed. Memory only: a table of 5 MB, 12 bytes for a hash, and 128 KiB for the limit per /16. It took 388,081 hashes, which is 24.8 million, before one found no room [measured].
Then half as many are followed from there on, the old ones as the new, and every number counts double. That is not taken back in the run. The numbers are made at the end of each hour,
over the last 24, in 3 to 4 ms, and stay the same until the next. The first figure comes after one hour. Which hashes fall in the sixty-fourth is chance, and moves every number: one standard deviation is 0.18%
with 312,500 followed (20 million) and 4% with 720 (46,000). Every end of a torrent goes through the same place that shows the panel what was sampled (stage B, 8.2), so no crawl can leave it out.

**What counts as a sighting.** Chao's estimate takes each for a draw of its own. So one answer counts once for a hash, and with its first 20 hashes; a node counts once in
6 hours, since until then it gives the same samples again (the walk's own rule, 8.2); and a /16 has 32 answers an hour that count; one that gives no hash does not use one up. A hash that comes only in answers that do not count is
not in the panel, so in a DHT with very crowded /16 networks the numbers are too low. A node that is asked again after 6 hours counts again. To tell it from others would take an address kept with the hash (10.1).

* **Live hashes, at least** = 64 x (S + 3/4 x f1^2 / (2 x f2')): S panel hashes seen in 24 hours, f1 seen once, f2 twice, and f2' = (sqrt(f2) + sqrt(3))^2, the most f2 may have been but
  for chance, which also makes `f2 = 0` no special case. The 3/4 is for draws that are not independent: a hash is announced to 8 nodes and not to very many, and then the plain formula gives
  up to 8/7 of the unseen ones. With 3/4 it stays under them as long as 4 or more hold each.
* **Two numbers are given.** The higher is this one. The lower is the least that the same formula gives for the last 6, 12 and 24 hours in which anything was sampled, but never under S. Hours of an outage are left out,
  or the lower number would be S after each. Both are lower bounds. Far apart they say that hashes were seen once that nobody else knows, which is what invented ones look like, or that many come and go. **Close together they say
  nothing**: where nodes repeat themselves both are far too low and the same (below).
* **Coverage, at most** = S / the higher of the two. As there are at least that many hashes, the share that was seen is this or less, unless hashes were invented, which push it down. It is not given for the lower number: that is often S itself, and
  would say 100%.
* **Decided share** = of the panel hashes that were sampled in the last 24 hours and first sampled before that, those whose info dict was fetched and decided by now, or before this run. These are all that Sift has known for a day and that are still
  there: 295,000 of 312,500 from the second day on, and as many after 96 hours [simulated: the first world below]. Those first sampled just one day ago would be few from the third day on, and mostly hashes that hardly any node holds. Left out are hashes
  that come and are gone within a day, and those that Sift meets less than once a day.
* **Time until decided**: within how many seconds half and 95% of the torrents were decided that were decided in the last 24 hours, in steps, from their first sample. Those that are not decided are not in it. The crawler does not see the commit of the index, so this ends when the filter has spoken. **Time to
  searchable** goes on to the commit, and only the keeper can measure it, for the torrents it stores: the crawler has to send with each record how many seconds ago the hash was first sampled. It does not yet: nothing would read it (#42).

It counts what BEP 51 nodes can show, not the whole DHT, and every hash that was there at some time in the 24 hours, not only those that still are.

**How near it is** [simulated: a model without packets, 20 million live hashes, 2 million nodes of which 60% give samples, 85 questions a second, 8 nodes for a hash and nothing invented, but for what a row
says]. As parts of all hashes that were there at some time in the 24 hours, or in the 2:

| World | Seen, 24 h | Estimate, 24 h | Plain formula, 24 h | Estimate, 2 h | Plain formula, 2 h |
| --- | --- | --- | --- | --- | --- |
| as above, three seeds for 24 h | 0.99 | 0.99 to 1.00 | 1.00 | 0.91 | 1.10 |
| all nodes give samples, 200 questions a second | 1.00 | 1.00 | 1.00 | 0.92 | 1.06 |
| 200,000 nodes | 0.41 | 0.80 to 0.82 | 0.97 | 0.73 | 1.16 |
| 200,000 nodes, all give samples, 4 for a hash | 0.59 | 0.89 to 0.90 | 1.01 | 0.88 | 1.30 |
| 1 to 8 nodes for a hash | 0.89 | 0.89 to 0.91 | 0.92 | 0.79 | 0.95 |
| a node gives the same samples each time | 0.78 | 0.78 | 0.78 | 0.89 | 1.08 |
| a fifth of the hashes replaced in a day | 0.93 | 0.93 to 0.96 | 0.97 | 0.88 | 1.07 |
| all replaced in a day | 0.78 | 0.78 to 0.87 | 0.90 | 0.84 | 1.03 |
| 200,000 nodes, 1 to 8 for a hash | 0.38 | 0.66 to 0.69 | 0.80 | 0.63 | 0.99 |
| 200,000 nodes, all replaced in a day | 0.22 | 0.45 to 0.57 | 0.70 | 0.65 | 1.03 |
| 1,000,000 nodes, the same samples each time | 0.51 | 0.51 | 0.51 | 0.85 | 1.11 |
| 500,000 nodes, the same samples each time | 0.30 | 0.30 | 0.30 | 0.82 | 1.15 |
| 200,000 nodes, the same samples each time | 0.13 | 0.13 | 0.13 | 0.78 | 1.26 |

In these worlds both numbers stayed under the truth, measured by the hashes that are followed, but for less than one part in a thousand when practically all were seen, which the rounding down takes away again. The chance in which are followed (above) comes
on top. **How far under the truth they are depends on the world, and there is no factor that holds for all**: after a day the truth was from 1.0 to 1.3 times the lower number in the first eight rows, 1.5 times with 200,000 nodes and 1 to 8 for a hash, 2.2 times
with 200,000 nodes and all hashes replaced, and 2.0, 3.4 and 7.7 times where 1,000,000, 500,000 and 200,000 nodes give the same samples each time (in models of a twentieth of the size up to 8.1 and, with the hashes replaced, 2.7). In those three the two numbers agree, so nothing
in the panel shows it: a hash that its nodes never give is unseen for good, and those that are given are seen often. BEP 51 asks for a random choice, but how many nodes make one is [UNK]. The plain formula goes up to 30% over the truth in the first hours. With all hashes replaced
in a day half of them are gone at its end, and the lower number is 1.6 times those that still are. In the packet simulator, with 1,400 honest nodes and 46,008 hashes, all of them followed and without the limit per /16, whose
nodes there are of a few /16, it was 0.85 after an hour and 0.85 to 0.95 after 13.

**Invented hashes.** They cost nothing and each is sampled once, so they raise f1, and the plain formula goes by its square. That is worst when Sift does best: after a day in which most hashes were seen often, few
were seen twice. In 6 hours many were, so the lower number is raised only by about as many as were given. The same model for 24 hours, the gang giving 20 hashes with each answer; first as above, then with all honest nodes giving samples:

| Hostile nodes | Lower | Higher | Plain formula |
| --- | --- | --- | --- |
| none | 0.99; 1.00 | 1.00; 1.00 | 1.00; 1.00 |
| 3,600 in 240 /16 | 1.00; 1.01 | 1.01; 1.02 | 1.02; 1.03 |
| 14,400 in 240 /16 | 1.04; 1.06 | 1.09; 1.34 | 1.10; 1.48 |
| 240 whole /16 | 1.17; 1.18 | 1.40; 4.07 | 1.48; 5.41 |
| 240 whole /16, each hash given twice | 1.08; 1.09 | 1.08; 1.09 | 1.08; 1.09 |
| 216,000 in 3,600 /16 | 1.85; 1.87 | 5.41; 61.9 | 6.74; 93.2 |

So "at least" holds against nobody who invents: the lower number is then at least the live hashes that were seen and the invented ones together. A /16 brings 15,360 a day at most, and 3,600 of them nearly double the
number. The higher one is worth nothing as soon as it is far from the lower. Whoever gives real hashes twice makes both lower.

**Kept and refused are one number.** The panel is not told which it was, and a source scan keeps it so. But the number of stored torrents is no secret, and with the exact share of the decided ones the
rest would be the refused. So the share is told only as 2, 5 or 10 with zeros behind it, in a thousand, after it was multiplied by a factor between 0.8 and 1.25 that is drawn for each run and told
nobody: the true one is between half of it and twice as much. Under that it is told only as "less than 2 in a thousand". Without the factor it would be known exactly in the hour in which it goes from one step to the next. Nothing is told of fewer than 50 decided
ones, nor of up to 78, by the same factor, and the numbers of hashes have two digits. A hybrid is known by both hashes, whether it was kept or refused; with one of them for the kept, the share would have been twice as high for the refused.

What is left: the factor only hides the share within a run. Whoever sees the figures of 20 runs, by restarting Sift, narrows it to some 7% if the share stays the same meanwhile, and with 100 to some 3% [simulated]. Whoever floods the panel with torrents that are known to be kept knows
the true share they bring, and can find the factor of that run from the steps. Within one run two changes of step say how the sum of both grew. Nothing is told for a
part of the hashes, such as those with one prefix. While the do-not-fetch set is full (4.4), a refused torrent that the panel meets anew counts as not decided, since the retry filter does not tell refused from failed;
the share is a little too low then.

Targets for milestone M3, to be measured, not promised. Draft 3's "at most 4 connects per torrent" is
withdrawn: it needed 25% success where the best published figure is 9.6%.

| Measure | Target |
| --- | --- |
| Coverage after 24 h (at most), and decided share after 24 h | none yet: M3 sets the baseline, and a target follows |
| Time to searchable | half within 2 minutes, 95% within 30 |
| UDP packets sent per torrent resolved | at most 40 |
| TCP connects per torrent resolved | at most 10; at most 4 if H2 and H3 hold |
| Torrents resolved per second, steady, at default budgets (reported, not the goal) | about 4.7 if 2.75% of candidates resolve, which is the ceiling of 8.1 [EST] |
| Resident memory after 24 h, both processes together | at most 256 MiB |
| Search, selective query, 10 M torrents | p50 under 20 ms |
| Search, a term with 1 M hits, first page | under 100 ms (one author reports about 280 ms with FTS5 [SELF]) |

If a target is missed the number is published as it is; the budgets are not raised to reach it.

**The whole crawl for an hour in the simulator** (#24) [simulated: 4,000 nodes and 100,000 peers of every kind there is, two gangs of 250 nodes in one /24 each, 40,000 torrents, 2% of the
packets lost, default budgets; the keeper takes everything at once]. Datagrams sent for each torrent stored:

| World | Seeds | For each torrent, over the hour | In five minutes, lowest and highest |
| --- | --- | --- | --- |
| nodes give other samples every 10 minutes | 3 | 17.6 to 18.1 | 6 and 203 |
| the same, and the walk has its first hour (8.2) | 3 | 18.0 to 18.9 | 10 and 416 |
| nodes give the same samples for 6 hours | 3 | 34.5 to 37.3 | hardly a torrent in the last 20 minutes |

So it is under 40 over the hour and not in every part of it. Between minute 30 and 40 few torrents came in every run with other samples. By then the share of hashes that exist among those that were asked about had fallen from
about 37% to between 12% and 17%, and five minutes later it was 47% to 64%; the queue to E, 5,000 long, holds what was found some three minutes before, so the torrents follow later. Why the share falls and rises again was not found out; the
walk's and stage C's memory of ten minutes to an hour (8.2) is one suspect. Whether the real DHT does the same is not known (#43).

Memory in that run: the test process had about 650 MB after the hour and 1,164 MB after three. By the sizes of their tables 408 and 815 MB of that belong to the emission check, which keeps every hash and every connection of a run. What is left, about 240 and 350 MB, holds
the simulated DHT as well as the crawler, so it is no measurement of Sift, and nothing here shows that Sift alone stays under 256 MiB. Every queue stayed within its limit (13).

### 8.6 Storage and index

Decision: **redb** as the store of record and **Tantivy** for search, both embedded and permissively licensed (16.1
checks it), both Rust throughout. The benchmark `bench/` (#34) decided only the search: Tantivy against FTS5. redb is a
choice, with its reasons below. The rule was fixed before anything was measured: SQLite with FTS5 wins if it is within
20% on ingest and query time and smaller on disk, because one engine is simpler than two. Invented torrents only; every
number, the machine and what else ran on it are in #34.

| Measured in #34, SQLite's cost over the other's | 200,000 torrents, 3 rounds | 1 M, 1 round |
| --- | --- | --- |
| A common word, first page, warm | 24 to 50 times (33 ms against 1.1) | 53 times (305 ms against 5.7, 204,000 hits in the middle) |
| Two rare words | 3.9 to 4.6 times (0.2 ms against 0.05) | not clear: both under 0.3 ms |
| Phrase; prefix; common word with a filter | 9 to 20; 4 to 7; 1.6 to 2.7 times | prefix 4.6 times, the others not clear |
| Loading: CPU time | 1.2 to 1.4 times | 1.3 times |
| 25 to a commit: CPU time | 0.5 to 0.7 times | 0.8 times |
| Bytes a torrent when loaded | 1,907 against 1,870 | 1,726 against 2,583 |
| Bytes a torrent when compacted | 1,713 against 1,588 | 1,643 against 1,501 |

**Speed decides against FTS5.** With both, a question takes longer the more torrents match, since the order of 8.7
looks at every match. With that order as written in SQL, a match cost FTS5 about 1.2 µs at 1 M torrents and Tantivy
about 25 ns. So a word with a million hits takes over a second and about 25 ms [EST], where 8.5 allows 100. Most of
FTS5's time is not the matching but the look-ups for each match: the numbers in the table beside it, and the length of
the text for bm25. The quickest variant found keeps those numbers in memory and stores no lengths (`columnsize=0`): 5
to 7 ms where Tantivy took 0.7 to 0.8 (200,000 torrents, 7 to 9 times instead of 35 and more). Without lengths it
cannot rank a short name above a long one, so it is not the order of 8.7, and it still takes about 120 to 170 ms at a
million hits [EST]. Only counting the matches, in no order at all, took FTS5 1.4 to 2.5 times as long as Tantivy's
whole first page.

The gap is one of common words. The rows for rare words and phrases mostly show that FTS5 had not merged its index:
after merging it took about twice as long as Tantivy for two rare words and 1.3 to 5 times for a phrase, in runs that
differed, and all of it under a millisecond.

**Disk speaks for SQLite.** The table above has it a tenth larger when compacted, but only because FTS5 has one setting
for a whole table, so one table stores positions for paths that this section does not want. With two tables, names with
positions and paths without, the index takes 276 bytes a torrent and not 607, and SQLite about 1,380 in all against
1,588 (200,000 torrents). How long a question of several words takes over two tables was not timed.

**The rest.** SQLite is one engine and one file, so store and index cannot differ, and small commits cost it less CPU
time and a third of the waiting (7 ms against 23), though both are far quicker than the 5 torrents a second of 8.5
need. Loading speed says nothing: on the shared machine the same load ran at 600 and at 8,000 torrents a second, and on
a runner of CI that did nothing else (Linux, 20,000 torrents) the two loaded equally fast. A sighting costs Tantivy
much more: it cannot change a number of a torrent in the index, so the whole torrent is indexed again, 5,074 a second
against SQLite's 50,640 on that runner. Nobody we import has vetted 96 crates that Tantivy and redb bring; all but one
are Tantivy's.

**Why redb is the store**, and not SQLite beside Tantivy: it is one Rust crate, brings no large C library, and Sift
needs no SQL for a few tables read by key. That is a choice and not a result. As a store alone SQLite was the smaller,
about 1,109 bytes a torrent against 1,298 with both compacted (200,000 torrents, measured by the reviewer of #114), and
its commits were quicker. The two were never timed beside the same index.

**Not measured:** 10 M torrents, which the gate named: they would not fit the disk there was, and the choice rests on a
gap that grows with the number. Real torrents; a machine with nothing else to do, but for that run in CI; macOS; a
power cut.

**For the store (#35):**

* **Quick repair on.** After a kill redb otherwise reads the whole file before it opens. With 200,000 torrents that took
  0.8 s at best, and 44 to 215 ms with quick repair, for which a commit wrote 4% more. With 1 M and without it, 2.5 s
  with the file in the system's cache, so about 25 s with 10 M [EST], and longer from the disk.
* **File lists.** redb gives a value that does not fit a page its own pages, in powers of two.
* **After a kill** the index is behind the store: the store commits first and keeps a list of what changed until the
  index has it. Each engine was killed 12 times in the middle of adding, sightings and deletions, with 20,000 torrents:
  each new torrent was as the steps that were told had left it, and the tables and the index agreed for all torrents.
  The index learns of new torrents by the id it has come to, so an id must never be used again.

**The tables** of `store.redb` (schema 3):

| Table | From | To |
| --- | --- | --- |
| `meta` | a name | schema, which store this is, next id, next change, a check over these three, number of the last commit, bytes in use, up to which change the rows of `changed` were let go, how far a round is (5.3) |
| `hashes` | info-hash, 20 bytes; a hybrid has two rows | id |
| `records` | id | the record without its files |
| `lists` | id | the files, packed with deflate, or as they are where that gains nothing |
| `seen` | id | first and last seen, how often, by how many nodes at least, and the last number of peers with its time |
| `titles` | title key and id | |
| `prints` | kind of identity, its first 128 bits and id (5.1) | whether it is the torrent's main file |
| `changed` | id | the number of the last change, until the index has it |
| `crowd` | a group (an identity of a program, or a title), what the torrent is in it, 8 bytes more (of its title key where titles are counted; whether it can be marked, where the program lies beside something), and id (5.3) | |
| `tally` | the first two bytes of hashes | the sum of the rows of `hashes` that begin with them |

* **What gets in** is a record, which only the filter's yes makes and the pipe checks once more, and beside it a sighting,
  which is three small numbers: in how many answers, from how many different nodes (up to 16, and none once it is stored, see 7), and how many peers one node named. No type here has room for an address, and nothing about a refusal has a table. This
  keeps a mistake in Sift from joining an address to a torrent. It does not stop a crawler that was taken over: that
  could write one into a name or into the three numbers.
* **Ids** count up, and none is used again, also not after a deletion or in a file that was written anew.
  There is one exception. The next id and the next change have a check, and it is looked whether any table has an id they have not come to.
  When they are damaged, Sift goes on behind the last id there is, so ids of deleted torrents at the very end can come again. The store
  then takes another number, so that the index is built anew and mixes nothing up. And no torrent is ever written over
  another: a place that is taken is damage, and the commit is dropped.
* **One writer, group commit.** What is added waits in memory, 16 MiB at most, and is written in one transaction. After an
  error it still waits, the file is closed and opened again, and the same commit is tried again. A commit that said it
  failed may have reached the disk; each has a number, so none is done twice.
* **A record that takes a hash of another torrent** and not both of its hashes is not stored: both cannot be true, and the
  first one stays.
* **Families** are read from `prints` for one torrent at a time: those that claim the same main file as this one, without
  hybrids that contradict it. The claims of a claim are never followed (5.1).
* **What is read back is not believed.** Each value of `records`, `lists` and `seen` ends in four bytes of SHA-256 over its table,
  its id and itself. The other tables hold only hashes, ids and numbers, without such a check. A
  record is held to all that one from the pipe is. A list says how long it is, and that is held to 16 MiB before memory is
  taken for it. The four bytes find accidents; who can write the file can make them. A
  hash and a title key are followed only to a torrent that has them, and to no other.
* **A damaged torrent holds up nothing.** One whose rows cannot be read can still be deleted by its id, and what
  leads to it is swept out of the other tables. Met again, it is stored anew. Numbers of sightings that cannot be read begin
  anew. When a hash to delete or to add leads to nothing, to another torrent or to one that cannot be read, the row can be wrong, and
  is held to its sum as below. Only when no torrent that can be read has the hash does the one that cannot be read go for it.
* **A lost row is noticed.** Without the row from a hash to its torrent, a delete would miss the torrent, and met again it would
  be stored a second time. So `tally` has a sum of 128 bits, cut from SHA-256, over all rows whose hash begins with the same two
  bytes. When nothing is found for a hash to delete or to add, the rows of its part are added up and each is looked up under its
  key: about 230 rows with 10 M torrents, once in a commit. If they do not fit, all rows of `hashes` are made anew from the torrents, and
  all sums from them, which mends all damage of the two tables at once. It happens once in a commit at most, and the commit
  says so for the log. The number of rows would not show it: redb keeps that number apart from the rows, and a key with a
  wrong bit counts like the right one. A search does not look at the sums, so until then the torrent is not found by that hash.
  With 100,000 torrents the sums take 1.5 MB, and never more than about 3 [EST], which the bytes in use leave out. A part with 230 rows
  took under 0.2 ms, one with a million, which somebody can fill on purpose, 0.4 s. Making the rows anew took 0.25 s with 100,000 torrents
  and 9 to 24 s with 1 M, so some minutes with 10 M [EST], in which nothing else is written: the queue of the keeper
  fills and the crawler waits, and a Sift that is ended meanwhile takes that long to end. The records that still wait then are left out, since their time is over (8.2). When it is killed instead, the file is as before
  and the next commit that comes upon the damage begins again.
* **What a delete by hash says.** Deleted counts the torrents that were taken out. Not found means that none was found, and in
  a damaged file that is no proof that there is none. Two things can still hide one. A torrent that cannot be read, and whose row
  was lost too, stays until a new file is written, which leaves it out. And when a row is lost together with its sum, so that
  the rest fits again, nothing shows it as long as nothing else is wrong: a delete says that it found nothing, or, when the torrent was
  met again by then and so stored a second time, takes out one of the two. The other is found by its hash again once the rows were made
  anew. When another row or sum that does not fit is come upon first, this is put right with it, and a hybrid that is met again gets back
  the row of one hash as long as the other still leads to it. So what must go for certain, as in a purge, goes through all ids and
  is deleted by id.
* **A new file** (an upgrade, `sift compact`) leaves out what cannot be read, says how many, and tells the index. The
  number stands in the new file until it was told and the next commit is done, so an error in between does not lose it. The tables
  that lead to torrents are held against the torrents before a row of them is written, and made anew when they differ, so nothing of a deleted torrent gets into the new file.
* **A file damaged beyond that** (a page, a table that is missing) is refused, not repaired: there is nothing to repair it from. redb checks the checksums of its pages only when it
  is told to read the whole file, which Sift does before it writes one anew, and not at each start. Of 1,500 places changed in a small
  file 1,205 did not matter and 295 were refused, of which 63 were panics of redb (4.9). No wrong record came out, and
  none ended the process.
* **Bytes in use** are counted row by row as they are written, since redb can only tell by reading the whole file. The
  count was 4% below what redb says after loading 100,000 torrents and 1 M, and 11% below after a tenth was deleted, whose places in
  half-empty pages are used again.
* **One commit can take long on Windows after the file grew.** Growing it costs nothing. But when something is written far
  behind the last byte that was ever written, the system fills all that lies between with zeros. redb writes so some commits
  after it doubled the file. Measured by the reviewer on a file grown by 300 MB: 4 KB at its far end took 14.6 s and the sync after it 18.9 s.
  That was the commit of 29 s and of 42 s that two runs of four had on a busy disk, where the others took under 2 s.
  So on Windows the keeper writes the zeros ahead, at most 4 MB a second between commits. After that the far write and its
  sync took 0.05 s, where they had taken 0.8 to 1.3 s in the same hour. The zeros still have to reach the disk, about 40 MB
  with each commit until they are done, and one such sync took 53 s while other programs kept the disk busy: a
  disk that stands still holds up any commit. After a restart in between, what is left is not filled ahead, since nothing says how
  far was written. With steps of 4 GiB none of it was tried.
* **Another program that holds the file** is waited for 5 s when Sift starts or writes a new file, and then named as the
  reason. When the file has to be opened again while Sift runs, it is 0.3 s for each try, since the next one comes anyway;
  whoever wants to read meanwhile hears at once that the store is closed. redb would wait without an end.

**Deflate, not zstd.** zstd with a trained dictionary is 5.0% smaller for the whole store (1,133 against 1,193 bytes a
torrent in use, 100,000 invented torrents), about 0.6 GB with 10 M [EST]. It is a large C library, and the keeper would unpack with it what strangers
wrote; miniz_oxide is in Rust alone, without `unsafe`. #35 has the table.

**The index** (#36) asks from a mark it keeps in its own commits: which store, the first id and the first change it does not
have. The store tells it what was seen again or deleted since, or may have other marks (5.3), and new torrents are those from that id on. When the index has
committed it says so, and those rows go. It reads each torrent it is told of and writes it anew only when its score, its band or when it was first seen is another, or it was last
seen a day later than the index has it. A round (5.3) tells it of all, and most are as they were. A mark of another store, or of a later state than this one, says that the index
has to be built anew. One document per torrent: the name with positions (phrase queries), path tokens without positions,
and fast fields for size, counts, dates, type and risk. The index is derived and can be rebuilt (`sift reindex`).

* **What is in it:** the words of the name, with their places; the words of the paths without places, up to 32,768 different ones or 256 KiB a torrent, whichever comes first (13); the endings of the files; and the numbers
  by which a search sorts and narrows. No text to show, no info-hash, and no field for how many share it (7). The id leads to the record in the store. An
  id that the store no longer has is left out by whoever searches.
* **It comes only from the store**, which holds what the filter let through (4.1): no function of the index takes a record from anywhere else, and a scan
  of the sources looks who names Tantivy.
* **Words** (`words.rs`) are runs of letters and digits, made small, in one form (NFKD, and NFC for what is left), without the accents of Latin, Greek,
  Cyrillic, Hebrew and Arabic. In other scripts marks are part of the word. Runs of a script without spaces are
  their overlapping pairs, and the last letter alone, so that a single letter is found as the start of a word. Of a word the first 64 characters count, in what is asked too. It is
  not the filter's normaliser (4.2): that one takes signs and digits for letters and gives several readings, and a search for `s` would
  find `5`. The version of these rules is in each commit, and another one has the index made anew.
* **What the bound on the paths leaves out:** the words of the last paths, in the order of the torrent. Such a torrent is still found by its name and by the words before. 256 KiB are 8 bytes for each of
  32,768 words, spaces included: 7 letters of Latin, or a pair in Chinese or Japanese, which takes 7 bytes. So for those the number of words decides first. Cyrillic and Greek take two bytes a letter, so there about
  17,000 different words of 7 letters fit. A pack with 5,000 songs or books, each with four words that no other has, has 20,000 words and about 140 KiB [EST]. Whoever has more is one of
  very few [UNK until #43], and the log counts them.
* **When it was last seen** follows only after a day: a sighting has the whole torrent indexed again, and most say nothing that
  moves it in a list. The record has the exact time.
* **One writer,** a thread of the keeper's. It commits every 30 s if there is anything, and every 200,000 torrents while it catches up. Tantivy has one
  thread to take in and one to merge. What waits for it is held to 4 MiB of text. Nothing here is waited for by the keeper's main thread, and
  whoever searches sees the last commit and waits for nobody.
* **Damage is looked for, not waited for.** Tantivy believes its files. So each start holds every file to its checksum
  before it is used. The two lists of files have none of Tantivy's, so Sift puts one behind them. A file that is missing, cut off, changed or open to other accounts
  means that the index is made anew; files of an index that belong to nothing are removed. An index whose list names anything but files of its folder is made anew too, since Tantivy removes what that
  list names, and no such name is ever followed. While Sift runs, the index is made anew twice at most.
  In the tests each kind of file is taken away, emptied, cut, blanked and changed in single bits, and an index in memory is cut off after every step that reaches
  the disk, as by a kill and by a power cut: it always went on from its last commit. Errors of the disk at each step never have it made anew. A real process was killed with real files 8 times.
* **Files:** Tantivy's own way to the disk makes files that all accounts can read, keeps lock files, and puts temporary ones there. Sift gives
  it one of its own (`disk.rs`): owner-only, each file synced, the lists written beside and renamed. Only the mapping is Tantivy's.
  Its locks are kept in memory, since one process has the index: while the files of a commit are opened, none is removed. Tantivy does not wait
  for its threads when a writer ends, so each writer has a gate, and behind a closed one nothing is changed any more.
* **The folder is Sift's own, or it is left alone.** When Sift makes `index/`, or finds it empty, it puts a file `sift` into it first. A folder without that, with anything in it, and a link or junction are not touched: there is
  no index then, and the log says why. Also in its own folder Sift removes only files, and only those with a name that Tantivy gives; what the owner puts there stays, and stops nothing.
* **A deletion that Tantivy could lose.** Tantivy numbers what is done. A new writer begins with the number of the last commit, and a merge that begins before the next commit applies all deletions up to that number, so it could take the first new
  one for an old one and lose it for good. So each writer uses that number up first. This rests on how Tantivy works inside, so a purge does not rely on it (4.5).
* **Mapped, not read.** Tantivy without a mapping reads the lists of words whole, about 140 bytes a torrent, 1.4 GB with 10 M [EST]. Mapped they are the
  system's to keep or to drop. The price is in 4.9.
* **Windows:** a file that a search still uses can be removed all the same (tried on Windows 11, NTFS). One that another program holds, such as a virus scanner, cannot. A purge
  is then not done, and it is tried every second.

Measured for #36 with the invented torrents of #34, 33 files each on average, on Windows 11 with a Ryzen 7 7800X3D, at the lowest priority. The whole machine was
about 45% busy before and after the run with 100,000, and 75% during the one with 1 M, so the times are rather too long:

| | 100,000 torrents | 1 M |
| --- | --- | --- |
| Bytes a torrent, when nothing is merged any more | 306 | 249 |
| The same after a tenth was seen again and a purge | 325 | 266 |
| At most in the folder, while it is made / in a purge | 546 / 614 | 425 / 467 |
| Made out of the store | 12 s | 364 s |
| Commit of 30 s of a crawl (150 torrents, 600 sightings) | 0.15 s, at worst 0.2 | 0.2 s, at worst 0.4 |
| Purge of one torrent, when a tenth had been seen again before | 2 s, and 24 s in another run | 70 s |
| Rare word, a page of 25 by date and the count: middle / 95% within | 0.03 / 0.03 ms | 0.08 / 0.11 ms (28 hits) |
| Common word | 0.11 / 0.22 ms (9,900 hits) | 0.89 / 1.77 ms (99,000 hits) |
| Two words | 0.15 / 0.21 ms | 0.84 / 2.02 ms (17,000 hits) |
| All words that begin with three letters | 4 / 11 ms (17,000 hits) | 14 / 36 ms (166,000 hits) |
| Memory of the whole process while it is made, the store in it | 89 MiB | 111 MiB |
| Memory of a process that only searches, mapped files left out | 2 MiB | 3 MiB |

While the index was written and merged, a common word took 0.21 / 0.80 ms with 100,000 torrents, about twice as long as alone, and with 1 M as long as alone. All of this is with the files in the system's cache; nothing was measured
cold. With 64 MiB for Tantivy's writer and not 32 the same process took 131 MiB and not 81 to 89, and was not quicker (36 s against 12 to 17, on a shared machine), so it is 32.
Reading all files at a start took 0.1 s for 266 MB from the cache. With 10 M that is 3 GB, 20 s from a disk that reads 150 MB a second [EST], in which there is no search.
A new index with 10 M takes an hour or more [EST].

**The stored-hash filter** is what the crawler has instead of the store: a Bloom filter over all stored hashes, 10 bits for
each and 7 looked at, with room for an eighth and a million more, and further parts after that, up to 100 M hashes. The
keeper makes it at each start with a new random salt and keeps no copy. Measured, it takes 0.8% of the hashes that are not
stored for stored ones when it is full, 0.3% right after a start with 10 M, and 1.6% with a second full part. Such a torrent is not fetched in that run; the
next has another salt. A deleted torrent stays in it until the next start. What is kept during a run is added with both hashes a torrent can be found under, whatever kind it is, so it takes two places.

Bytes per torrent, measured in #34 with 1 M invented torrents of 33 files on average (950,660,089 files in 28,606,694
torrents [PAPER]) and lists compressed by zstd with a trained dictionary:

| Part | Put in | On the disk |
| --- | --- | --- |
| Record, with 4 keys of 17 bytes on average | 193 | 209 |
| File list | 624 | 885 |
| `identity -> ids` and `group key -> ids` | 102 | 147 |
| `hash -> id`, and the numbers a search sorts by | 55 | 71 |
| Index | | 301 |
| Free in redb's file, which it grows ahead of need | | 969 |
| Total | | 2,583, and 1,501 after compacting |

The free space is no rate: redb doubles its file up to 4 GiB and then adds 4 GiB at a time, and this file had just been
doubled. In use were 1,313 bytes a torrent in redb and 301 in the index. So 10 M take about 20 GB [EST]: 13 in a redb
file of 17, and 3 of index. This section had estimated 9.5. The 20 GB of `store.max_gb` hold about 10 M by the size of
the files, and 12 M if only what is in use counts [EST]; Sift's own store, below, takes less.

With the store of Sift itself (#35), the same generator and identities of the kinds that 5.1 has, 100,000 torrents took 1,193
bytes each in redb: lists 772, records 181, identities 116, sightings 42, hashes 41, title keys 37. The start after a kill
took 20 ms, a commit of 50 torrents and 200 sightings 42 ms, and a record was read in under 0.1 ms. With zstd it was 1,133
with 100,000 and 1,121 with 1 M, so about 1,180 with 1 M [EST]. The rows of 5.3 came later and add 32. With the 266 of Sift's own index, 10 M torrents take about 15 GB in use, and
the 20 GB of `store.max_gb` hold about 13 M [EST], with some room for what a merge writes before it removes the old files.

What is not known moves this a lot. The file list is the largest part, and how well invented names compress says little
about real ones. The mean of 33 files is of one paper's torrents: with twice as many a torrent takes about 1.7 times
the bytes. How many identities a torrent has is a guess too (5.1).

**The worst torrent for identities** is a hybrid with 64 small files of the list of 5.4: 128 identities and 64 hashes of
whole files, 5 KB in the record and, with a key for each, about 7 KB in `identity -> ids`. Anyone can make one. It is
no cheap way to fill a disk: each identity needs its hash in the info dict, so such a dict has 8 KB or more, which
someone must serve and Sift must fetch and check first. So identities take at most about twice what was fetched, and
never more than 12 KB of a torrent, where a file list may be megabytes. All of it counts toward `store.max_gb`, at 90%
of which fetching stops (8.8), and how fast it fills is limited by the budgets of 8.4.

For comparison: bitmagnet's docs give about 80 GB per 10 M; one author reports about 215 bytes per torrent
for names only [SELF].

Memory at defaults [EST]: node table 100,000 x 64 B = 6 MB; interval table 1,835,008 entries of 16 B, which take 2,097,152 places of 17 B = 36 MB; failed peers 4 MB and those at rest 3 MB; candidates, lookups and ranked torrents with their peers 39 MB when all are full (41 MB were measured on Windows with twice as many of the last), nodes that did not answer 3 MB, and hashes let alone for an hour 3 MB; peer reputation 500,000 x 8 B
= 4 MB; stored-hash filter 15 MB for 10 M torrents, in the crawler alone (the keeper has it only while it makes and sends it at the start); the store about 50 MB, of which 16 are redb's cache and up to 16 what waits for a commit; in-flight metadata 64 MiB; the index 64 MiB, of which 32 are what Tantivy gathers, 4 the text that waits for it and the rest a merge (with the store both took 111 MiB at 1 M, measured); retry
filter 16 MiB. The do-not-fetch set takes at most 56 MiB in each process (4.4), 28 MiB for 10 M in two generations, and in the
keeper as much again for a moment at the start. The crawler's copy is not shared: a mapping would save it, and 4.4 says
why there is none.

Both processes together, with every queue and budget full [EST]:

| Torrents stored | Refused | Memory |
| --- | --- | --- |
| few | few | about 300 MB |
| 10 M | few | about 315 MB |
| 10 M | 10 M | about 375 MB |
| 10 M | a full set | about 430 MB |

256 MiB are 268 MB, so no row is under them. **256 MiB stays the target for the first day**, and it holds only while the
index writer, the dicts in flight or the queues are about 30 MB below their limits together. With 10 M torrents the target is 440 MB. M3
measures both. The store itself does not grow in memory with the number of torrents: the
process of the benchmark had 54 to 62 MiB with 100,000 torrents and 85 with 1 M, of which 19 were its own list of hashes.

Other known tricks adopted: SHA-1 with CPU instructions; a zero-copy bencode reader with depth and size caps;
one UDP socket; group commit.

### 8.7 Order of results

`relevance` is the text score (BM25; a match in the name outweighs one in a path), raised a little by how recently the hash was
seen, on a log scale and capped, so that nobody can lift a poor match over a good one by keeping it fresh. The number of peers has no part in it: anybody can name any. A suspicious torrent is never raised by its counts and sorts below every torrent
that is not. The weights are constants in one file with a table of test queries; nothing is learned from what the
owner searches.

* **Families.** Torrents whose main file has the same identity (5.1) are one family: they claim the same main file. Two
  hybrids that contradict each other (5.1) are not one. Torrents with the same title key and a size within 1% are a
  likely family, and are called that. A family is folded into its best member with a count and a way to open the rest.
* **What helps to judge a result** is shown as facts, never as one score: how many torrents claim the same main file;
  how many different nodes held the hash; first and last seen; how many peers one node named, and when; the risk words and the
  label of 5.4. The first is a number of claims and says so: copied hashes cost nothing (5.1), and one person can
  publish any number of torrents. It never raises a result, never chooses the best member of a family, and never makes
  a torrent look less risky.
* **Typos.** A word with fewer than 5 hits is tried again within one edit (two for words of 8 letters or
  more) through Tantivy's fuzzy term query, and the answer says which word was changed.
* **Other scripts.** Words are split by Unicode rules and folded (case, marks). Runs in scripts written
  without spaces are indexed as overlapping pairs of characters: no dictionary, so the binary stays small.
  With invented titles, of which 7% had words of two or three Chinese characters, the pairs made the index 3% larger (305 bytes a torrent against 297,
  100,000 torrents). Longer runs, as real titles in those scripts have, cost more: not measured.
* **Saved searches.** Up to 32 queries, kept in the store. Each index commit runs them over the new documents
  only, and the interface and `/v1/watches` show how many are new. Nothing leaves the machine: no mail, no
  webhook. A saved query is checked as in 4.6.

### 8.8 Growth, age and a full disk

* `store.max_gb` (default 20) bounds the store and index together, by the bytes in use and not by the length of the file,
  which redb doubles up to 4 GiB and then grows 4 GiB at a time (8.6). At 90% Sift stops fetching and says so; it
  deletes nothing by itself. `sift prune --older-than` does it on request, showing the count first.
* Below 2 GB free on the volume the crawler pauses, whatever the setting.
* The number of peers goes stale: it is stored with its time and shown with it. Nothing is asked only to refresh a number.
* The store carries a schema version. An upgrade writes a new file, `store.redb.new`, and swaps, keeping the old one as
  `store.redb.old` until the next clean start, or until a torrent is deleted, which would else stay in it. Cut off at any
  step, the next start does it again from the old file. It needs as much room again as is in use. 900,000 invented
  torrents took 3 minutes on a busy machine, so 10 M about half an hour [EST], and `sift compact` as long: nobody can read
  meanwhile. A newer schema than the
  binary knows is refused, not guessed at.
* `sift export` writes accepted records as JSON lines, and `sift import` reads them back through the filter.

### 8.9 Commands

`sift run`, `setup`, `go-on` (6.4), `open`, `status`, `pause`, `resume`, `doctor`, `update`, `rules update|import`,
`hashes import`, `reindex`, `compact`, `prune`, `export`, `import`, `licenses`. Each talks to the running daemon
through 9.1 where one is running, but for `setup` and `go-on`, which only change a file.

### 8.10 The benchmark

A comparison with another crawler is published only from this procedure, and a superlative only from its
latest result, dated and linked.

* **Equal conditions.** One machine; two identical VMs, each through its own tunnel to the same provider
  location, at the same time for 24 hours, then swapped and repeated. Memory capped from outside. Each tool
  pinned to a release, once with its documented defaults and once held to Sift's packet rate.
* **Counted from outside.** Packets by a capture on each tunnel. A torrent counts when the stored info dict
  hashes to its info-hash.
* **Measures.** Distinct verified torrents after 1, 6 and 24 hours; packets and connections per torrent; time
  to searchable; peak memory; disk bytes per torrent; search latency on a fixed query list; and coverage by
  overlap: if two tools see `a` and `b` torrents with `m` in common, both could reach about `a x b / m`, a
  check on the panel that does not rely on Sift.
* **Candidates:** bitmagnet, dhtcrawler3, rusty-magnet, wbpxre150's crawler, whichever build and run. Their
  authors see the configuration before publication.
* **Published** whatever it shows: scripts (`bench/`), versions, configs, raw counts. Sets are compared as
  keyed hashes; the other tools' stores are deleted afterwards. Those tools announce and answer; running them
  is the owner's choice.

## 9. API

### 9.1 Access

* Listens on `127.0.0.1:<port>` only (default 6785, to be checked against registered ports). No flag widens
  it in v1.
* Every `/v1` route but `POST /v1/session` needs `Authorization: Bearer <token>`: 128 bits from the OS RNG, per install, kept in
  `<data>/endpoint.json` (owner-only). Wrong or missing: `404`, empty body.
* `Host` must be `127.0.0.1:<port>` or `localhost:<port>`: otherwise `403`.
* A request with an `Origin` header is refused (`403`) unless it is Sift's own (`http://127.0.0.1:<port>` or
  `http://localhost:<port>`) or is in `api.origins` (empty by default). No CORS headers are sent for other origins.
* **Finding Sift without a broadcast:** a local program reads `<data>/endpoint.json`
  (`{"v":1,"port":…,"token":"…"}`) from the per-user data directory (section 11). Any program running as the
  same user can read it; that is the trust boundary, as with Mote's `pairing.json`. No mDNS, SSDP or UDP
  responder.

### 9.2 Routes

| Route | Purpose |
| --- | --- |
| `GET /v1/about` | name, version, API level, capabilities (`search`, `files`, `risk`, `families`, `watches`, `torznab`), rule-set version, crawler state |
| `GET /v1/search?q=&limit=&cursor=&sort=` | search |
| `GET /v1/torrents/{infohash}` | one record, with `risk` (band, score, signals), `code` (the labels of 5.4 with their kinds), `family` and `magnet`, built from the info-hash and name only. For a suspicious or known-bad torrent `magnet` is null and `magnet_gate` names the band |
| `GET /v1/torrents/{infohash}/magnet?ack=risk` | the magnet of a gated torrent: the one more step of 5.4 |
| `GET /v1/families/{id}` | the members of a family |
| `GET`, `PUT`, `DELETE /v1/watches[/{name}]` | saved searches and their counts of new results (8.7) |
| `GET /v1/torrents/{infohash}/files?limit=&cursor=` | the file list, paged |
| `GET /v1/stats` | counters and rates: numbers only |
| `PUT /v1/crawl` | `{"state":"run"}` or `{"state":"pause"}` |
| `POST /v1/session` | the interface trades a one-time code for a session token (10.5) |
| `GET /v1/shape` | the plates available and the times held |
| `GET /v1/shape/{plate}?at=` | one plate's numbers, now or from a snapshot |
| `GET /v1/live` | sampled events as a stream of JSON lines, for the sieve and heartbeat |
| `POST /v1/report` | `{"infohash":"…"}`: purge and never fetch again |

Search syntax, close to Mote's (`js/query.js`): words (all must match), `"a phrase"`, `-word`, `field:value`,
ranges `size:>1g`, `files:2..10`, `seen:<7d`. Fields: `type`, `ext`, `size`, `files`, `year`, `res`, `seen`,
`first`, `risk`, `v`, `private`. `sort`: `relevance`, `seen`,
`first`, `size`. `limit` 1 to 100, default 25. Paging by an opaque `cursor`; at most 10,000 results
deep. Further fields: `code` and `agree` (how many torrents claim the same main file). Known-bad matches are
left out of every search answer, which carries `hidden: {"known_bad": n}`; `show=known_bad` includes them. An
answer that used a corrected word says so in `corrected`.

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

Not in v1 (question 21.6): it needs the key in the query string, which automation tools log.

### 9.4 What Mote would need (non-binding)

Mote's bridge `/fetch` refuses loopback by rule, and that rule should not be loosened. The route that fits
Mote's model, for its owner to decide as a change to its rules 8 and 9: the bridge reads `endpoint.json` itself
and offers one token-guarded route that forwards a search to that port and nothing else, the answer size-capped
and reduced like plugin results (info-hash and plain name only). Sift's side needs nothing beyond 9.1 and 9.2.

## 10. Interface

[DESIGN.md](DESIGN.md) says how it looks; `design/concept.html` is a study of it with simulated data. This section
holds what must be true of it.

### 10.1 Rules

1. **No packet for a picture.** Plates are drawn from messages the crawl sends and receives anyway. Opening the
   interface changes nothing on the wire. Test: the same simulated crawl with the interface open and closed emits
   the same bytes.
2. **Never an address beside a torrent.** No view, route, export or log joins a node or peer address, or an address
   block, to an info-hash. Node plates and torrent plates are separate populations with no key between them.
3. **Peers are never drawn.** They are people in a swarm. Only DHT nodes appear, and only in groups or without
   their address.
4. **Nothing refused is shown.** Refusals are part of one "not kept" total, with no reason, name or mark of their own.
5. **Every plate says what it is made of**, what one mark stands for, and what it cannot show. An estimate shows its
   range. When there is too little data a plate says so and stays empty.

### 10.2 What is heard and what it can show

| Heard anyway | Kept for plates | Plates |
| --- | --- | --- |
| node id of each node that answers, and of nodes it names | count per 16-bit prefix (256 x 256 grid) | keyspace, well, tide |
| node address | count per /16 block (256 x 256 grid) | addresses |
| `num` in `sample_infohashes` answers | histogram in powers of two | dune |
| `v` tag in answers | count per known client, the rest as "other" | species |
| shared leading bits between a sampling node's id and each panel hash it returned | histogram, 0 to 32 bits | reach (replaces echo) |
| panel counts (8.5) | seen once, seen again, the unseen at least, in two numbers; never per prefix, since nothing of the panel is told for a part of the hashes | the unseen |
| hour of each answer and its /12 block | share of each block's answers per hour of the day, 4,096 x 24 | the turning |
| whether a node heard before still answers | counts by age, from the interval table | half-life |
| steps of fallback lookups | distance at each step, of the latest 100, target not kept | well |
| stage counters | totals per minute | sieve |
| accepted torrents | already in the store | strata, kinship, portraits |

A named node that Sift never contacted is counted apart from one that answered: another node's word is weak evidence.

### 10.3 Estimates

* **Network size** [HYP]. From how close the nearest nodes to a random target are, using the ends of fallback
  lookups already made. Published work found that ignoring missed nodes put earlier estimates wrong by tens of
  percent, and used a correction factor measured with nodes of its own [PAPER]. Sift will not plant nodes, so it has
  no such factor: it gives a range, and calls the result "reachable nodes, at least about". Read-only nodes, like Sift
  itself, are invisible to it. One open implementation fits the distances of a lookup's 20 closest nodes by least
  squares and tests itself to within 20% on a simulated network (the mainline crate's source). If fallback lookups
  prove too few for a stable figure, the tide is dropped, not fed with extra lookups.
* **The unseen** is the panel's estimate (8.5), drawn with both numbers, the words "at least" and its biases. Two numbers that agree are no sign that it is right. It is a count of
  hashes heard, kept or not, and marks none of them.
* **Reach** [HYP, H11]. Kademlia stores a hash on the nodes nearest to it, so the shared leading bits between a
  node and the hashes it returns should pile up near one value. A second pile near zero would be nodes holding what
  they should not. The words are "further than the protocol predicts", never a motive.
* **Chosen ids.** Ids should fall evenly on the grid, so a cell's count should follow chance; a cell far outside it
  is marked. Published counts of fake nodes were about 300,000 in 2011 [PAPER]. The words are "more than chance
  allows", never "attack". Sift's own path through the keyspace also makes cells uneven, so counts are divided by the
  number of answers received for that cell.

### 10.4 What is stored

The marks on screen are a random sample of nodes heard in the last hour: at most 60,000, in memory only, each with 24
bits of its id, its /16 block, its load class and whether it answered. Never a full id or address.

On disk, `shape.redb` holds one snapshot a day of the two grids, the histograms and the 4,096 x 24 table, and
hourly totals: about 50 to 100 KB a day compressed [EST, before the new table], capped at 64 MiB, the oldest
thinned to one a week. A cell with fewer than 5 nodes is
stored and shown as "fewer than 5". Deleting the file loses only history.

### 10.5 Serving it and access

* Static files built into the binary, served at `/` on the API's port, without a token: they contain no data. The
  `Host` check applies to them too.
* `sift open` asks the daemon for a one-time code (128 bits, 60 seconds, used once) and opens the browser at
  `/#<code>`. The page removes it from the address bar and trades it at `POST /v1/session` for a session token,
  kept in the tab's session storage and ending with the daemon's run or after 24 hours. The install token never
  reaches the browser.
* Headers: a policy of `default-src 'none'` with scripts, styles, fonts and connections from Sift itself only, no
  inline script, no framing, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`.
* Names and paths are hostile: they reach the page as JSON and are set as text, never as markup. A test feeds names
  with markup, bidirectional controls and very long runs to every view.
* The page loads nothing from any other host, and has no link that does. Fonts are the system's.

### 10.6 Cost

Drawing uses WebGL, with a still image drawn on the plain canvas where that is missing. With no page open, the live
stream and mark sample are not built, only the counters. Targets, to be measured: under 1% of torrents a second lost
with a plate open; 60 frames a second with 60,000 marks on a five-year-old laptop; under 300 KB for the whole
interface; at most 60 live events a second, sampled above that.

### 10.7 Code

Plain ES modules, no framework, no bundler, no runtime dependency, as in Mote. Where a mark goes is a pure function
per plate (numbers in, positions out), tested without a browser; drawing and events are a thin shell around them.
Tests include: a shared prefix always shares a square; neighbouring blocks on the Hilbert curve touch; the marks of
a plate add up to the count it was given; every plate has its table and its "drawn from".

## 11. Configuration, data on disk, logs

Config: `sift.toml` in the per-user config directory (`%APPDATA%\sift`, `~/Library/Application Support/sift`,
`$XDG_CONFIG_HOME/sift`); flags override it. No file means the defaults.

| Section | Keys, with bounds and defaults |
| --- | --- |
| `egress` | `mode` (none by default, 6.4); `wireguard` (the full path of the imported config, which holds the tunnel's private key and must be owner-only); `interface`; `proxy` (IPv4 address and port, no user name); `proxy_login` (the full path of the file with the user name and password for it, which must be owner-only, 6.4); `dns` (IPv4 address, not a loopback one, since a local resolver asks onward by its own way; this machine's own LAN address is only noticed at the first question, and only in `direct` mode, 6.4); `forbid` (up to 32 addresses or prefixes); `i_understand` |
| `budget` | `queries` 1 to 400 (200); `connections` 1 to 512 (128); `metadata_mb` 1 to 256 (64); `lookups` 0 to 16 (8); `info_dict_mb` 1 to 16 (4), never over `metadata_mb`. Memory (8.4) is a target and has no key |
| `rules` | `auto` (true) |
| `api` | `port` 1024 to 65535 (6785); `origins` (up to 32, written as a browser sends them) |
| `store` | `dir` (the data directory); `max_gb` 1 to 100,000 (20) |
| `bootstrap` | `nodes` (up to 32 `address:port` or `name:port`; the well-known public ones) |

There is no key for either filter. An unknown key, a value of the wrong type and one out of bounds are errors: nothing is
rounded or passed over. Keys of a mode that is not chosen are checked and not used; so is `dns` in
`wireguard` and `socks5` mode, where names go the way of 6.5. In `interface` and `direct` mode `dns`
is needed when `rules.auto` is on or `nodes` holds a name (6.5). A path written as a share (`\\host\share`) is refused, here
and for the config and data directories, since opening one sends packets outside the egress. A mapped drive, a link or a
mount that leads to another machine is not noticed. An error names the line, and the key if it is one of Sift's; it never repeats
what the file holds. The file is the owner's: Sift never writes it or sets it aside. It is read up to 64 KiB.

Data directory: `%LOCALAPPDATA%\sift`, `~/Library/Application Support/sift`, `$XDG_DATA_HOME/sift`.

| File | Holds | Sensitive |
| --- | --- | --- |
| `store.redb`, `index/` | accepted torrents, and what was deleted until the file is compacted (4.5); owner-only. In the folder of `store.dir` if that is set, which then has a `sift.lock` too | the owner's index |
| `index.fell` | how often Sift ended in the search index (4.9); owner-only, gone after a good end | no |
| `index.purge` | that a purge of the index was asked for and is not done (4.5); owner-only | that something was deleted |
| `store.redb.new`, `store.redb.old` | a store being written; the one before an upgrade (8.8); owner-only | as the store |
| `shape.redb` | daily counts for the plates (10.4) | no address, id or hash |
| `deny.bin`, `files.bin` | the do-not-fetch set (4.4); marked file identities, if 4.11 is built | not listable |
| `install.key` | key for `deny.bin`; owner-only | yes |
| `endpoint.json` | port and token; owner-only | yes |
| `tunnel.conf` | the WireGuard config that `sift setup` imported (6.4); owner-only | yes: the tunnel's private key |
| `proxy.login` | the user name and password for the proxy, if the owner puts them here (6.4); written by the owner, owner-only | yes |
| `nodes.bin` | DHT node addresses; the interval table (keyed hashes and times) | public infrastructure addresses |
| `vpn.seen` | nothing; that it is there says that a VPN was seen in `direct` mode (6.4) | that a VPN is used |
| `rules/rules.bin` | the signed compiled rule set | obfuscated (4.3) |
| `rules/seen` | the version of the newest rule set that was ever used (4.9) | no |
| `hashes/` | imported hash sets | no |
| `sift.log`, `sift.log.1` | 1 MiB each, owner-only | see below |
| `sift.lock` | one instance per data directory | no |

Each JSON or binary file of Sift's own is written through a temporary name and renamed. One whose content is not what
Sift writes there is damaged and is set aside as `<name>.unusable-<time>`, except rule sets, `rules/seen`,
`install.key`, `deny.bin` and `files.bin`, where 4.9 applies. One that cannot be opened or read is not damaged: Sift
tries again for a third of a second, then says so and leaves it. A link that leads nowhere counts as that, not as a
missing file, so a disk that is not mounted is no first start.

`install.key` is made once, never replaced, and not made anew while `deny.bin` or `files.bin` is there. Those two are
written only after they were read, or found missing, in the same run. With the key there and no list, Sift says so in the
log and begins an empty one: the list was deleted, or the first start was cut off between the two files. A secret file is made owner-only in the call that
creates it. One that another account can open is refused and left where it is; the system's administrators do not count, as
they can read everything. Deleting a refused `endpoint.json` is safe and makes a new token; deleting `install.key` is not.

Logs hold state changes, counters and errors by kind. Never: a torrent name, a path, an info-hash, a peer or
node address, a query, the token. Every line passes a redactor (hex runs of 32 or more, IPv4 addresses) as a
second guard, with tests, as in Mote's `log.rs`.

## 12. Hostile input

Every byte from the network is hostile. Beyond the caps in section 13:

* **KRPC:** a response is accepted only from the address asked, with the transaction id sent (random, from
  the OS RNG), within its timeout. `nodes` entries with an address in any range of IANA's IPv4
  special-purpose registry (private, loopback, carrier-grade NAT, link-local and the rest), multicast or reserved
  space, port 0, or one of this machine's own addresses are dropped. `samples` not a multiple of 20 bytes drops the response. A node that lies about
  `interval` only slows Sift toward itself.
* **The proxy** (`socks5` mode) is the owner's choice, but its answers are not encrypted, and anyone on the way can write
  them. No answer can name a place where Sift then sends (6.4), each has a fixed longest length, and what does not fit ends the
  attempt.
* **Nodes that answer only in the slower rounds** of the send rate (8.4) make every other round look like a loss. An attacker
  whose nodes get a large part of the queries, and who can tell the rounds apart, can hold Sift at about a third of its budget (56 of 200 a second
  in simulation, where 900 of 1,000 answered in slower rounds and 300 in others). It costs speed only; no limit gets looser.
* **Peers:** addresses from `get_peers` are filtered the same way, so a DHT node cannot aim Sift at a LAN or
  loopback address. Slow senders hit a stall timer and a total timer. `metadata_size` is checked before any
  request; data past it ends the connection. The hash (SHA-1, or truncated SHA-256) must match before anything is parsed.
* **Bencode:** depth, size and key-count caps; unsorted keys are tolerated when reading only
  because the hash is taken over the raw bytes as received. A duplicate key in an info dict refuses it (7).
* **Poisoning:** anyone can publish a torrent with any name. Sift treats names as claims, shows estimates as
  estimates, and cannot be made to fetch content.
* **Claims before proof:** a peer that names a large `metadata_size` is given no memory for it: what a connection
  holds follows the bytes that arrived. The budget for metadata in flight (8.4) does count what was promised, or many
  fetches could begin and none have room to end; it keeps half for dicts of ordinary size.
* **A web server** (6.7) is believed in nothing but where its answer ends. TLS is `rustls`; of HTTP Sift reads
  one answer to one GET with a small parser of its own, which takes a length, chunks or the end of the connection, refuses what
  programs read differently (both a length and chunks, two lengths, lines that end in a bare line feed, folded headers),
  unpacks nothing, and takes a connection that ends without TLS saying so as cut. The addresses of its name pass
  the filter as those of nodes do.
* **Resource attacks:** every table in memory is bounded with eviction; no allocation is sized by a remote
  number without a cap.
* **The API:** query length, clause and depth caps; a linear-time parser; no regular expressions from clients.

## 13. Limits

| Limit | Value | Over it |
| --- | --- | --- |
| UDP packet accepted | 2,048 bytes, in `socks5` mode with the 10 bytes of the proxy's header | dropped |
| Proxy: its relay stands / nothing comes back from the relay (6.4) | 10 s / 20 s | the way out is lost |
| `direct`: the keeper looks for a VPN / its yes counts (6.4) | every 1 s / 5 s | all sending stops |
| `direct`: addresses that a VPN may leave out (6.4) | 65,536 | not known whether it is on |
| `direct`: changes of the sign told as they come | 20 an hour | told once the state has lasted 1 minute; that a VPN is gone at once (6.4) |
| Linux: one list of routes that is read / routes of all rules together | 8 MiB / 262,144 | not known whether a VPN is on |
| Proxy: user name, password | 1 to 255 bytes each, one line each | Sift does not start |
| DHT nodes waiting to be asked | 65,536, and 4 of one /24 (8.2) | the latest that one other named makes room for one that is believed or apart; anyone else is left out |
| Nodes that one /16 names | 256 new ones a minute (8.2) | left out |
| Nodes listened to although they want to be asked again within 6 hours | once in 6 hours each, 65,536 of them | what they name is left out; their hashes are taken |
| DHT nodes kept to start from | 2,000, one of each /24 | the oldest of the most crowded /16 makes room, every 5 s at most, or at once for one of a rarer /16 (6.5) |
| Asking for the bootstrap list | once, then after a pause of 1 minute that doubles up to 1 hour and is not short again within 2 hours; 30 s after the loss when the way out was lost during the last time (6.5) | waits |
| Time F reads on after a stop (8.2) | no dict is begun after 1 s, and none is waited for after 2 s | given up, neither stored nor marked |
| `nodes.bin` | 25,702,154 bytes: as much as both of its lists need | set aside |
| Hashes that wait for the node that sampled them | 50,000, and 128 of one /24 (8.2) | the /16 with the most loses its worst; of a /24 the new one is left out |
| Nodes that sampled a hash and are asked in one round / told apart when they are counted | 4, each of another /16 / 16 | of more, the one whose /16 waits with the most is left out / not counted |
| Hashes put to rest or woken in one call | 64 | the rest in the next call |
| Lookups that wait | 4,096 | the /16 with the most loses its worst; that is no failed round (8.4) |
| Nodes of one answer in a lookup | 6, of which 3 are asked, and one of each /16 in the whole lookup | rest ignored |
| Nodes a lookup can begin with | 4,096, and 32 of one /16 | the last one with these 12 first bits of an id stays; of a /16 the new one is left out |
| Questions about peers to one /16 | 256 a minute | waits |
| Named nodes that did not answer a lookup | 131,072, for an hour each | only samplers are asked |
| Hashes known only from strangers' questions (6.8) | 256 at once, 4,096 a day, each looked up once a day | left out |
| Hashes the panel follows (8.5) | places for 416,640 of 12 bytes, in rows of 32, one hash in 64 at first | half as many are followed, and each counts double |
| Answers of one /16 that count for the panel / hashes of one answer | 32 an hour / 20 | not in the panel |
| Decided hashes in the panel before anything is told of them | 50 to 79, by the factor of the run | "too few to say" |
| Torrents that wait to be fetched, with the questions under way | 5,000 | nobody is asked about peers until one is fetched |
| A hash given again in one answer | counts once | the rest ignored |
| Peers kept of a torrent / of one address / addresses of one /24 | 32 / 4 / 4 | rest ignored |
| `nodes` used per response | 16 | rest ignored |
| `samples` used per response | 100 | rest ignored |
| KRPC timeout | 2 s | counted unanswered |
| TCP connect / handshake / piece stall / whole fetch | 0.4 to 2 s (H12, 8.3) / 5 s, both handshakes together / 3 s without a whole new piece / 15 s | closed |
| Successful connections that set the wait | the last of each of 256 networks of /16, and at least 32 of them | the oldest goes; below 32 the wait is 2 s |
| Successful connections of attempts that waited 2 s, which can only make the wait longer | the last of each of 17 networks of /16 | the oldest goes |
| Peers whose last connection is remembered | 500,000 in memory, 8 of one /24 | the oldest of least use goes, or the new one is left out (8.2) |
| A torrent whose peers rest / a dict that finds no room | 5 s / 3 s | the next node that sampled it is asked; counts against nobody |
| All fetches of one torrent | 30 s, and the peer under way its own 15 s | no further peer is tried; the next node that sampled it is asked; counts against nobody |
| Hashes let alone because their peers were not to be had in two rounds within an hour | 65,536, for 1 hour | not remembered, so asked about again |
| Dicts with the right hash that wait for the filter | 256 | the workers wait; at the end of a run 2 s |
| Info dict size | 4 MiB (configurable to 16 MiB) | connection closed before anything is asked; the size is the peer's claim, so it counts as a failed round (retry filter, 4.4) and not for the do-not-fetch set |
| One peer: its extended handshake / bytes nobody asked for (other messages, repeated pieces) | 16 KiB / 1 MiB in all | closed |
| Bencode depth, info dict / DHT packet | 64 / 8 | refused |
| Bencode values in an info dict, keys included | one for every 3 bytes of the size limit, at most 2,097,152 | refused |
| Name | 1,024 bytes | refused |
| Path component / depth | 1,024 bytes (names of 130 Cyrillic letters have more than the 255 that most file systems stop at) / 32 | refused |
| Path components per torrent, a directory counted once for files that follow each other in it | 524,288. So a list in an unlucky order, where no file shares a directory with the one before, is refused from about 87,000 files in five directories each, or half as many with both spellings. At the default size limit that takes names of a few letters | refused |
| Memory of one parse, beside the dict itself | at worst 53 MB while it is read (measured) and about 75 MB with the record written, which can be three times as long as the dict [EST], whatever the size limit; the rows on values, files and components bound it | nothing to refuse |
| Files per torrent, padding not counted | 100,000 | refused |
| All paths of a torrent written out | the info dict size limit (only a v2 tree, which names a directory once, can go over it) | refused |
| Extra string fields and names of other keys | 512 bytes each | refused |
| Other keys | 16 | refused |
| Query string | 512 bytes, 16 clauses | `400` |
| Results per page / depth | 100 / 10,000 | `400` |
| Searches at once / time | 8 / 2 s | `429` / `503` |
| Report body | 256 bytes | `400` |
| Tunnel: connections, those still closing included | 512 | one that is closing makes way, otherwise the attempt fails |
| Tunnel: packets waiting for the socket / datagrams waiting to be read | 256, of which TCP fills 128 / 1,024 | dropped and counted; TCP waits |
| Tunnel: memory per connection, received / to send | 128 KiB / 4 KiB | the other side, or Sift, waits |
| Tunnel: a closed connection whose other side does not close | 2 s | reset |
| Tunnel: asked of the system for what arrived and was not read yet | 2 MiB; the system may give less | packets lost, which TCP makes up for slowly |
| Tunnel: a name server's answer | 2,048 bytes | not read; the next server is asked |
| Names looked up at once / addresses used per answer | 16 / 16 | the lookup fails / rest ignored |
| Tunnel config | 64 KiB, 8 addresses under `DNS` | `sift setup` says so and imports nothing |
| Rule-set file / update download | 4 MiB, and 64 bytes for its signature / 64 MiB | refused |
| HTTPS: all that stands around a file, headers and trailers together / the line before a chunk | 32 KiB / 256 bytes | the fetch fails |
| HTTPS: redirects / addresses tried of one name / a path | 3 / 3 / 4,096 bytes | the fetch fails |
| HTTPS: nothing happens, in either direction or while connecting / a rule set in all, redirects included | 10 s / 120 s | the fetch fails |
| Files asked for at once (3) | 1 | the keeper does not ask; the crawler lets one more wait and ends at the next |
| Rule set: texts and chains / bytes of a text / tokens of a sequence / bytes of a window / count of window lengths (4.3) | 120,000 / 128 / 8 / 64 / 48 | the rule compiler fails, and Sift refuses the file |
| Rule set: windows that say nothing alone / beginnings of chains (4.3) | 4,096 / 1,024 | the rule compiler fails, and Sift refuses the file |
| All rule-source entries together, compiled | 240,000 alternatives, the same ones counted each time | the rule build fails |
| Version of a rule set above the last one, or of the first one (16.3) | 1,000 | `sift-rules` makes none |
| Work of the filter on one torrent (4.2) | 2,000 million steps | refused |
| Files that keep an identity, per torrent | 64 | the largest file, then programs and installers, then what else is on the list of 5.4, then the others, the larger first (5.1); the rest have none |
| Campaign / odd one out / common file | 5 torrents and 5 titles / 5 copies / more than 20 torrents | below: no mark |
| Rows looked at for one verdict (5.3): a program / a title | 5 titles and 21 others / 1,000 torrents that hold something and 1,000 that do not | the rest is not counted, which can only take a mark away |
| Work for the index in one commit because of others (5.3): rows looked at / torrents of a round | 1,000 / 2,000 | a round over all torrents, which goes on with the next commit |
| Saved searches | 32 | `400` |
| Record on the pipe (3) | 16 MiB; none is longer unless the size limit for info dicts was raised. The keeper takes about 45 MB to read one, its bytes included (measured) | refused |
| Records and sightings waiting for a commit (8.6) | 16 MiB, and one record more. Deletions and what the index says are not held to it, since they must not be refused: who deletes many commits in between | the keeper commits before it takes more |
| A word in the index (8.6) | 64 characters | the rest of it is left out, also when it is asked for |
| Words of the paths of one torrent in the index | 32,768 different ones, and 256 KiB of them; the name's are all taken | the rest is left out (8.6), and the log has how many torrents that were |
| Text that the index writes anew at once because numbers changed (5.3) | 8 MiB, and one torrent more | the rest keeps its old numbers until the next time, 30 s later |
| Text waiting for the index's thread / memory of that thread | 4 MiB, or one torrent that is larger / 32 MiB | the writer of the index waits / writes a segment |
| The index is made anew after damage / Sift ends in it (4.9) | twice in a run / 3 times | its files go, and no search until the next start |
| Another program holding `store.redb` when it is opened | for 5 s, and 0.3 s when it is opened again while Sift runs | the store is not opened |
| File list read from the store | 16 MiB unpacked, looked at before memory is taken | that torrent counts as damaged (8.6) |
| Stored-hash filter | 100 M hashes, 125 MB | more are not added: a stored torrent may be fetched again and is then a sighting |
| Saving the store or the do-not-fetch set fails | for 60 s, tried every 5 s | the crawler stops, and Sift ends |
| One rule-source entry, compiled | 1,024 bytes of pattern, 32 of the id, 4,096 alternatives, 4 windows, 3 characters at least in each piece of fixed text beside a `*` | the rule build fails |
| One file of rule sources, or the list of ordinary words | 16 MiB | the rule build fails |

"Refused" means refused whole and added to the do-not-fetch set (rule 2 of 4.1). Every row has a test for
the refusing case.

## 14. Platforms

Windows x64, macOS (universal), Linux x64 and ARM64 (static musl). Per-OS facts that are [UNK] until run:
interface binding (6.4), owner-only file permissions on Windows (an ACL, as Mote does), behaviour under
Windows Defender's network inspection. No service installer in v1: a systemd unit, a launchd plist and a
Task Scheduler entry are documented.

## 15. Testing

Tests never touch the public network. On Linux CI the test step runs in a network namespace with only
loopback, so an accidental public send fails the build.

* **Unit:** every pure decision as a table. Access rules (`host_allowed`, `origin_allowed`, token check,
  `egress` checks, address filters, redirect checks, signature verification) each have an accepting and a
  rejecting case. Every limit in section 13 has its refusing case.
* **Filter:** against synthetic rule sets built in the test. Normalisation tested with invented tokens under
  substitution, confusables, separators and mixed scripts. Tests for: no switch exists; order (nothing
  written before the filter ran, checked at the file of the store right before each write); refusal leaves nothing in the
  store, index or log: after a run of both processes the whole data directory, the names of its files and all that was
  printed are looked through for every refused word and hash, raw, in hex and in base32, in either case, in UTF-8 and UTF-16,
  and a test plants each form to show that it is found. What is packed that look cannot see, so the store is asked as well; a crawler that sends what no filter read; re-scan and purge; fail closed for each row of 4.9. The real rule set is tested only
  in the private repository. The glob compiler is tested here on invented entries: each kind of wildcard, the
  same answers as a reference matcher, and a failed build for each entry it cannot express.
* **Malware:** file identity from generated v1 and v2 torrents (same file, another name: equal; another piece
  length: different in v1; the last piece with padding and without; names and orders by chance; the 64 that are kept; a
  hybrid with the root of one file and the pieces of another).
  Each rule of 5.3 at and below its threshold, and re-marking of stored copies: after a deletion, in a new file, and with a kill
  or a power cut at each step, all marks are what the torrents that are there say, and an index that follows ends with the same. Cases that
  must **not** be marked: a runtime shipped inside 50 programs; one film under five titles; a genuine program
  published again under five film titles (the copies are marked, the original is not); a program torrent with no
  other sign; a program whose title five video torrents copy; four copies with one odd; a smaller copy among larger ones; a torrent sharing a harmless
  file, a name or a size with a marked one; discs and courses whose shared files others publish under film titles; hybrids that contradict each other. Each signal of 5.2 firing, and the smallest change after which it does not; the table
  of honest torrents with every signal they get. The labels on every ending of the list; a gated magnet refused without
  `ack`; the hidden count; no output containing "safe".
* **Processes:** the pipe's types cannot carry a string from a refused torrent (a compile-time test); on
  Linux and Windows a hostile crawler, started by the real keeper, tries what it gave up and must fail. The same tries
  without a sandbox must succeed, or a try that is wrong would pass. The terminal, IPv6, `io_uring`, `pidfd_open` and the
  clipboard are not there on every machine: where one fails without a sandbox too, the test says "not shown here", and its
  refusal in the sandbox proves nothing there. So the two filters are also run in the test itself, over the calls they have
  to refuse and to let through, whatever the kernel at hand allows. The crawl's own needs (sockets, timers, threads,
  memory) are exercised in the same sandbox, and kernels that lack Landlock or the filter are imitated.
* **Simulated DHT, in process:** the `Transport` simulator, no sockets, paused tokio time, seeded. Node
  behaviours: honest, as the program it claims to be (one gives only filters for `scrape`, one never looks at it), without
  BEP 51 in three ways (nodes, an error, silence), silent, slow, wrong transaction id, wrong source, giant or malformed answers, private
  addresses in `nodes` and peers, lying `interval`, another id or other samples with every question, invented hashes,
  endless new nodes, sybils in one /24, and nodes that ignore who asks too often. Peer behaviours: dead, refuse,
  slow to connect (0.5 to 3 s), slow drip, wrong hash, oversize, extra data, encrypted only, a reset, and pieces sent as Transmission and libtorrent
  send them. The world knows which hashes and info dicts can be found, so coverage and yield are measured against the
  truth; hashes from answers a careful crawler must not believe exist nowhere else in it,
  and the nodes in answers it must drop are at addresses nothing else names.
* **Finding peers:** the walk and the search for peers run together in the simulator with H1 on and off, and a run fails when H1 costs more than its bound (8.3). A
  gang of 3,600 hosts with a /24 each, or of 960, among 2,000,000 nodes must get under 10% of the torrents to fetch, and one of 3,600 with a /16 each under 30%, and each under 20% of the questions about peers, from minute 5 to 10 (a model without packets). A torrent that others lie about
  is asked of every sampler that is known, day after day, before it is barred. Each row of 13 that begins with "hashes", "lookups" or
  "torrents" has its case for the last that fits and the first that does not; full queues drop and go on, and one call does a bounded amount of work. A round, a claim that is let go, a lost way out and a
  silent one each have theirs.
* **Emission proofs:** every simulated run records each byte Sift emits, and `run` fails at its end when any of it is not
  in 6.2. No test has to ask for it, and a simulator cannot be made outside `run`. The checker shares no code with Sift's
  encoders and parsers. It checks:
  * *Form.* Each of the three questions, both handshakes and a request has one form, compared byte by byte. A stream is read
    over its whole length, however it was cut into writes; it may end inside a message only when the way out was lost,
    the peer reset the connection or a later write on it failed. What does not fit is named: a query outside the three, a missing `ro=1`, `v`, `scrape`, any response or
    error, any extended-handshake key but `m`, each other peer message, a piece asked for twice.
  * *Who learns of a hash.* `get_peers` only for a hash that an answer or a stranger's question named, first to a node that
    sampled it, then to at most two rounds of others in 24 hours (8.4): 16, or more for a run that names a higher `lookups`. A connection only to a peer that was named, and a handshake
    only for a hash it was named for. Answers count only from the address asked and with its transaction id.
  * *What must say nothing.* One node id in a run, and another in the next. Transaction ids, targets and peer ids show no
    constant, counter, fixed part or small set of values. No target and no peer id comes twice, no target is near a known
    hash or the node id, and no peer id holds a part of its hash or of the node id. Node ids, targets and peer ids do not hold
    the program's name or version, or the machine's name, user or address. In a transaction id four letters come up by chance,
    so there only a repeated part is found.

  A fault names the packet's number, time, destination and rule, never its bytes. A test of the simulator that sends
  something else on purpose waives rules by name, and a scan lists every such line, and every one that names a higher
  `lookups`. A run of Sift itself waives nothing, with one exception: the measurement of H1 (8.3) may waive "the sampler is
  asked first", and only that, since with H1 off the sampler is not. Source scans fail on the words of
  forbidden messages in the program, on any other word in the two encoders, and on any socket opened outside `Transport`.
  * *The system's sockets* (`direct` mode) have a recording of their own: a node and a peer in the test process, on `127.0.0.1`,
    write down what reaches them, and `emission::check` judges it with no rule left out. It shows what arrived, not packets to
    somebody else: against those, a build for tests refuses every address but this machine's before the system is asked, and a
    scan lists the four places where a socket is told an address.
  * *A VPN that goes* (6.4): the loop of `direct` runs over the simulator with somebody who sends without end, and nothing may leave later
    than 6.4 says. What the systems list is tried with made-up lists, in the bytes the kernels use, on every system.
  * *Questions about names* (row 1) in `direct` mode: a name server in the test process, on `127.0.0.1`, writes down what
    reaches it. The recording names the server and the names of the config; the check then allows there the one A query for
    one of these names, byte by byte, and finds ids that are constant or counted. The source ports are looked at in a test of
    their own.
  * *The proxy* (`socks5` mode, row 10) is one in the test process, on `127.0.0.1`, that carries UDP and TCP to a node and a peer
    there. It writes down every byte that reaches it. `emission::proxied`, written from the RFCs and not from Sift's encoder,
    allows the greeting, the login only where it was asked for, one request that says nothing of this machine, and the header of
    a datagram, and takes them off. What is left has to be exactly what the node and the peer got, and that is judged by
    `emission::check` with no rule left out. Each fault it knows is planted by a test. A scan lists each line where the sockets
    of this mode are used. As in `direct` mode it shows what arrived, not packets to somebody else.
  * *HTTPS* (rows 8 and 9): a web server in the test process, with an authority and certificates made anew by each test, so that no key is in
    the repository. It is reached through the simulator, and through each real way out: `direct` and `socks5` on `127.0.0.1`, `wireguard` to an
    endpoint there and to a web server behind it. The check knows a host only when the run names it, with its address, and then
    allows there TLS alone: a first message in which each field has its one value, with the name of that host, no ticket, no early data
    and no list of protocols; random values, session ids and keys (also the one a host asks for in a second message, and that of TLS 1.2) that never come
    twice, are not constant and hold no name of this machine; the
    records in their order; no alert in the clear; and no more sealed bytes than one request has. What is sealed only the server
    can read. It holds the request against the one form it may have, reads on to the end of the connection, and the test fails when the request differs or
    anything follows it, a goodbye included. A name of 4 or 5 letters is a fault only the second time in a run, since chance can write it once: most tests open
    too few connections to see one that leaks now and then. The check is written from the
    RFCs and not from `rustls` or Sift's own encoder. Each fault it knows is planted by a test. Not checked: lengths and moments as a
    way to tell Sift from other programs.
  * *Not covered:* what goes around these: the tunnel's own packets, the tunnel's DNS questions, which its own tests compare, and what the system adds by itself to a connection (row 5). Each needs its own recording; `emission::check` judges
    the DHT and peer messages in one. Nor whether requests fit what the peer said (its number for `ut_metadata`, the size),
    how often a node is asked (8.4), whether a node asked was ever heard of, or whether bytes that look random can be guessed.
* **Egress:** interface vanishing, address changing, a `forbid` hit:
  sending stops within the stated time in the simulator. Each way in which a proxy fails (6.4) stops all sending and is told,
  shown with real sockets and shorter times. In `wireguard` mode the outer socket's bytes are
  recorded too: only WireGuard messages to the endpoint, and with the handshake withheld, only attempts at one. A capture on the real interface is taken by hand at M1 and recorded as run or never run.
* **The panel:** in the simulator, and in models of days without packets, also when hashes come and go, the estimate stays under the truth; how far under is recorded for each
  world, also for nodes that repeat themselves; with invented hashes injected it rises, and the test records by how much. The same crawl with everything kept and with everything refused gives the same figures, hour by hour, and none
  changes within an hour.
* **Fuzz** (libFuzzer, targets in the form of cargo-fuzz): bencode, KRPC message, BitTorrent and extended handshakes,
  `ut_metadata` message, info dict to record, messages of the pipe in both directions, normaliser, rule-set file, rule
  sources, query parser, config, manifest, the answers of a name server, of a proxy and of a web server, the WireGuard config, datagrams from outside to the tunnel's
  socket, IP packets into the tunnel stack, `nodes.bin`, and a record as the store keeps it. A target asserts what has to hold, not only that nothing panics: what has
  one written form is the same when written again, what is taken is bounded by what came, no address the filter of
  section 12 refuses comes out, and what is read of a connection is what was sent on it. The seeds are written
  by a script. What is fuzzed has the versions Sift is built with. A log says where a failure is and gives its input in
  base64, never as text: a panic may quote what looks like a name.
* **Property:** a stored record round-trips; the index never returns an id the store lacks.
* **The store** on a disk in memory: cut off after each step that reaches the disk, as by a kill and as by a power cut that
  keeps any part of what was not synced; an error at each step, also one that is told although the work was done; a full
  disk. And on a real one: a keeper killed again and again while it adds, sights and deletes. Each time all torrents and all their
  numbers are held against a model, so that one sighting too few or too many shows.
* **The index** in the same way, against the store as its model: cut off after each step, its files damaged, a full disk, a store that is
  older, another one, or written anew (8.6). After each, the ids in both have to be the same, and so the score and the band of each torrent. For the marks of others (5.3)
  that is tried with torrents by chance that come and go, while the index stops in the middle, starts again and is purged.
* **Interface:** the pure layout functions and words under vitest with a coverage gate; the rules of 10.1 as tests;
  every screen and plate run by hand in a real browser at 1280 and 390 px, and recorded as run.
* **Benchmarks** (not gates): ingest and query on 1 M and 10 M synthetic torrents.

Coverage is a gate (90% of lines to start; raised, never lowered; branches are not measured, which needs a nightly compiler). "Known gaps" are written down as
Mote does: what was run, where, and what never was.

## 16. CI/CD

### 16.1 `ci.yml` (pushes to `main`, pull requests)

`cargo fmt --check`; `cargo clippy --all-targets --locked -- -D warnings`; `cargo test --locked` inside the
loopback-only namespace; coverage with its thresholds; a check that a release build compiles, and does not with the
feature that lets the key of a test count (4.9); a dependency check for licences (permissive only)
and advisories. Every crate of Sift's own has `#![forbid(unsafe_code)]`
but one small crate for system calls (socket options, file permissions, the sandbox), which is reviewed line by
line. Dependencies hold `unsafe` too, and one of them is here as a copy, `third-party/getrandom` (17): its one call was
written for Sift and is reviewed in the same way, and tests pin every file of the copy.
New and updated dependencies pass `cargo vet` before they merge. A second job runs the interface's lint, tests, coverage and colour checks.
Concurrency and permissions as in Mote's `ci.yml` (`contents: read`, superseded PR runs cancelled). No Pages
deploy: Sift has no site.

`fuzz.yml`, with the same permissions and also without a network, first shows that a planted panic is found, then runs
each fuzz target for 60 s; a nightly schedule runs each for 30 minutes. It uses the pinned stable compiler, so without
AddressSanitizer: `unsafe` is only in `sift-sys`, which no target reaches, and in dependencies.

### 16.2 `release.yml` (tag `vX.Y.Z` matching `Cargo.toml`; PRs build only)

Matrix as Mote's `bridge-release.yml` without Android: `sift-windows-x64.exe`, `sift-macos.tar.gz`
(universal, one plain entry), `sift-linux-x64.tar.gz`, `sift-linux-arm64.tar.gz`; each smoke-tested with
`--version`. The `release` job runs in the `release` environment, which alone holds `SIFT_RELEASE_KEY`:
it checks the tag, writes `sift.manifest` (version and a SHA-256 per file), signs it with Ed25519, verifies
the signature against `release-keys.txt`, writes `SHA256SUMS`, and publishes. No key, no release. Each file
also gets a GitHub build-provenance attestation (`actions/attest`; checked with `gh attestation verify`), and
a second job rebuilds the Linux targets from the tag and fails if the bytes differ. Reproducible Windows and
macOS builds are [UNK] and not promised. Release
profile as Mote's, but `opt-level = 3` (speed over size) and `panic = "unwind"`, which 4.9 needs.

`sift update` (explicit only): fixed URLs, every redirect checked, signature before parsing, strictly newer
version, SHA-256 of the download, exactly one regular file unpacked, swap with rollback; does nothing in a
debug build. This is Mote's `update.rs` contract.

### 16.3 Rule-set releases

Built and signed in the private rules repository with a separate Ed25519 key (`rules-keys.txt` in the binary; file and
signature are described in 4.3), published as a release asset on the public repository. A rules signer cannot ship a
binary and the release key cannot ship rules.

Sift asks for it at one address (6.7): the file `rules.bin` of the release with the tag `rules`, which is replaced for a new version. So the address
never changes, and asking for it does not say which version is there.

`sift-rules` (4.3) does both in one step, so that no unsigned set lies about: `sift-rules key FILE` makes the key and prints
the line for `rules-keys.txt`; `sift-rules build` compiles, signs and writes a new file, which is what `rules/rules.bin`
holds; `sift-rules check` compiles and writes nothing, and needs no key. The key is read from a file that only its owner
can open, or not at all.

The version is given by hand, and with it the last rule set that was published (`--after FILE`), or `--first` when there is
none. A Sift that has seen a version never takes a lower one (4.9), so the new one must be higher than that of the file, and
by 1,000 at most: a slip that lands far too high could never be taken back. Of the old file the digest has to fit, and
the signature need not, since its key may be gone: the program says the version of that file and whether it is signed
with the key given now, with one Sift knows, or with neither. `--oldest` may not be newer than the program itself. The
finished file goes through the check of 4.9 with the key that signed it before it is written. The program says which
version of the normaliser the set is for, and whether its key is in the `rules-keys.txt` it was built with: if not, no
Sift uses the set.

### 16.4 Git workflow

As Mote: never commit to `main` after the import; branch, PR, green CI. A PR that changes an access rule,
the packet table or the filter's order says so in its description.

## 17. Dependencies (intended; each confirmed by the licence check)

tokio, axum, serde, toml, redb, tantivy, unicode-normalization and crc32fast (both for the index), miniz_oxide, sha1, sha2, socket2, rand, rustls over the `Transport` with webpki-roots (rule
and program updates only, so they too go through the tunnel), boringtun and smoltcp (6.4; boringtun brings ring, whose C
and assembly seal the packets), ring for Ed25519 signatures (not aws-lc-rs as Mote: ring is there already, and aws-lc-rs
would add a second library of C and assembly for one function), and on Linux the seccompiler crate (Landlock without
exceptions is three calls, so it needs none). No BitTorrent or DHT crate. No code is taken from any project without a
licence (rusty-magnet shows none). The normaliser's table is made from Unicode's data files (4.2), under the Unicode
licence v3: its notice is in `NOTICE`, and `sift licenses` prints it. miniz_oxide packs the
lists of files: zstd is 5.0% smaller, and a large C library that would read what strangers wrote (8.6). A Unicode crate is not used there, since it would
bring a Unicode version of its own. The index does use one, since a word that a new version folds otherwise only has it made anew.

**Tantivy with one feature.** Without its usual ones it brings no zstd, which is C, no lz4, no stemmers and no stop words. The keeper turns on `mmap` (8.6), which
adds memmap2, fs4, tempfile and what they need. In all it is 112 crates more in the lock file, 98 of them built for some system. Nobody we import has vetted them, and neither
have we: `supply-chain/config.toml` says for each what needs it, whether it has `unsafe`, and what its build script does. Those scripts were read. The code is in
both processes, since they are one program, but the crawler never calls it; one crate (inventory) runs a little code of its own before
`main` in both, which notes types in a list.

**HTTPS without hyper.** What is needed is one GET with one answer per connection. rustls with webpki-roots adds five crates (rustls,
rustls-webpki, rustls-pki-types, webpki-roots, once_cell). hyper with what joins it to rustls and to a stream that is not
tokio's would add about twelve more to vet, some with `unsafe`, and put a client for all of HTTP/1.1 within reach of a hostile
server: pooling, upgrades, informational answers handed on, trailers. The parser in `sift_wire::http` has no `unsafe`, does only
this, and is fuzzed. It is a parser more to keep right, and its bytes come only from a host that proved its name.

rustls is used with its provider for ring, which was in the tree already, with its random numbers. rustls marks that provider as deprecated since 0.23.48, since it has no key exchange
that withstands a quantum computer. What is fetched is public and signed, so what could be read one day is which file
was asked for. The other provider, aws-lc-rs, would be a second library of cryptography in C. When rustls drops this one, that has to be decided anew.

webpki-roots is Mozilla's list as data, under CDLA-Permissive-2.0: no copyleft, but its text has to go along, so it is
in `NOTICE`. The list ages with the program. If the hosts of 6.2 move to an authority that is not on it, fetching fails with "certificate", and
`sift rules import` and a download by hand remain.

**getrandom 0.2, a copy.** boringtun and ring need this version, the last of its line, which links `bcrypt.dll` on
Windows and so keeps the crawler from starting (3). `third-party/getrandom` is 0.2.17 (MIT or Apache-2.0) with one file
of its source changed, the one for Windows, which now calls `ProcessPrng` as getrandom 0.3 and later do; Linux and
macOS get what was published. Looked at first and not possible: a newer boringtun (0.7.1 is the newest, and
x25519-dalek 2 and ring 0.17 need getrandom 0.2 as well), and getrandom's own way to register a source, which it does
not use on a system it knows. `cargo deny` looks for advisories only in what comes from crates.io. So the fuzz targets,
which run on Linux only, are built with the published 0.2.17, and the look at their lock file finds an advisory for it;
a test holds both, the lock file and that step of `ci.yml`. Another test pins every byte under `third-party/`, since
the other scans do not read it. The copy goes when nothing needs getrandom 0.2 any more.

Possible and not taken: a small crate named getrandom 0.2.17 that passes the call on to a published newer one. It would
need no `unsafe`, but Linux and macOS would get other code for their random numbers as well, and there would be more
packages to vet: four with getrandom 0.3.4, which in a release build also ignores a result of `ProcessPrng` that is not
TRUE, and two with 0.4.4, which looks at it. The copy changes Windows alone, and there by one call that can be read in
a minute.

## 18. Milestones

| # | Content | Exit criteria |
| --- | --- | --- |
| M0 | This spec agreed; private rules repository set up (done) | the open questions M1 needs are closed (5, 14); 13 and 15 wait for evidence |
| M1 | Wire code, `Transport`, simulator, emission proofs, the two processes, the `wireguard` egress | all of 15's network tests green; on each offered OS a capture, against a tunnel endpoint on the owner's own network, shows only packets to it; the Linux sandbox tests pass; **no packet has gone to the public network** |
| M2 | Parse, filter, do-not-fetch set, store, index, re-scan and purge | filter tests green; storage benchmark run and the engine decision recorded; bytes per torrent measured |
| M3 | First live run, by the owner, through a tunnel, with the real rule set in place | 24 h run; every measure in 8.5 published and the coverage targets set; `Ns`, the share of torrents with a file identity and H1 to H6 and H9 to H12 decided; plate counts recorded from the first hour, so their history starts there |
| M4 | API, malware signals and marks, families, saved searches, hash import, stats | API and malware tests, the must-not-mark cases included; a second program finds and queries Sift through `endpoint.json` |
| M5 | Interface: search, results with portraits, first start, status, and the first seven plates | the rules of 10.1 tested; each plate compared by hand with the raw counts behind it; the tide kept or dropped on evidence |
| M6 | Release pipeline, `sift update`, rule updates, docs, the `socks5` egress | a signed release installed and updated by hand on Windows and Linux |
| M7 | The benchmark (8.10) | run twice, published with its scripts, whatever it shows |
| Later | Mote hook, Torznab, IPv6, encrypted peers, the `interface` egress, a finder for free proxies (6.4), OS sandbox on macOS | each by its own decision |

## 19. Risks

| Risk | Response |
| --- | --- |
| The filter misses material (4.8) | adult drop, report route, re-scan, plain words in the docs; residual risk stays |
| Legal exposure of the owner or users | open questions listed in 4.10; no conclusions here |
| The rule set leaks or is reversed | accepted and stated (4.3) |
| The tunnel stack fails under load or has a flaw a hostile peer can reach | M1 load test; fuzzing; it runs in the crawler, which cannot write a file; `forbid` guard; namespace advice |
| boringtun is being restructured upstream | pinned release; GotaTun as the alternative (21.13). A second one is defguard_boringtun 0.7.3 (BSD-3-Clause), a fork that takes x25519-dalek 3 and with it the repaired curve25519-dalek, so it would end the exception for RUSTSEC-2026-0620 in `deny.toml`. Against it now: that release was 11 days old when it was looked at, it follows upstream by its own rules, nearly every cryptographic crate below it is another major version that would have to be vetted anew, and nobody here has read what it changed |
| There is no sandbox on macOS, and the one on Windows leaves files that every account may read | Sift says what is enforced; the split holds by code meanwhile |
| A malware mark is wrong, or is used to smear a good torrent | marks move only with the exact file; a program under its own title is never "suspicious" for the company it keeps; must-not-mark tests; words say "signs", never a verdict |
| The always-on list is small | said plainly (4.8); adult drop; report route; 4.11 if it proves worth building |
| "Fastest" is claimed without evidence | 8.10 is the only source of a comparison |
| A VPN's NAT drops state under load | H4; low default rates |
| Crawlers are unwelcome on the DHT | read-only, honoured intervals, one node, fixed courtesy limits |
| Storage engine choice is wrong | measured (8.6), on invented torrents and up to 1 M; the index is rebuildable |
| A plate looks true and is not | "drawn from" on each, ranges on estimates, comparison with raw counts at M5 |
| The interface weakens the API | one-time code, strict policy, names as text only (10.5) |
| Targets are missed | numbers published as measured |
| The name collides (a dormant `sift` crate, a grep-like tool of that name; trademarks unchecked) | question 21.8 |

## 20. Claims not verified

* Per-OS interface binding, and every [HYP] of 6.4. That boringtun and smoltcp carry Sift's load over a real network:
  they were measured on `127.0.0.1` only.
* Any sandbox on macOS; the one on Windows with a socket to another machine, and the one on Linux with a whole crawl (3).
* How many torrents have a file identity (5.1). That it and the two cases of a whole file's hash hold is tested with torrents the tests build
  from bytes, by the BEPs; none was compared with a torrent that another program made.
* `Ns`, `D`, `y` and every figure derived from them in 8.1.
* That the panel's estimate (8.5) stays under the truth on the real DHT, and how near it is there. It does in models with 1 to 8 nodes for each hash, and there it was as low as an eighth of it when nodes always give the same samples. If most hashes were held by fewer than 4
  nodes it could go over. How crowded real /16 networks are, and so how many answers its limit leaves out, is [UNK].
* That bitmagnet's glob entries all compile. The compiler takes its whole syntax but `+`, and refuses what it cannot say
  exactly (4.3); whether an entry of the real list needs that shows only in the private repository.
* That Sift's HTTPS works with the hosts it names. Their redirects, headers and answers to "if newer" were looked at with curl on 2026-12-27; no Sift has asked
  them, and nothing is published there yet.
* Whether any VPN provider's SOCKS5 proxy relays UDP.
* Whether MalwareBazaar offers a hash-only export and under what terms.
* redb's and Tantivy's performance with more than 1 M torrents, with real ones and from a cold disk; how long a new index and a purge take with 10 M; the bytes per torrent of real ones; the
  memory estimates.
* Every [SELF] number; none was reproduced.
* That nodes commonly include the `ip` key in responses.
* The default port's availability.

## 21. Decisions and open questions

Decided by the owner on 2026-12-25:

1. **Legal questions (4.10):** listed there; no milestone depends on them.
2. **Rule set:** held in a private repository, the owner the only signer. Sources: bitmagnet's lists (MIT)
   and LDNOOBW (CC BY 4.0), with both notices shipped (4.3). No list from a vetted organisation is being
   applied for now; 4.2's refuse-list stays for an operator who has one.
3. **Keeping adult content:** not offered in v1; always dropped.
4. **Automatic rule updates (6.7):** on by default, through the egress only.

Also decided, without numbers of their own: the malware rules of 5.3 and 5.4 (campaigns; marks that move only
with the exact file; odd one out; known-bad hidden by default; suspicious ranked lower and gated; the "can run
code" label); and that trackers stay out entirely.

Still open (13 to 16 are new in draft 4):

5. **Offer `direct` egress?** Decided 2026-12-27: yes, behind the typed acknowledgement, with a sign that says whether a
   VPN of the system was seen (6.4).
6. **Torznab?** Recommendation: after v1, off by default.
7. **Use the MagnetDB dataset (CC BY 4.0) for benchmarks?** It holds real names of the kind Sift filters.
   Recommendation: synthetic data for CI; MagnetDB only locally, only through the ingest filter, never
   committed.
8. **Name.** Recommendation: keep "Sift" as the project name, publish the crate under another name
   (`sift-index` or similar), and check trademarks before the first release.
9. **Passive harvesting of incoming queries (6.8).** Recommendation: keep, as decided; drop it if the
   owner sees it differently.
10. **Coverage threshold.** Settled: 90% of lines to start, then raised. Branches need a nightly compiler, so not yet.
11. **The look:** decided 2026-12-25: Mote's sister app, in orange (DESIGN.md).
12. **Which of the later plates comes first?** Recommendation: the unseen, since it shows the one thing every
    crawler hides, how much it has not found.
13. **WireGuard code:** boringtun (BSD-3-Clause, upstream in flux) or GotaTun (audited, MPL-2.0, needing an
    exception to the permissive-only rule)? Recommendation: boringtun pinned for M1; decide on M1's evidence.
14. **Which egress modes ship in v1?** Decided 2026-12-27: `wireguard`, `socks5` and `direct`. `interface` comes when someone
    needs it and it is proven.
15. **Refusal by file identity (4.11):** build it if M3's count passes 5%? Recommendation: yes.
16. **The benchmark's candidates and where it is published.** Recommendation: as in 8.10, in this repository.

## 22. Sources

Specifications:

* [BEP 3](https://www.bittorrent.org/beps/bep_0003.html), [BEP 5](https://www.bittorrent.org/beps/bep_0005.html),
  [BEP 9](https://www.bittorrent.org/beps/bep_0009.html), [BEP 10](https://www.bittorrent.org/beps/bep_0010.html),
  [BEP 33](https://www.bittorrent.org/beps/bep_0033.html), [BEP 42](https://www.bittorrent.org/beps/bep_0042.html),
  [BEP 43](https://www.bittorrent.org/beps/bep_0043.html), [BEP 47](https://www.bittorrent.org/beps/bep_0047.html),
  [BEP 51](https://www.bittorrent.org/beps/bep_0051.html), [BEP 52](https://www.bittorrent.org/beps/bep_0052.html)
* [RFC 1928, SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928) (read 2026-12-25)
* [BEP 28, tracker exchange](https://www.bittorrent.org/beps/bep_0028.html) (named in 6.3 as never sent)
* [Tor's extensions to the SOCKS protocol](https://spec.torproject.org/socks-extensions) (UDP ASSOCIATE not supported)

Papers (figures checked in the saved text):

* [Metadata-Based Detection of Child Sexual Abuse Material, arXiv 2010.02387](https://arxiv.org/abs/2010.02387)
* [MagnetDB, arXiv 2501.09275](https://arxiv.org/abs/2501.09275)
* [TorrentGuard, arXiv 1105.3671](https://arxiv.org/abs/1105.3671)
* [Wang and Kangasharju, Measuring Large-Scale Distributed Systems: Case of BitTorrent Mainline DHT, 2013](https://www.cl.cam.ac.uk/~lw525/publications/P2P2013_13.pdf)
* [Wang and Kangasharju, Real-World Sybil Attacks in BitTorrent Mainline DHT](https://www.cl.cam.ac.uk/~lw525/publications/security.pdf)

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
* [redb](https://github.com/cberner/redb), [Tantivy](https://github.com/quickwit-oss/tantivy),
  [its fuzzy term query](https://docs.rs/tantivy/latest/tantivy/query/struct.FuzzyTermQuery.html)
* [libtorrent settings reference](https://www.libtorrent.org/reference-Settings.html) (sample count 20, sample interval 21,600 s, 2,000 torrents tracked)
* [boringtun](https://github.com/cloudflare/boringtun) and [its crate](https://crates.io/crates/boringtun),
  [GotaTun](https://github.com/mullvad/gotatun), [smoltcp](https://github.com/smoltcp-rs/smoltcp),
  [onetun](https://github.com/aramperes/onetun) (pages read 2026-12-25)
* [Landlock, kernel documentation](https://docs.kernel.org/userspace-api/landlock.html)
* [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds)
* [mainline crate, size estimate from a lookup's closest nodes](https://docs.rs/mainline/latest/src/mainline/rpc/closest_nodes.rs.html)
* Chao, A. (1984), Nonparametric estimation of the number of classes in a population, Scandinavian Journal of
  Statistics 11 (the estimator of 8.5; cited from memory, not re-read)
* [Mote](https://github.com/JaminB/mote): `CLAUDE.md`, `bridge/API.md`, `bridge/Cargo.toml`, `.github/workflows/ci.yml`, `.github/workflows/bridge-release.yml`
