# Sift

A self-hosted Rust daemon that learns public torrents from the BitTorrent DHT, filters them, and searches them locally.
[SPEC.md](SPEC.md) is the design, [DESIGN.md](DESIGN.md) is the look. Where code and spec disagree, one of them is
wrong: fix it in the same PR. This file holds only what an agent must not get wrong.

## Rules that outrank everything

1. **Never point Sift at the public network.** Tests use the simulator or `127.0.0.1`. The first live run is the
   owner's to start (issue #43).
2. **Never write a filter term, a hint of one, or a readable real rule** in this repository: code, tests, issues,
   commits, logs. Tests use invented words. The readable rules live in a private repository.
3. **The filter has no off switch**, and nothing is stored, indexed or logged before it ran (SPEC 4.1). What it refused
   leaves no name, path, info-hash, address or reason on disk, in a log or in a picture: only a keyed mark. No review
   queue, no quarantine, no "show filtered", no export of refusals. An info dict over a limit is refused whole, never cut
   short and kept.
4. **Sift sends only what table 6.2 lists.** It never announces, answers a query, asks a tracker or opens a listening
   port to the network (6.3).
5. **No way out chosen means no packet.** A lost way out stops all sending; there is no fallback (6.4).
6. **Nothing joins an address to a torrent**: no file, log, route or picture (10.1). Peers never reach the disk.
   No packet is ever sent for a picture.
7. **Names from the network are hostile.** Never print one to the terminal or log, use it as a path, or set it as markup.
8. **No word ever says a torrent is "safe", "clean" or "verified"** (5).
9. **No keys** in the repository, a log or a PR build.
10. **No BitTorrent or DHT crate**, no copyleft dependency, and no code from a project without a licence (17).

## How to work

* Work from issues. Start at #73, which has a command listing what is ready. Take an issue whose blockers are closed and
  assign it first.
* Never commit to `main`. Branch, PR with `Closes #n`, green CI.
* Every behaviour change ships with a test, and a bug fix starts with a failing one. Every access rule and every limit has
  a test for the accepting **and** the refusing case.
* A PR that changes an access rule, the packet table (6.2) or the order around the filter says so in its description.
* New and updated dependencies pass `cargo vet` before they merge.
* Decisions go in small pure functions. Time, randomness and addresses are passed in. Sockets and files are thin shells.
* Unit tests of `foo.rs` go in `foo/tests.rs` (`#[cfg(test)] mod tests;`): coverage would count test code inside a
  source file as covered code.
* A build with the simulator (feature `sim`), so every test, panics when a socket of `sift-net` is told an address other than
  this machine's. Keep it so, and never turn that feature on for the program.
* Every run in the simulator ends with the emission check (`sim/emission.rs`), which fails on any byte SPEC 6.2 does not
  list. Do not waive a rule in a test of Sift. One exception: the measurement of H1 (#22) may waive
  `NotTheSampler`, and only that. A new kind of packet changes 6.2 and the checker in the same PR.
* A run in the simulator repeats exactly from its seed. So `tokio::select!` says `biased;` (a scan looks), and what is sent
  never follows from the order of a `HashMap`.
* A new parser of bytes from outside gets a fuzz target that asserts what must hold, and seeds in
  `scripts/fuzz_seeds.py`. A dependency that changes in `Cargo.lock` changes in `fuzz/Cargo.lock` too (a test looks).
* A rule that a later change could quietly break gets a source scan (`crates/sift/tests/workspace.rs`), and the scan gets a
  test that it can fail.
* Measured numbers go in the issue. A number in the spec keeps its evidence label.
* Text for people is plain: no slogans, no superlatives.

## Commands

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run -p sift -- --version
cargo deny --locked check          # licences, advisories, sources (deny.toml)
cargo vet --locked                 # every new or updated dependency is audited or exempted with a reason
python scripts/normaliser_table.py FOLDER --check  # the filter's Unicode table against Unicode's files (see the script)
scripts/fuzz.sh 60 [TARGET...]     # Linux: the fuzz targets, each so many seconds; what a failure printed is base64 of its input
scripts/offline.sh <command>       # Linux: run it where only loopback exists, as CI runs the tests
```

CI fails below 90% of lines covered. Never lower that to pass a PR; write the missing test, and raise it when coverage
rises. A new dependency needs a reason in the PR, a licence `deny.toml` already allows, and a `cargo vet` entry.

The toolchain is pinned in `rust-toolchain.toml`.

## Layout

| Crate | Holds | May not |
| --- | --- | --- |
| `sift-wire` | bencode, KRPC, peer messages, DNS, the WireGuard config: bytes in, values out | touch sockets, files or the clock |
| `sift-core` | the messages between the two processes, records, derived fields, file identity, malware signals, families | the same |
| `sift-filter` | normaliser, rule engine, rule-set file, rule compiler | the same |
| `sift-net` | `Transport`, the simulator, the ways out | be bypassed: it is the only crate that opens a network socket |
| `sift-sys` | socket options, permissions, sandbox | grow: it is the only crate with `unsafe` |
| `sift-store` | record store, search index, do-not-fetch set | be written by the crawler, which gets only copies of the do-not-fetch set and the stored-hash filter |
| `sift-crawler` | the process with the sockets | write a file |
| `sift-keeper` | the process with the files and the loopback API | open a connection |
| `sift` | the command line and start-up | hold decisions that belong above |

`fuzz/` holds the fuzz targets, a workspace of its own. `fuzz.yml` runs each for a minute on a PR and half an hour at night.

`bench/` holds the storage benchmark of SPEC 8.6, a workspace of its own too: `cargo vet` does not cover it, and nothing in
it may become a dependency of Sift by way of it. CI runs it small, for its answers and its kills, not for its times.

`third-party/getrandom` is getrandom 0.2.17 with another `src/windows.rs`, since `bcrypt.dll` keeps the crawler from starting in
its sandbox (SPEC 3, 17). A test pins every byte of the folder: do not format or tidy it.

To come, with its issue: `ui/` (the interface).

## Known gaps

What was run, where, and what never was. Do not paper over them.

* No Sift has ever sent a packet off the machine. `sift run` ends at once, since there is no key and no rule set yet (#40, SPEC 4.9). With both
  it crawls: every packet of row 1 to 7 and 10 can then leave through the way out that `sift.toml` names. The first such run is the owner's (#43).
* The whole of `sift run` (keeper, sandbox, crawl, filter, store) ran in one test only, in `socks5` mode, for seconds, with a proxy on
  `127.0.0.1` that plays 60 nodes and 4 peers (`processes/world.rs`). In `wireguard` and `direct` mode the crawl never ran as a process, only its way
  out did. Up to three hours of it ran in the simulator alone, without a pipe, a sandbox, a keeper or threads.
* A crawler that crashes ends Sift: nothing starts it again. A VPN whose crawler has to be replaced after a change of address, and `pause` and `resume` by hand, are not built either (#128, #129).
* Nothing looks at `store.max_gb` or at how full the disk is (#39): the store grows until the disk takes nothing for a minute, and then Sift ends.
* A panic in the filter was tried with planted ones. No input is known that makes the engine panic.
* On Windows, Ctrl+Break and a killed keeper or crawler were tried by hand with `sift run`; Ctrl+C typed into a console,
  closing its window, logging off and shutting down were not. Tests cover the signals on Linux and macOS.
* The sandbox (SPEC 3) was tried on Windows 11, on Linux under WSL (glibc and musl) and in CI. Never on Wine, in a Docker
  container, on an old kernel (one without Landlock is imitated), on ARM, or with a socket to another machine. A
  crawl ran in it for seconds only: a system call that a longer one needs and the list lacks fails with `EPERM`.
* On macOS the crawler has no sandbox (issue #71): one that was taken over can open files and `/dev/tty`, start programs
  and outlive its keeper.
* On Windows an abort of the crawler (no memory left, a heap found broken) starts `WerFault.exe`, whatever Sift asks for. No
  dump was found on one machine with the usual settings; one set up to keep dumps (`LocalDumps`) was never tried.
* `sift setup` was only given invented configs, in the forms providers are known to write, never one from a provider.
* Owner-only files: the check does not see the extended access lists of macOS, which can let another account in while the
  mode says 0600: to the key, the tunnel config or the proxy's login. A volume without permissions (FAT, some shares) is refused by design and was never tried.
* A data directory that was there before and that other accounts can write to is used without a word: they could swap a file.
* Only a path written as a share is refused. A mapped drive, a link or a mount can lead to another machine, and opening it
  then sends packets outside the egress. `egress.dns` can be this machine's own LAN address, whose resolver asks onward.
* After a power cut on Windows a file just written can be the old one again (whole). Never tried with a real one.
* An info dict near 16 MiB, which the settings allow, cannot come from Transmission within the 15 s of SPEC 13 (reasoning
  at `WINDOW` in `peer.rs`). At the default of 4 MiB it can, by its source; no real peer was ever asked.
* The WireGuard tunnel (`sift-net/src/wireguard`) only ever met boringtun, the same code on both ends, on `127.0.0.1` or in
  memory: never another implementation, a provider or a real network. A change of this machine's address was run on Linux
  only, between two network namespaces and without the sandbox, which forbids what helped there; never on Windows or macOS, and never a real sleep.
* `store.redb` was cut off
  at every step on a disk in memory and by killing processes, never by a real power cut, and never held more than 1 M
  invented torrents, and 100,000 since lists are packed with deflate. How small real lists get is not known. A file changed by another program can still end the keeper
  where redb runs out of stack at it.
* On Windows a commit some time after `store.redb` grew took up to 42 s on a busy disk, while the system wrote zeros (SPEC 8.6).
  They are written ahead now, which was timed with a file of 300 MB only and not with the store, nor with steps of 4 GiB.
* That names refused by new rules stay in the bytes of `store.redb` until it is written anew is not settled (#38).
* `sift run` keeps the search index, and nobody can search in it yet (#47). Nobody has asked for a purge of it but tests (#38), and its
  bytes do not count for `store.max_gb`. Its files were damaged and its process killed in tests, never by a disk
  that fails under a mapped file, which ends Sift without a word.
* An older copy of `deny.bin` put back while Sift is not running is not noticed, and a deleted one is only logged.
* The limit of the retry filter (4 million dead torrents) comes from a model with evenly spread sightings, not from the DHT.
* `deny.bin` was cut off and damaged byte by byte in tests, never by a real power cut or a disk that lies about syncing.
* What the filter is shown of text that is turned around (4.1) leaves out Hebrew or Arabic written backwards under a
  left-to-right override (U+202D), and screens whose line runs from right to left. No client was
  ever run to see what it shows.
* The filter has only read invented names and a few books. How many real torrents it refuses for a name that is not UTF-8
  (SPEC 4.2) is not known. There is no rule set yet. Its speed was measured on one x86-64 desktop
  with instructions for SHA-256; without them, or on a small machine, the worst torrent takes longer than SPEC 4.2 says.
* The simulator has no NAT table, no fragments and no duplicated datagrams, and its limit per second is the only router in
  it. What passes there has not met a real network.
* The `direct` way out (`sift-net/src/direct.rs`) only ever met `127.0.0.1`. That it notices a lost network and another
  address of the machine was run by hand on Linux alone, in and out of the sandbox, in a network namespace with two made-up
  cards and nothing behind them. On Windows and macOS only invented answers of the system were tried, never a real card, VPN or
  sleep. No capture on a real interface was taken.
* The look for a VPN of the system (SPEC 6.4) met one real VPN: on Windows 11, WireGuard's own driver with two half routes, which was
  seen. It was never switched off or on for a try. On Linux it was run under WSL in a network namespace with made-up cards:
  a WireGuard card with the rules of `wg-quick` or two half routes and nobody behind it was seen, and its loss too. macOS
  read only the lists of the machine CI runs on. OpenVPN, Tailscale, Mullvad and every other program, IKEv2 and L2TP, Hyper-V and Docker are only
  invented lists. That a loss stops real packets was tried on `127.0.0.1` with a keeper told to say no, never on a network.
  To try one: `cargo test -p sift-keeper what_is_seen_here -- --ignored --nocapture`.
* The VPNs built into Windows (PPP) are never seen as on, so losing one stops nothing. SPEC 6.4 lists what else the look cannot tell or
  gets wrong: a VPN that leaves out single programs, IPsec without a card, some rules of Linux.
* The `socks5` way out (`sift-net/src/socks.rs`) only ever met the proxies its tests make, on `127.0.0.1`: never a program
  others wrote, a paid proxy or a real network, and no capture was taken. How many real proxies name a relay at their own
  address, the only one taken, is not known. In this mode, as in `direct`, nothing but Sift's code keeps the crawler from
  other addresses, on every system (SPEC 3).
* HTTPS (`sift-net/src/https.rs`) only ever met the web servers its tests make, on `127.0.0.1` or in memory: never a real host, and
  never a certificate that an authority of the built-in list has signed. In the sandbox the crawler came as far as refusing an unknown
  one. Nothing asks for a file yet (#66).
* Nothing looks at the system's limit of open files. Where it is below the budget of connections (macOS: 256 by default) the
  attempts beyond it fail and look like peers that could not be reached. Never tried.
* The emission check sees only what goes through the simulator, and what a node, a peer and a web server on `127.0.0.1` get from the system's
  sockets, or in `socks5` mode at a proxy in the test. The tunnel has tests of its own for what leaves it; its
  DNS needs a check of its own (SPEC 15). It finds ids that are constant, counted or
  signed, and cannot show that a generator is unpredictable. Machine and user names are looked for only when they have
  4 bytes or more and an environment variable gives them; on Linux and macOS the machine's name is seldom there.
* The shares of node and peer kinds in the simulated DHT are made up, but for the two numbers of SPEC 8.1. Its nodes never
  come or go, a peer behaves the same for every torrent, and Transmission and libtorrent are imitated from their sources,
  never compared with the programs. Node ids do not follow BEP 42, and a sampled hash never goes stale. A yield
  measured there says how two crawlers compare, not what a real one gets.
* The fuzz targets run without AddressSanitizer in CI. Only `info`, `outside`, `peer` and `tunnel` ever ran with it, once
  for 15 minutes or less. `outside` and `tunnel` do a handshake for every input, so they get 100 to 300 runs a second
  where others get up to 700,000. They call what the tunnel's driver calls, but the driver itself, and a socket without
  room, are not fuzzed. The `direct` way out has no target;
  `socks` has what a proxy answers, not the code that asks. Nothing notices when a changed format makes a seed useless: after a
  change to one, look whether its seeds in `scripts/fuzz_seeds.py` still get through.
* What a gang can take of the questions about peers and of the torrents to fetch (8.2) was measured in a model without packets, where every
  node, hash and peer is a number. There a gang whose hosts are in thousands
  of /16 networks gets most of both, and a first start among a gang is worse than later. The memory of the queues was measured once, on Windows.
* How much memory the running crawler takes was never measured apart from the simulator around it (8.5).
* Branch coverage is not measured: it needs a nightly compiler, and CI uses the pinned stable one.
