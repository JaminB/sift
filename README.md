# Sift

A fast, safe, self-hosted BitTorrent DHT indexer. One small Rust daemon that finds public torrents, reads their
metadata and lets you search it on your own machine.

**Status: just started. Nothing works yet.** The design is in [SPEC.md](SPEC.md), and the work is in
[the issues](https://github.com/JaminB/sift/issues/73).

## Safe

* **Metadata only.** It reads names, file lists and sizes. It never downloads or uploads a torrent's content.
* **Quiet.** It never announces itself, never answers other nodes and has no telemetry.
* **One way out.** Give it the WireGuard file from your VPN and it builds the tunnel itself, so its traffic has no
  other route. A SOCKS5 proxy, or the VPN your system runs, are to work too, with weaker guarantees. It sends nothing until you choose a connection, and stops if that connection drops. It is not
  invisible: the nodes and peers it contacts see the address you chose. Sift does not include a VPN.
* **Two halves.** The part that talks to strangers cannot write files, and the part that writes files cannot open a
  connection. On Linux the system is to enforce this; elsewhere it rests
  on the code until proven.
* **Malware warnings.** It flags suspicious file lists and known-bad file hashes. A warning sign is not a virus
  scan, so it never calls a torrent safe.
* **Local.** The index and the search API stay on your machine.

## Fast

* **Fewer wasted connections.** Most crawlers lose their time on peers that never answer. Sift ranks peers before
  connecting to them.
* **Fewer packets.** It asks the node that reported a torrent for its peers before searching the wider network.
* **Embedded storage and search**, with no database server to run.

What counts is coverage: how much of what the network can show has been found after a day, and how soon each find is
searchable. The targets are half of all finds searchable within 2 minutes, 256 MB of memory, and searches under
20 ms across 10 million torrents. These are goals to be measured, not results. Comparisons with other crawlers will
come only from a published benchmark anyone can repeat.

## See the network

Sift draws what it hears. Every node and every torrent is a grain, and the same grains sort themselves into
different pictures: how the network is spread, how a lookup falls towards its target, which address blocks are
crowded, how the whole thing swells and drains over a day. No packet is ever sent just to draw one.

![Four dark screens with orange accents: hashes falling through a sieve, nodes in rings around a target, nodes piled by how many hashes they hold, and a list of finds with a small drawing of each one's files](design/plates.png)

*A design study with simulated data.* [DESIGN.md](DESIGN.md) explains the look; open
[design/concept.html](design/concept.html) in a browser to try it.

## Related

Sift is a separate project that takes its working rules from the bridge of
[Mote](https://github.com/JaminB/mote), a web page that streams magnet links.

## Licence

[MIT](LICENSE)
