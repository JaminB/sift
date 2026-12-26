# Sift

A small self-hosted Rust daemon that indexes public BitTorrent metadata from the DHT and answers searches on your
own machine.

**Status: specification only. Nothing is implemented yet.** Read [SPEC.md](SPEC.md).

What it is designed to do, in order of priority:

1. **Filter.** Child sexual abuse material is refused before anything is stored, indexed or logged, with no
   switch to turn that off. Adult content is always dropped. Filtering by name misses things; the spec says how much.
2. **Reveal little.** It never announces, never answers other nodes, and sends nothing until you choose which
   connection it uses. It is not invisible: every node and peer it contacts sees an address.
3. **Be fast**, within fixed limits.

It reads metadata only (names, file lists, sizes). It never downloads or uploads the content of a torrent.

Sift is a separate project that takes its working rules from the bridge of
[Mote](https://github.com/JaminB/mote), a web page that streams magnet links.

## Licence

[MIT](LICENSE)
