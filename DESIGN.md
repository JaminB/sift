# Sift: how it looks and why

Draft 2, 2026-12-25. Goes with [SPEC.md](SPEC.md), section 10, which holds the rules on data, privacy and access.
`design/concept.html` is a working study of this document. Its data is simulated; nothing in it is Sift's code.

## The idea

**Sift is Mote's sister.** Someone who knows [Mote](https://github.com/JaminB/mote) knows Sift: near-black ground,
large light words to move between, thin lines, square corners, lots of room, and one accent. Mote's is teal. Sift's
is orange.

What is Sift's own is its pictures. **Everything it draws is a grain**: a node, or a torrent. Views are the same
grains, sorted differently, and when you change view you watch each grain move to its new place.

What this rules out: node-and-line hairballs, globes, maps with arcs, dashboards of boxed tiles, gradients, shadows
and glows.

## Shared with Mote, and not

| | Same as Mote | Sift's own |
| --- | --- | --- |
| Ground, surfaces, lines, text | the same tokens, same values | |
| Accent | one, used the same way | orange |
| Type | system fonts, the same sizes, light for large words | |
| Header | small wordmark, search, one status word, settings, help | |
| Moving around | large lowercase pivots, then smaller ones, a bar that draws in from the left | network, finds, watching, status |
| Motion | fast out, slow to settle; a new view slides in 16 px | grains travel to their new place |
| Mark | flat, on the same ground | grey grains in rows, one orange one falling through (`design/sift.svg`) |

The values are copied from Mote's `style.css`, not shared at run time. When Mote's change, Sift's follow by hand.

## Colour

| Token | Value | Used for |
| --- | --- | --- |
| ground | `#0d0f10` | the page and every plate |
| surface, raised, line | `#15181a`, `#1c2023`, `#2a3034` | a row under the pointer, a tooltip, rules |
| text, dim, faint | `#eceff0`, `#a7b0b5`, `#7d888e` | words, and most grains (faint) |
| accent | `#ff8c32`; hover `#ffab66`, pressed `#e8731a`, ink on it `#241000` | the chosen pivot, the main button, and the grains that matter |

**Orange means "look here".** In a plate it marks only what the finding is about: what was kept, chosen ids, the
target. If nothing stands out, nothing is orange. Strata is the exception: orange, white and grey are three kinds.
There is
no warning colour: amber and pink were tried and are too close to orange. A suspicious result has hollow grains and says
why in words. There is one theme, dark, as in Mote.

## The parts of a plate

1. **A finding**, large and light, written from the current data by fixed templates. When nothing stands out it says so.
2. **How to read it**, two or three sentences.
3. **The grains**, with labels on the plate and no separate legend.
4. **Drawn from**: which messages it was made of, what one grain stands for, and what it cannot show.

A plate without its fourth part does not ship.

## The plates

First set, all in the study:

| Plate | What you see | In orange | Drawn from | What it cannot tell you |
| --- | --- | --- | --- | --- |
| **sieve** (home) | hashes falling through four meshes | the few that are kept | Sift's own counters | why any one hash was not kept; every loss looks the same on purpose |
| **keyspace** | every node by its id; a shared prefix is a shared square. Even noise is healthy | squares too dense for chance: chosen ids | node ids in answers | where a node is, or who runs it |
| **well** | the same nodes in rings by XOR distance: half in the outer ring, then a quarter, then an eighth | the target and its nearest nodes | node ids; lookups Sift made anyway | network speed: rings are not hops of equal time |
| **addresses** | the same nodes on the IPv4 space folded along a Hilbert curve | nothing, unless a block stands out | node addresses in blocks of 65,536 | a country, a person, or anything about peers |
| **dune** | the same nodes piled by how many hashes each says it holds | the few that hold the most | `num` in BEP 51 answers | the truth of the claim |
| **tide** | the network's estimated size over a day | the estimate's line | how densely ids are packed near lookup targets | nodes that never answer; it is an estimate with a range |
| **strata** | each grain a torrent, one layer a day | video (audio white, the rest grey) | the local index | when a torrent was made; only when Sift met it |

Second set, once there is real data to judge them by. **unseen** is recommended first (SPEC 21, item 12):

| Plate | What you would see | Drawn from |
| --- | --- | --- |
| **kinship** | torrents that share files drawn together into families of reposts and repacks | duplicate groups |
| **unseen** | hashes heard once, hashes heard again, and the estimated rest as empty outlines, with its range. No crawler is complete; this shows by how much | the panel (SPEC 8.5) |
| **reach** | how close each node's id is to the hashes it holds. One pile is healthy; a second, far away, is nodes holding what the protocol would not give them | shared leading bits per answer |
| **turning** | each block of the address space by the hour it is busiest, so the daily tide splits into overlapping days | answers per /12 block and hour |
| **species** | the client software nodes run | the `v` tag in answers, when sent |
| **half-life** | of the nodes heard an hour, a day and a week ago, the share that still answer | the interval table |
| **heartbeat** | each question and answer as it happens | a sample of live events |
| **time-lapse** | any plate replayed over weeks | daily snapshots |

Published measurements (2011 to 2013, to be checked, not repeated as current) found 15 to 27 million users over a day
with a clear daily rhythm, evenly spread ids with some exceptions, and about 300,000 fake nodes at one time. Sift
would show whether any of that still holds.

## Portraits

Every result carries a small drawing of its file list: each file a grain, area by size, in file order. A film is one
large grain with small ones after it, a season a row of equals, an album a row of small ones. A file that is more
than half of the torrent is orange. A suspicious torrent's grains are hollow rings, with the reason under its name. Above 90
files, neighbours are merged and the caption says so. It is made from the file list alone.

## Screens

| Pivot | Smaller pivots | What is on it |
| --- | --- | --- |
| **network** (home) | one per plate | the finding on the left, the plate on the right; on a phone the plate comes first |
| **finds** | everything, video, audio, images, software | rows: name, facts, portrait, estimated seeders, "can run code" and "has a shortcut" where they apply; copies folded into one row; a line counting hidden known-bad matches, with a way to show them. Typing in the search box brings you here |
| **watching** | | saved searches and what is new in each |
| **status** | | the way out (tunnel, proxy, or whether a VPN was seen) and what the operating system enforces, coverage with its range, totals as large light figures, disk, rule version, rates |

A torrent has its own page: its name large, its portrait, **copy magnet link**, and what was observed. For a
suspicious one the button is quieter and says **show the magnet link anyway**. First start asks for the way out to the
network before anything is sent; the sieve stands empty until then.

Pressing a layer in the strata lists that day; pressing a family in kinship lists it. Plates of nodes lead nowhere,
because nothing links a node to a torrent.

## Motion

Grains travel in under 1.5 seconds, each with a slight delay so the eye can follow the flow. Moving between node
plates carries the same grains across; torrents are a different population, so the old ones leave and new ones rain
in. Nothing moves to decorate. With reduced motion asked for, everything changes at once and the sieve is a still.

## Reading without seeing

Each plate has a table with the same numbers, reachable by keyboard and announced; the finding is live text; every
hover value is also reached with the arrow keys. A plate is saved as a PNG with its caption, scale and date, and
without any torrent's name. The study does not have these parts yet.
