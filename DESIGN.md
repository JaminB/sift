# Sift: how it looks and why

Draft 1, 2026-12-25. Goes with [SPEC.md](SPEC.md), section 10, which holds the rules on data, privacy and access.
`design/concept.html` is a working study of this document. Its data is simulated; nothing in it is Sift's code. It loads its font
from Google Fonts, which Sift itself will not do.

## The idea

**Everything Sift draws is a grain.** One grain stands for one thing it heard of: a node, or a torrent. Views are not
different charts. They are the same grains, sorted differently, and when you change view you watch each grain move
to its new place. That is what a sieve does, and it is how a person learns the network's shape: the dot that sat in
a crowded address block is the same dot that sits near your target in the well.

What this rules out: node-and-line hairballs, glowing globes, world maps with arcs, and dashboards of tiles. They
are what every network tool shows, and most of them say little. Sift has one mark and uses it well.

## Beside Mote

The two should look like relatives who do different jobs. Mote is one speck in the dark. Sift is the whole heap in
daylight.

| | Mote | Sift |
| --- | --- | --- |
| Mark | one speck | a 3 x 3 mesh of grains, one falling through |
| Job | play one thing | see everything, find one thing |
| Ground | near-black | sand yellow; deep plum at night |
| Accent | teal, for controls | none: black is the interface, colour is only ever data |
| Type | system font, light lowercase words | Archivo, wide for findings, normal for reading |
| Motion | panels slide and settle | grains fall, sort and pile up |

Shared with Mote: flat surfaces, no shadows, square corners, plain words, no slogans, nothing loaded from another host.

## Colour

| Token | Day | Night | Used for |
| --- | --- | --- | --- |
| sand | `#f6c934` | `#26132c` | the ground of every plate |
| ink | `#1c1420` | `#f3e6c8` | grains, text, controls |
| blue | `#1f3fd6` | `#6d8cf5` | what Sift asked; video |
| red | `#b8124a` | `#e8557f` | what stands out or was kept; audio; a warning (always with words) |
| page | `#ffffff` | `#170b1b` | reading surfaces: results, settings |

Rules: yellow is for plates and white is for reading, so long lists are never on yellow. A plate uses ink and at most
two colours. Colour never carries meaning alone: a label or the caption says it too. In both themes blue and
red pass a check for separation under colour-blindness and for contrast with the ground; CI repeats it (SPEC 16.1).

## Type

Archivo (SIL Open Font License, to be confirmed by the licence check), a variable font with a width axis, shipped
inside the binary as a subset. Expanded and semi-bold for the one finding on a screen; normal width for everything
else. Names of torrents can be in any script, so results fall back to the system's fonts. Numbers use tabular figures
in columns. Nothing is smaller than 14 px.

## The parts of a plate

1. **A finding**, in words, written from the current data by a fixed set of templates: "Three squares hold far more
   ids than chance allows". When nothing stands out it says so.
2. **How to read it**, two or three sentences.
3. **The grains**, with labels drawn on the plate and no separate legend.
4. **Drawn from**: which messages it was made of, what one grain stands for, and what it cannot show.

A plate without its fourth part does not ship.

## The plates

First set, all in the study:

| Plate | What you see | Drawn from | What it cannot tell you |
| --- | --- | --- | --- |
| **The sieve** (home) | hashes falling through four meshes; the few that are kept pile up at the bottom | Sift's own counters | why any one hash was not kept; every loss looks the same on purpose |
| **Keyspace** | every node by its id. A shared prefix is a shared square, so XOR neighbours are neighbours. Even noise is healthy; a dense square means chosen ids | node ids in answers | where a node is, or who runs it |
| **The well** | the same nodes in rings by XOR distance from a target: half in the outer ring, then a quarter, then an eighth. A lookup falls inward | node ids; lookups Sift made anyway | network speed: rings are not hops of equal time |
| **Addresses** | the same nodes on the IPv4 space folded along a Hilbert curve | node addresses in blocks of 65,536 | a country, a person, or anything about peers |
| **Load dune** | the same nodes piled by how many hashes each says it holds | `num` in BEP 51 answers | the truth of the claim |
| **The tide** | the network's estimated size over a day | how densely ids are packed near lookup targets | nodes that never answer; it is an estimate with a range |
| **Strata** | each grain a torrent, one layer a day, in bands of video, audio and the rest | the local index | when a torrent was made; only when Sift met it |

Second set, once there is real data to judge them by:

| Plate | What you would see | Drawn from |
| --- | --- | --- |
| **Kinship** | torrents that share files drawn together into families of reposts and repacks | duplicate groups |
| **Echo** | how many different nodes held each hash | distinct sampling nodes |
| **Species** | the client software nodes run | the `v` tag in answers, when sent |
| **Half-life** | of the nodes heard an hour, a day and a week ago, the share that still answer | the interval table |
| **Heartbeat** | each question and answer as it happens | a sample of live events |
| **Time-lapse** | any plate replayed over weeks | daily snapshots |

Why these are worth looking at, from published measurements (2011 to 2013, so to be checked, not repeated as current):
the DHT held 15 to 27 million users over a day with a clear daily rhythm; ids were evenly spread, with some
exceptions; and about 300,000 fake nodes were seen at one time. Sift would show whether any of that still holds.

## Portraits

Every search result carries a small drawing of its file list: each file a grain, area by size, in file order. A film
is a boulder with gravel, a season a row of equal boulders, an album a row of pebbles, and a program posing as a film
is one lone grain in red with the reason beside it in words. Above 90 files, neighbours are merged and the caption
says so. It is made from the file list alone, on the reader's machine, and is a quick check of what a name claims.

## Screens

| Screen | What is on it |
| --- | --- |
| Home | search box, the current plate, its finding |
| Results | white ground; name, facts, portrait, estimate, risk words; filters as plain text fields of the query |
| A torrent | portrait at full width, file list, magnet to copy, what was observed and when, relatives |
| Plates | the list, and any plate full screen for a wall or a second monitor |
| Status | egress and the address family in use, rates, rule-set version, disk, pause |
| First start | choosing the egress, before anything is sent; the sieve stands empty and still until then |

Plates lead to results: pressing a layer in the strata searches that day; pressing a family in kinship lists it.
Plates of nodes lead nowhere, because nothing links a node to a torrent.

## Motion

Grains travel in under 1.5 seconds, each with a slight delay so the eye can follow the flow. Nodes stay nodes: moving
between node plates carries the same grains across. Torrents are a different population, so the old grains leave and
new ones rain in. Nothing moves to decorate. With reduced motion asked for, plates change at once and the sieve is a
still.

## Reading without seeing

Each plate has a table with the same numbers, reachable by keyboard and announced; the finding is live text; every
hover value is also reached with the arrow keys. A plate is saved as a PNG with its caption, scale and date, and
without any torrent's name.
