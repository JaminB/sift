#!/usr/bin/env python3
"""Writes the seeds of the fuzz targets, fuzz/seeds/TARGET/NAME: inputs a target begins with, so that a short run gets
past the first checks. scripts/fuzz.sh runs it. The files themselves are not in the repository: here they can be read.

All of it is made up here and nothing was recorded: invented words, addresses of documentation ranges and of 9.9.9.9 as in
the tests, keys of one byte. What a target takes its input for is said at the top of its file.
"""

import struct
from pathlib import Path

SEEDS = Path(__file__).resolve().parent.parent / "fuzz" / "seeds"


def be(value):
    """Bencode. The keys of a dictionary are given in their order."""
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, bytes):
        return b"%d:%s" % (len(value), value)
    if isinstance(value, list):
        return b"l" + b"".join(map(be, value)) + b"e"
    return b"d" + b"".join(be(k) + be(v) for k, v in value.items()) + b"e"


ID, HASH, OTHER = b"\x11" * 20, b"\x22" * 20, bytes(range(20))
NODE = bytes([9, 9, 9, 10, 0x1A, 0xE1])
PRIVATE = bytes([192, 168, 1, 1, 0x1A, 0xE1])


def short(data):
    """Behind its length in one byte."""
    return bytes([len(data)]) + data


def krpc():
    def answer(**more):
        r = {k.encode(): v for k, v in sorted({"id": ID, **more}.items())}
        return be({b"ip": bytes([192, 0, 2, 7, 1, 2]), b"r": r, b"t": b"abcd", b"v": b"LT\1\2", b"y": b"r"})

    return {
        "nodes": answer(nodes=ID + NODE + HASH + PRIVATE),
        "many-nodes": answer(nodes=(ID + NODE) * 20),
        "samples": answer(interval=300, nodes=ID + NODE, num=5, samples=HASH + OTHER),
        "peers": answer(token=b"moss", values=[NODE, PRIVATE]),
        "peers-in-one": answer(values=[NODE * 4]),
        "blooms": answer(BFpe=b"\x01" * 256, BFsd=bytes(256)),
        "error": be({b"e": [201, b"marble"], b"t": b"abcd", b"y": b"e"}),
        "asked": be({b"a": {b"id": ID, b"info_hash": HASH}, b"q": b"get_peers", b"t": b"aa", b"y": b"q"}),
        "question": ID + HASH + b"abcd",
    }


def bencode():
    return {
        "dict": be({b"a": 1, b"b": [b"moss", -7, []], b"c": {b"": 0}}),
        "loose": b"d1:b0:1:a0:1:a0:e",
        "deep": b"l" * 8 + b"e" * 8,
        "largest": b"i9223372036854775807e",
        "smallest": b"i-9223372036854775808e",
    }


def dns():
    pointer = b"\xc0\x0c"

    def record(owner, kind, data):
        return owner + struct.pack(">HHIH", kind, 1, 60, len(data)) + data

    a = record(pointer, 1, bytes([9, 9, 9, 9]))
    alias = record(pointer, 5, b"\5quarz\0")
    name = b"\4moss\7example\0"
    whole = b"12\x81\x80\0\1\0\1\0\0\0\0" + name + b"\0\1\0\1" + a
    return {
        "whole": b"\0" + whole,
        "address": b"\1\0\1\0" + a,
        "many": b"\1\0\x14\0" + b"".join(record(pointer, 1, bytes([9, 9, 9, n])) for n in range(20)),
        "alias": b"\1\0\2\1" + alias + record(b"\5QUARZ\0", 1, bytes([9, 9, 9, 10])) + a,
        "none": b"\1\3\0\0",
        "name": b"\2moss.quarz-1.example",
    }


def info():
    v1 = {b"length": 9, b"name": b"zorb blick.txt", b"piece length": 16384, b"pieces": HASH}
    many = {
        b"files": [
            {b"length": 5, b"path": [b"quen", b"blick.txt"]},
            {b"attr": b"p", b"length": 16379, b"path": [b".pad", b"16379"]},
            {b"length": 7, b"path": [b"quen", b"z\xc3\xb6rb.txt"]},
        ],
        b"name": b"zorb",
        b"piece length": 16384,
        b"pieces": HASH + OTHER,
        b"private": 1,
        b"source": b"marble",
    }
    tree = {b"file tree": {b"zorb.txt": {b"": {b"length": 9, b"pieces root": b"\x33" * 32}}}}
    v2 = {**tree, b"meta version": 2, b"name": b"zorb.txt", b"piece length": 16384}
    hybrid = {**tree, b"length": 9, b"meta version": 2, b"name": b"zorb.txt", b"piece length": 16384, b"pieces": HASH}
    odd = {b"length": 0, b"name": "\u202egnp.zorb\u0301".encode(), b"name.utf-8": b"zorb", b"piece length": 1, b"pieces": b""}
    return {n: be(d) for n, d in {"v1": v1, "many": many, "v2": v2, "hybrid": hybrid, "odd": odd}.items()}


def nodes():
    interval = struct.pack("<QIH", 7, 1_800_000_000, 20_000)
    return {
        "whole": b"\2\0" + NODE + PRIVATE + interval * 2,
        "none": b"\0\0",
        "only-nodes": b"\3\0" + NODE * 3,
        "only-intervals": b"\0\0" + interval,
        "cut": b"\1\0" + NODE + interval[:13],
        "too-few": b"\5\0" + NODE,
    }


def normaliser():
    words = {
        "plain": "Zorb.Blick_quen-2049 [marble]",
        "marks": "zo\u0301rb bl\u0131ck \u200dquen",
        "looks": "z\u03bfrb \u0431lick qu\u0435n",
        "wide": "\uff3a\uff4f\uff52\uff42 \U0001d69a\U0001d69e\U0001d68e\U0001d697",
        "signs": "z0rb bl!ck qu3n @moss $marble",
        "turned": "zorb \u202egnp.kcilb\u202c quen",
    }
    return {n: w.encode() for n, w in words.items()} | {"broken": b"zorb\xff\xc3quen"}


def text(b):
    return struct.pack("<I", len(b)) + b


def pipe():
    name = b"zorb blick.txt"
    numbers = struct.pack("<IQQIII", 0, 16384, 1, 0, 0, 100)
    head = b"\1" + HASH + b"\1\0" + numbers + text(name) + b"\0"
    file = struct.pack("<QBB", 9, 0, 0) + text(name)
    alone = head + struct.pack("<I", 1) + file
    two = b"\1" + HASH + b"\0\0" + numbers + text(b"zorb") + b"\1" + text(b"moss") + struct.pack("<I", 2) + file * 2
    known, sha1 = struct.pack("<BI", 1, 0), struct.pack("<BI", 3, 0)
    # Two nodes that sampled it and nine peers
    met = b"\2\0\x09\0"
    # The hours, four numbers of two digits, percent, a share in its steps, and two times in theirs
    figures = b"\x0d" + struct.pack("<BQQQQBIII", 24, 1200, 300, 1300, 2500, 48, 20, 120, 604800)
    # A day and the first cells. The target fills up the rest
    shape = b"\x0e" + struct.pack("<I", 20000) + struct.pack("<H", 3) * 9
    return {
        "ready": b"\1",
        "record": b"\2" + alone + b"\0" + met,
        # Only of a program is it kept what it is
        "record-known": b"\2" + alone.replace(b"blick.txt", b"blick.exe") + b"\2" + known + b"\x44" * 16 + sha1 + HASH + met,
        "record-two": b"\2" + two + b"\0" + met,
        "refused": b"\3" + b"\x55" * 32,
        "count": b"\4\1\7\0\0\0",
        "event": b"\5\2",
        "again": b"\x0a" + HASH + b"\3\0" + b"\x55" * 20 + b"\1\0",
        "nodes": b"\x0b" + b"pear" * 9,
        "nodes-whole": b"\x0c",
        "figures": figures,
        "shape": shape,
        "kinds": b"\x0f" + bytes([30, 25, 45]),
    }


def planted():
    # One byte away. Without it a minute was too short once in four runs of CI
    return {"near": be({b"p": b"marble"})}


def start():
    def message(kind, body=b""):
        return bytes([kind]) + struct.pack(">H", len(body)) + body

    budget = struct.pack("<IIQIQ", 200, 128, 64 << 20, 8, 4 << 20)
    # An address and a name of the bootstrap list
    known = b"\2" + text(b"") + bytes([192, 0, 2, 7, 26, 225]) + text(b"plum.invalid") + b"\x1a\xe1"
    # No words of the owner's, no proxy, no name server, no forbidden address
    nothing = text(b"") + b"\0" * 3
    bare = message(0x81, b"\0\0" + nothing + b"\0" + budget)
    keyed = message(0x81, b"\1" + b"\7" * 32 + b"\1" + text(b"marble") + nothing + known + budget)
    forbid = b"\2" + bytes([192, 0, 2, 0, 24, 198, 51, 100, 7, 32])

    def direct(server):
        return message(0x81, b"\0\0" + text(b"my address is visible") + b"\0\1" + bytes(server) + forbid + known + budget)

    login = text(b"\1\4plum\5pe ar")
    at = b"\1" + bytes([192, 0, 2, 7, 4, 56])
    proxy = message(0x81, b"\0\0" + text(b"") + at + login + b"\0" + forbid + known + budget)
    rules = message(0x82, struct.pack("<BI", 0, 10)) + message(0x85, b"zorb ") + message(0x85, b"blick")
    empty = message(0x82, struct.pack("<BI", 3, 0))
    go = message(0x83)
    return {
        "bare": b"\0" + bare + go,
        "direct": b"\0" + direct([192, 168, 1, 1]) + go,
        "server-here": b"\0" + direct([127, 0, 0, 53]) + go,
        "proxy": b"\0" + proxy + go,
        "whole": b"\6" + keyed + rules + empty + go + message(0x84),
        "twice": b"\6" + bare + empty + empty + rules + rules + go,
        "order": b"\6" + rules + bare + go,
    }


def stored():
    def record(kind, head, name, files, tail=b"\0\0"):
        one = bytes([len(name)]) + name
        head = bytes([kind, 0]) + head + one + tail
        lengths, marks, beside, paths = zip(*files)
        text = b"" if kind & 1 else b"".join(p + b"\n" for p in paths)
        files = bytes([len(files)]) + b"".join(lengths) + bytes(marks) + bytes(beside) + text
        return struct.pack("<H", len(head)) + head + files

    # Padding, related torrents of two kinds, the size of the dict, the length of a piece and their number
    numbers = b"\0\0\0\x64\x80\x80\x01"
    v2, print_ = b"\x33" * 32, b"\x44" * 16
    large = b"\x80\x80\x02"
    return {
        "single": record(1, HASH + numbers + b"\1", b"zorb blick.txt", [(b"\x09", 0, 0, b"")]),
        "many": record(2, HASH + numbers + b"\1", b"zorb", [(b"\5", 0, 0, b"quen/blick.txt"), (b"\7", 1, 0, b"zorb.txt")]),
        "hybrid": record(
            0x80,
            HASH + v2 + numbers + b"\2",
            b"zorb",
            [(large, 0, 0, b"zorb.exe")],
            b"\1\4mark\2\1\0" + print_ + b"\2\0" + print_,
        ),
        "v2": record(0x44, v2 + numbers + b"\2", b"zorb", [(large, 0, 0, b"zorb.txt")], b"\6marble\0\0"),
    }


def socks():
    at = bytes([9, 9, 9, 9, 0x1A, 0xE1])
    return {
        "datagram": b"\0\0\0\0\1" + at + b"marble",
        "piece": b"\0\0\0\1\1" + at + b"marble",
        "of-a-name": b"\0\0\0\0\3\4moss\x1a\xe1marble",
        "relay": b"\1\5\0\0\1" + bytes([192, 0, 2, 7, 4, 57]),
        "relay-zeros": b"\1\5\0\0\1" + bytes([0, 0, 0, 0, 4, 57]),
        "relay-elsewhere": b"\1\5\0\0\1" + at,
        "refused": b"\1\5\5\0\1" + bytes(6),
        "login": b"\2plum\npe ar\n",
        "login-marked": b"\2\xef\xbb\xbfplum\r\npe ar\r\n",
        "message": b"\3\1\4plum\5pe ar",
        "greeted": b"\4\5\2",
        "sent": b"\5" + at + b"marble",
    }


def http():
    # An answer: whether a day was asked with and how many cuts follow, the longest length, the cuts
    ok = b"\0\x31\0\x40\1\7\x20HTTP/1.1 200 OK\r\n"
    return {
        "length": ok + b"Content-Type: moss\r\nContent-Length: 4\r\n\r\nplum",
        "chunks": ok + b"Transfer-Encoding: chunked\r\n\r\n4;a=b\r\nplum\r\nA\r\n0123456789\r\n0\r\nmoss: x\r\n\r\n",
        "until-the-end": ok + b"\r\nplum",
        "too-long": ok + b"Content-Length: 65\r\n\r\nplum",
        "both": ok + b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nplum",
        "early": b"\0\0\0\x40HTTP/1.1 103 x\r\nLink: a\r\n\r\nHTTP/1.0 200\r\n\r\nplum",
        "moved": b"\0\0\0\x40HTTP/1.1 302 Found\r\nLocation: https://moss.example:8443/plum?a=b\r\n\r\n",
        "not-newer": b"\0\x01\0\x40HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n",
        "none": b"\0\0\0\x40HTTP/1.1 404 Not Found\r\n\r\n",
        "place": b"\1https://moss.example/plum/pear?sig=a%2Fb#c",
        "place-without-a-path": b"\1HTTPS://moss.example:1?a",
        "place-here": b"\1/plum",
        "place-elsewhere": b"\1//moss.example/plum",
        "path": b"\2/plum/pear.bin?a=b",
    }


KEY = b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
CONFIG = b"""[Interface]
PrivateKey = %s
Address = 10.64.1.2/32, fd00::2/128
DNS = 10.64.0.1, zorb.example
MTU = 1380
# marble
[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 192.0.2.7:51820
AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/0
PersistentKeepalive = 25
""" % (KEY, KEY, KEY)


def wireguard():
    other = CONFIG.replace(b"MTU = 1380", b"ListenPort = 1\nTable = off\nSaveConfig = false\nFwMark = off\nMTU = 9000")
    return {
        "whole": CONFIG,
        "other-keys": other.replace(b"25", b"off").replace(b"DNS", b"IncludedApplications = zorb\ndns"),
        "wide": b"\xff\xfe" + CONFIG.decode().encode("utf-16-le"),
        "hook": b"[Interface]\nPostUp = zorb\n",
        "name": CONFIG.replace(b"192.0.2.7", b"zorb.example"),
    }


def compiler():
    def lines(*entries):
        rows = (["a-%d" % n, "marble", kind, pattern] for n, (kind, pattern) in enumerate(entries))
        return "".join("\t".join(row) + "\n" for row in rows).encode()

    globs = ["zorb(el|ix)?", "quok#", "blik*ckel|blick*", "*tazzig*", "qu\u00e9n ?zorb", "\\mimble"]
    return {
        "whole": lines(("word", "quokkel"), ("phrase", "zorb blick"), ("glob", "taz(zig|zel)*")) + b"\0quok\nkel\n",
        "globs": lines(*(("glob", g) for g in globs)),
        "windows": lines(("glob", "*abc*def*ghi*jkl*"), ("word", "\u592d\u592c\u592f")),
        "faults": lines(("glob", "zo*"), ("glob", "zorb+"), ("word", "zorb blick"), ("zorb", "blick"), ("glob", "((")),
        "letters": lines(("word", "\u039doxe"), ("glob", "zorb\u2488*"), ("glob", "\ud55c\ud55c*"), ("word", "z\u043erb")),
        "digits": lines(("glob", "##"), ("phrase", "a b")) + b"\0-\n",
        "columns": b"a-1\tmarble\tword\n\nzorb blick\n",
        "many": lines(("glob", "zorb###"), ("glob", "a?b?c?d?e?f?g?h?quok")),
    }


def config():
    whole = b"""[egress]
mode = "wireguard"
wireguard = '/zorb/blick.conf'
forbid = ["192.0.2.0/24"]
[budget]
queries = 100
connections = 64
metadata_mb = 32
lookups = 4
info_dict_mb = 2
[rules]
auto = false
[api]
port = 6785
origins = ["https://zorb.example"]
[store]
dir = '/zorb'
max_gb = 5
[bootstrap]
nodes = ["9.9.9.9:6881", "zorb.example:6881"]
"""
    direct = b'[egress]\nmode = "direct"\ndns = "192.0.2.1"\ni_understand = "my address is visible"\n'
    return {
        "whole": whole,
        "tight": b"[budget]\nmetadata_mb = 2\ninfo_dict_mb = 2\n",
        "direct": direct,
        "escaped": direct.replace(b"i_understand", b'"i_\\u0075nderstand"'),
        "interface": b'[egress]\nmode = "interface"\ninterface = "zorb"\ndns = "192.0.2.1"\n',
        "login": b'[egress]\nmode = "socks5"\nproxy = "192.0.2.7:1080"\nproxy_login = "/zorb/blick"\n',
        "proxy": b'[egress]\nmode = "socks5"\nproxy = "127.0.0.1:1080"\n[rules]\nauto = false\n[bootstrap]\nnodes = []\n',
    }


def ip(kind, body, flags=0x4000):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, flags, 64, kind, 0, bytes([9] * 4), bytes(4)) + body


UDP = ip(17, struct.pack(">HHHH", 6881, 0xC000, 14, 0) + b"marble")
TCP = ip(6, struct.pack(">HHIIBBHHH", 6881, 0xC001, 0xFFFFFF00, 0, 0x60, 0x12, 8192, 0, 0) + b"\2\4\5\x78")


def packet():
    return {
        "udp": b"\1" + UDP,
        "tcp": b"\1" + TCP,
        "shorter": b"\1" + ip(17, struct.pack(">HHHH", 6881, 0xC000, 11, 0) + b"marble"),
        "piece": b"\1" + ip(17, b"marble", 0x2000),
        "options": b"\1" + b"\x46" + UDP[1:3] + bytes([len(UDP) + 4]) + UDP[4:20] + b"\1" * 4 + UDP[20:],
        "of-another": b"\3" + UDP[:16] + bytes([10, 64, 1, 3]) + UDP[20:],
        "ping": b"\1" + ip(1, b"\x08\0\0\0"),
    }


def outside():
    three = b"\3\3\3"
    return {
        "session": b"\0" + three + b"\4\2\4\0\4\0\4\1",
        "changed": b"\1\2\0\x50\0" + three + b"\5\0\2\0\x1f\4\0\5\1\0\0\x09\5\2\1\0\3zorb",
        "made-up": b"\2\x08moss\1\2\3\4\x0a\x20\2\0\0\0" + b"\7" * 28 + b"\x0a\x20\4\0\0\0" + b"\7" * 28,
        "later": b"\0" + three + b"\xff\xff\xc6\0" + three + b"\4\3\4\0",
        "begun": b"\6\0" + three + b"\6\4\0",
        "lost": b"\xff\xff\xff\xff\0\3\4\0",
    }


def tunnel():
    open_ = b"\0\xff\xff\4\2\4\5\x78"
    read = b"\4\x0f\xff"

    def segment(flags, how, rest=b""):
        return bytes([2, flags, how, 0x20, 0]) + rest

    return {
        "talk": open_ + b"\6\0\x64" + b"\1\1\0" + read + b"\1\5\0" + read,
        # A gap, what fills it, and something sent again
        "gap": open_ + segment(16, 0x22, b"\1\0\1\0") + segment(16, 0x20, b"\1\0") + read + segment(24, 0x20, b"\2\0") + read,
        "peer-ends": open_ + b"\1\0\x40" + segment(17, 0) + read + read + b"\7" + segment(16, 0x10, b"\4\1\1\1\1"),
        "sift-ends": open_ + b"\6\1\0\x48\1\0" + segment(17, 0) + b"\x49\x20\0",
        "reset": open_ + b"\1\0\x40" + segment(4, 0) + read,
        "refused": segment(20, 0) + read,
        "small-window": b"\0\0\1\4\2\4\0\1\6\2\0" + b"\x4e\x04\0" * 4,
        "many": b"\x09\x09\x09" + b"\x10\xff\xff\0" + b"\x20\xff\xff\0" + b"\x11\0\x10" + read + b"\x14\0\x10",
        "datagram": b"\x0c\x1a\xe1\0\6marble",
        "answer": b"\x0d\0" + short(dns()["whole"][3:]),
        "answer-of-another": b"\x0d\1" + short(dns()["whole"][3:]) + b"\x0d\0" + short(dns()["whole"][3:]),
        "packets": b"\x0a" + short(TCP) + b"\x0a" + short(UDP),
    }


def peer():
    hello = b"\0\0\1\3"
    own = be({b"m": {b"ut_metadata": 3}, b"metadata_size": 57, b"v": b"moss"})
    return {
        "small": b"\1" + hello + b"\2\0\1",
        "whole": b"\7" + hello + b"\2\0\x29",
        "cut": b"\5" + b"\x18\0\x39\3\x6a\2\1\x1a\0\3",
        "reject": b"\1" + hello + b"\4\1\0" + short(be({b"msg_type": 2, b"piece": 0})),
        "unasked": b"\3" + b"\0\0\6\5\0\x80\1\3\6\4\1\0\2\0\1\2\0\1",
        "own-head": b"\2" + hello + b"\3\0" + short(be({b"msg_type": 1, b"piece": 0, b"total_size": 1})),
        "raw": b"\0\7" + short(b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0"),
        "own-hello": b"\1\0\0\4\0\0" + short(own),
    }


ALL = [bencode, compiler, config, dns, http, info, krpc, nodes, normaliser, outside, packet, peer, pipe, planted]
ALL += [socks, start, stored, tunnel, wireguard]


def main():
    for make in ALL:
        folder = SEEDS / make.__name__
        folder.mkdir(parents=True, exist_ok=True)
        for name, data in make().items():
            (folder / name).write_bytes(data)


if __name__ == "__main__":
    main()
