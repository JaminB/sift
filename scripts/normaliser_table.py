#!/usr/bin/env python3
"""Writes the table of the text normaliser, crates/sift-filter/src/normalise/table.rs, from Unicode's own files, and
beside it looks.txt, the look-alikes its tests ask about.

    python scripts/normaliser_table.py FOLDER            writes the table
    python scripts/normaliser_table.py FOLDER --check    fails when the table in the repository is another one

FOLDER holds the five files below, from https://www.unicode.org/Public/18.0.0/ (`ucd/`, and `security/` for the
confusables). Each is checked against its SHA-256, and Python's own Unicode tables are never asked, so the same table
comes out on every machine. A newer Unicode, or any other change of the table, is a new `VERSION` in normalise.rs and
needs the rule set built again.

What a character becomes, in this order:

1. Compatibility decomposition (NFKD), full case folding, NFKD again.
2. Zero-width characters, bidirectional controls and everything else that shows nothing go. Control characters, and
   what shows as empty space, separate words.
3. A decimal digit of any script becomes the ASCII digit of its value.
4. A combining mark goes, unless it is a vowel or the like in a script that spells with marks.
5. A letter becomes the ASCII letter it looks like (UTS 39 confusables, by its small form first, then by its capital),
   or the one its name says it is a variant of. Failing that, it becomes a look-alike of its own script, but not where
   words are spelt with marks: there common letters that differ would fall together. Never a digit: words of other
   scripts would turn into numbers.
   A capital can look like another letter than its small form does: Greek has three. It gets both looks (`LOOKS`).
6. A symbol that looks like a letter becomes a sign, written as that letter's capital. normalise.rs says when a sign
   counts as the letter and when it separates words. What is left separates words.
"""

import hashlib
import re
import sys
from pathlib import Path

UNICODE = "18.0.0"
FILES = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "CaseFolding.txt": "a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d",
    "DerivedCoreProperties.txt": "09c928886a178fcafd93c29e4bd59073a058e5a100b716d425cb563ab50f68c9",
    "Scripts.txt": "0071fd81b6aeae25f6e8bce8efec3066a6476a91b49bdb2f52dc76e817862a6a",
    "confusables.txt": "6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92",
}
TARGET = Path(__file__).resolve().parent.parent / "crates/sift-filter/src/normalise"

LAST = 0x10FFFF
# Hangul, which UnicodeData.txt does not decompose
SYLLABLES = range(0xAC00, 0xAC00 + 11172)
# Signs keep apart from letters: no capital is ever a letter of the output. "!" may be an "i" or an "l".
SIGNS = {0x21: "!", 0x24: "S", 0x40: "A", 0x7C: "L", 0xA3: "L", 0x20AC: "E"}
CIRCLES = [
    0x2299, 0x25C9, 0x25CB, 0x25CE, 0x25CF, 0x25E6, 0x25EF, 0x26AA, 0x26AB, 0x26AC, 0x2B24, 0x2B55, 0x1F534, 0x1F535,
    *range(0x1F7E0, 0x1F7E5),
]
# Ornament or letter: a circle is as often beside a word as it is an "o" in it. The letter follows from its place
# behind this private character.
ORNAMENT = 0xE100
SIGNS.update((c, chr(ORNAMENT + ord("o"))) for c in CIRCLES)
SIGNS.update((c, chr(ORNAMENT + ord("w"))) for c in (0x2375, 0x2379))  # APL's omegas
# Missing in Unicode's list, or there with a target that is less like it: kra, schwa, omega, and the barred c, which
# stands for the Greek epsilon and its like
LOOKS_LIKE = {0x138: "k", 0x259: "e", 0x3C9: "w", 0xA793: "e"}
# These show as empty space, whatever else Unicode says of them: Braille without a dot, and the Hangul fillers of the
# width of a letter
BLANK = {0x2800, 0x3164, 0xFFA0}
CAPITALS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
DIGITS = frozenset("0123456789")
# Written without spaces between words: every letter is a token of its own
SOLO = {
    "Han", "Hiragana", "Katakana", "Bopomofo", "Yi", "Thai", "Lao", "Khmer", "Myanmar",
    "Tai_Le", "New_Tai_Lue", "Tai_Tham", "Tai_Viet",
}
# Marks here are accents, or vowels that are usually left out
BARE = {
    "Common", "Inherited", "Latin", "Greek", "Cyrillic", "Arabic", "Hebrew", "Syriac", "Samaritan", "Mandaic",
}
VOICING = (0x3099, 0x309A)
KANA = {"Han", "Hiragana", "Katakana"}
# These stand beside a word and are no part of it: a flag, a trade mark
APART = re.compile(r"^REGIONAL INDICATOR SYMBOL LETTER ([A-Z])$")
TRADE = {0x2120: " sm ", 0x2122: " tm "}
# Stretches an Arabic word and means nothing
STRETCH = 0x0640
VARIANT = [
    re.compile(r"^LATIN (?:SMALL|CAPITAL) LETTER ([A-Z]) WITH "),
    re.compile(r"^LATIN LETTER SMALL CAPITAL ([A-Z])(?: WITH .*)?$"),
]
BADGE = re.compile(r"NEGATIVE (?:CIRCLED|SQUARED) LATIN CAPITAL LETTER ([A-Z])$")


def lines(folder, name):
    data = (folder / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != FILES[name]:
        sys.exit(f"{name} is not the file of Unicode {UNICODE} this table is made from")
    for line in data.decode("utf-8-sig").splitlines():
        line = line.split("#")[0].strip()
        if line:
            yield [f.strip() for f in line.split(";")]


def text(field):
    return "".join(chr(int(c, 16)) for c in field.split())


def span(field):
    first, _, last = field.partition("..")
    return range(int(first, 16), int(last or first, 16) + 1)


class Unicode:
    def __init__(self, folder):
        self.name, self.category, self.ccc = {}, {}, {}
        self.decomposition, self.digit, self.upper = {}, {}, {}
        first = None
        for f in lines(folder, "UnicodeData.txt"):
            c = int(f[0], 16)
            codes = range(first, c + 1) if f[1].endswith(", Last>") else [c]
            first = c if f[1].endswith(", First>") else None
            for c in codes:
                self.name[c], self.category[c], self.ccc[c] = f[1], f[2], int(f[3])
            if f[5]:
                self.decomposition[c] = text(f[5].split("> ")[-1])
            if f[7]:
                self.digit[c] = f[7]
            if f[12]:
                self.upper[c] = int(f[12], 16)
        self.fold = {int(f[0], 16): text(f[2]) for f in lines(folder, "CaseFolding.txt") if f[1] in "CF"}
        self.ignorable, self.alphabetic, self.uppercase, self.lowercase = set(), set(), set(), set()
        for f in lines(folder, "DerivedCoreProperties.txt"):
            if f[1] == "Default_Ignorable_Code_Point":
                self.ignorable.update(span(f[0]))
            elif f[1] == "Alphabetic":
                self.alphabetic.update(span(f[0]))
            elif f[1] == "Uppercase":
                self.uppercase.update(span(f[0]))
            elif f[1] == "Lowercase":
                self.lowercase.update(span(f[0]))
        self.script = {}
        for f in lines(folder, "Scripts.txt"):
            self.script.update((c, f[1]) for c in span(f[0]))
        self.confusable = {int(f[0], 16): text(f[1]) for f in lines(folder, "confusables.txt")}

    def nfkd(self, s):
        """Without the reordering of marks, which normalise.rs does for the few that are left."""
        out = []
        for ch in s:
            c = ord(ch)
            if c in SYLLABLES:
                n = c - SYLLABLES.start
                out += [chr(0x1100 + n // 588), chr(0x1161 + n % 588 // 28)]
                if n % 28:
                    out.append(chr(0x11A7 + n % 28))
            elif c in self.decomposition:
                out.append(self.nfkd(self.decomposition[c]))
            else:
                out.append(ch)
        return "".join(out)

    def folded(self, s):
        s = self.nfkd(s)
        return self.nfkd("".join(self.fold.get(ord(ch), ch) for ch in s))


class Table:
    def __init__(self, u):
        self.u = u
        self.known = {}
        self.open = set()
        self.pairs = []
        self.spelt = {u.script[c] for c, category in u.category.items() if category[0] == "M" and self.keeps_mark(c)}

    def of(self, c):
        """What `c` becomes. A space stands for a separator, a capital, "!" or one of `ORNAMENT` for a sign."""
        u = self.u
        if c in BLANK:
            return " "
        if c in TRADE:
            return TRADE[c]
        if m := APART.match(u.name.get(c, "")):
            return f" {m[1].lower()} "
        look = self.own_look(c)
        if not look and c in u.decomposition:
            parts = "".join(self.of(ord(ch)) for ch in u.decomposition[c])
            return parts if parts == "I" else parts.replace("I", "i")
        plain = "".join(self.one(ord(ch)) for ch in u.folded(chr(c)))
        if plain == "i" and c in u.uppercase:
            return "I"  # may be an "l"
        if look and len(plain) == 1 and u.category.get(ord(plain), "Cn") in ("Ll", "Lo") and look != plain:
            pair = (plain, look)
            if pair not in self.pairs:
                self.pairs.append(pair)
            return chr(PAIRS + self.pairs.index(pair))
        return plain

    def own_look(self, c):
        """The ASCII letter `c` looks like as it is drawn, before its case is folded."""
        if c < 128 or self.u.category.get(c, "Cn")[0] not in "LN":
            return None
        target = self.u.confusable.get(c, "")
        look = "".join(ch for ch in target if self.u.category[ord(ch)][0] != "M" or self.keeps_mark(ord(ch))).lower()
        return look if len(look) == 1 and look in LETTERS else None

    def one(self, c):
        """The same for a character that is already decomposed and folded."""
        if c not in self.known:
            if c in self.open:
                return chr(c)  # two characters that look like each other: the first one met stands for both
            self.open.add(c)
            self.known[c] = self.work_out(c)
            self.open.remove(c)
        return self.known[c]

    def work_out(self, c):
        u, ch = self.u, chr(c)
        category = u.category.get(c, "Cn")
        if ch in LETTERS or ch in DIGITS:
            return ch
        if c in SIGNS:
            return SIGNS[c]
        if c in LOOKS_LIKE:
            return LOOKS_LIKE[c]
        if c in u.ignorable or category == "Cf" or c in (STRETCH,):
            return ""
        if c < 128 or category[0] in "CZ":
            return " "
        if c in u.digit:
            return u.digit[c]
        if category[0] == "M":
            return ch if self.keeps_mark(c) else ""
        if m := BADGE.search(u.name[c]):
            return m[1].lower()
        looks, whole = self.looks_like(c)
        if category[0] == "S" and len(looks) == 1 and looks in LETTERS:
            return "!" if looks == "i" else looks.upper()
        if category[0] == "S" and len(looks) == 1 and (looks in CAPITALS or looks == "!"):
            return looks
        if category == "No" and len(looks) == 1 and looks in LETTERS:
            return chr(ORNAMENT + ord(looks))
        if category[0] in "SP" or category == "No":
            return " "
        if category == "Lm" and (looks == " " or 0x2B0 <= c < 0x300):
            return " "  # an apostrophe or the like that counts as a letter
        capital = self.looks_like(u.upper.get(c))[0]
        for look in (looks, capital):
            if look and LETTERS.issuperset(look) and (len(look) == 1 or u.script[c] == "Latin"):
                return look
        for pattern in VARIANT:
            if m := pattern.search(u.name[c]):
                return m[1].lower()
        if looks == "!":
            return looks
        if whole and len(looks) == 1 and self.akin(c, ord(looks)):
            return looks
        return ch

    def keeps_mark(self, c):
        return c in VOICING or (c in self.u.alphabetic and self.u.script[c] not in BARE)

    def akin(self, a, b):
        """Whether two characters are letters of one script that needs no marks. Japanese counts as one."""
        a, b = ("Han" if s in KANA else s for s in (self.u.script[a], self.u.script.get(b)))
        return a == b and (a == "Han" or a not in self.spelt)

    def looks_like(self, c):
        """The look-alike, and whether it is one as it stands: not only once its accents or dots are gone."""
        # Unicode takes "m" apart into "rn", the one place where the skeleton of a plain ASCII letter is not itself
        target = self.u.folded(self.u.confusable.get(c, "").replace("rn", "m"))
        parts = [self.one(ord(ch)) for ch in target]
        return "".join(parts), all(parts)


SEPARATOR, GONE, LETTER, ALONE, SYLLABLE, MARK, STRINGS = 0, 1, 2, 3, 4, 256, 512
# Added to the value of a small letter
SMALL = 0x8000
BLOCK = 128
# The first of the private characters that stand for a letter with two looks
PAIRS = 0xE000


def build(u):
    table = Table(u)
    out = {c: table.of(c) for c in range(LAST + 1) if not 0xD800 <= c < 0xE000}
    # Closed: what comes out of the table comes out of it unchanged
    for c, s in out.items():
        for ch in s:
            is_open = ch in " !" or ORNAMENT < ord(ch) < ORNAMENT + 128 or ch in CAPITALS or PAIRS <= ord(ch) < PAIRS + len(table.pairs)
            assert is_open or out[ord(ch)] == ch, f"{c:04X} gives {ord(ch):04X}, which changes"
    for a, b in table.pairs:
        assert out[ord(a)] == a and b in LETTERS
    return out, table.pairs


def plain(s, pairs):
    return "".join(pairs[ord(ch) - PAIRS][0] if PAIRS <= ord(ch) < PAIRS + len(pairs) else ch for ch in s)


def look_alikes(u):
    """The entries of confusables.txt that stand for one ASCII letter, by letter."""
    found = {}
    for c, target in u.confusable.items():
        letter = target.replace("rn", "m").lower()
        if letter in LETTERS and c > 127:
            found.setdefault(letter, []).append(c)
    out = [f"# Made by scripts/normaliser_table.py: a letter and what looks like it, from confusables.txt {UNICODE}"]
    for letter, codes in sorted(found.items()):
        out += [f"{letter}{row.replace(',', '')[3:]}" for row in rows([f"{c:X}" for c in sorted(codes)])]
    return "\n".join(out) + "\n"


def value(u, c, s, strings):
    if s == chr(c) and s not in " !I":
        if u.category[c][0] == "M":
            return MARK + u.ccc[c]
        return ALONE if u.script[c] in SOLO else LETTER
    if c in SYLLABLES:
        return SYLLABLE  # taken apart in normalise.rs: 11,172 strings less
    if not s.strip(" "):
        return SEPARATOR if s else GONE
    if s not in strings:
        strings[s] = len(strings)
    return STRINGS + strings[s]


def spelling(u, out):
    """The ranges of the scripts whose marks are kept, so a mark can be told from one on a foreign letter."""
    marks = [c for c, s in out.items() if s == chr(c) and u.category.get(c, "Cn")[0] == "M"]
    scripts = {"Hiragana" if c in VOICING else u.script[c] for c in marks}
    number = {s: n for n, s in enumerate(sorted(scripts))}
    number.update((s, number["Hiragana"]) for s in KANA)
    ranges = []
    for c in range(LAST + 1):
        n = number["Hiragana"] if c in VOICING else number.get(u.script.get(c))
        if n is None:
            continue
        if ranges and ranges[-1][1] == c - 1 and ranges[-1][2] == n:
            ranges[-1][1] = c
        else:
            ranges.append([c, c, n])
    return ranges, sorted(scripts), marks


def rows(items, width=110):
    line, out = "   ", []
    for item in items:
        if len(line) + len(item) + 2 > width:
            out.append(line)
            line = "   "
        line += f" {item},"
    return out + [line]


def escaped(s):
    return "".join(ch if 32 < ord(ch) < 127 or ch == " " else f"\\u{{{ord(ch):x}}}" for ch in s)


def rust(u, out, pairs):
    for c, s in out.items():
        same = plain(out.get(u.upper.get(c), s), pairs).lower()
        assert same == plain(s, pairs).lower(), f"{c:04X} depends on its case"
    strings = {}
    values = [value(u, c, out[c], strings) if c in out else SEPARATOR for c in range(LAST + 1)]
    values = [v + SMALL if c in u.lowercase else v for c, v in enumerate(values)]
    blocks, stage = {}, []
    for at in range(0, LAST + 1, BLOCK):
        stage.append(blocks.setdefault(tuple(values[at:at + BLOCK]), len(blocks)))
    ranges, _, _ = spelling(u, out)
    assert STRINGS + len(strings) < 1 << 16 and len(blocks) < 1 << 16
    text = [
        f"//! Made by scripts/normaliser_table.py from the data files of Unicode {UNICODE}; never edited by hand.",
        "//! The data is (c) 1991-2026 Unicode, Inc., under the Unicode licence v3 (see NOTICE).",
        "",
        "/// The Unicode version everything here was made from.",
        f'pub const UNICODE: &str = "{UNICODE}";',
        "",
        "/// For each run of 128 code points, which block holds their values.",
        "#[rustfmt::skip]",
        f"pub(super) static STAGE: [u16; {len(stage)}] = [",
        *rows(map(str, stage)),
        "];",
        "",
        "/// What each character is: see `Kind::of`.",
        "#[rustfmt::skip]",
        f"pub(super) static BLOCKS: [[u16; {BLOCK}]; {len(blocks)}] = [",
    ]
    for block in blocks:
        text += ["    [", *(f"    {row}" for row in rows(map(str, block), 106)), "    ],"]
    text += [
        "];",
        "",
        "/// What the characters with a value of `STRINGS` or more become.",
        "#[rustfmt::skip]",
        f"pub(super) static STRINGS: [&str; {len(strings)}] = [",
        *rows(f'"{escaped(s)}"' for s in strings),
        "];",
        "",
        "/// The letters with two looks: the plain one, by the small letter, and the one of the character as drawn. The",
        f"/// character U+{PAIRS:04X} and those after it stand for them in `STRINGS`, in this order.",
        "#[rustfmt::skip]",
        f"pub(super) static LOOKS: [(char, char); {len(pairs)}] = [",
        *rows(f"('{escaped(a)}', '{b}')" for a, b in pairs),
        "];",
        "",
        "/// First and last code point and a number for the script, of every script that spells with marks.",
        "#[rustfmt::skip]",
        f"pub(super) static SPELLING: [(u32, u32, u8); {len(ranges)}] = [",
        *rows(f"({a}, {b}, {n})" for a, b, n in ranges),
        "];",
        "",
    ]
    return "\n".join(text)


def main():
    if len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ["--check"]):
        sys.exit(__doc__)
    u = Unicode(Path(sys.argv[1]))
    for name, made in {"table.rs": rust(u, *build(u)), "looks.txt": look_alikes(u)}.items():
        if not sys.argv[2:]:
            (TARGET / name).write_text(made, encoding="utf-8", newline="\n")
        elif (TARGET / name).read_text(encoding="utf-8") != made:
            sys.exit(f"the {name} in the repository is not the one these files give")
    if sys.argv[2:]:
        print("the files in the repository are the ones Unicode's files give")


if __name__ == "__main__":
    main()
