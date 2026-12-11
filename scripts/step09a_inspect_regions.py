"""Inspect the supplied Process Monitor windows and candidate tables."""

import argparse
import math
import mmap
import re
import struct
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGIONS = {
    "file_header": 0,
    "casa_32KB": 431_893_504,
    "casa_2KB_A": 545_105_920,
    "casa_2KB_B": 545_107_968,
    "libro_512KB": 422_459_904,
    "libro_32KB": 447_436_800,
    "libro_2KB_A": 547_838_464,
    "libro_2KB_B": 547_840_512,
    "known_word_region": 406_456_320,
}
TABLES = {
    "casa_299MB": 298_812_416,
    "libro_299MB": 298_952_192,
    "casa_303MB": 302_992_896,
    "libro_303MB": 303_381_504,
}
WORDS = ("casa", "libro", "stracciare", "stracciassero", "zampillare", "zampillino")
U32 = struct.Struct(">I")


def stats(data):
    counts = Counter(data)
    size = len(data)
    return {
        "entropy": round(-sum(n / size * math.log2(n / size) for n in counts.values()), 4),
        "ascii": round(sum(counts[b] for b in range(32, 127)) / size, 4),
        "zeros": counts[0],
        "frequency": sorted(counts.items()),
    }


def hits(data, base, words=WORDS):
    encodings = ("ascii", "cp1252", "utf-8", "utf-16-le", "utf-16-be")
    for word in words:
        patterns = {}
        for encoding in encodings:
            patterns.setdefault(word.encode(encoding), []).append(encoding)
        for pattern, names in patterns.items():
            offsets = [base + match.start() for match in re.finditer(re.escape(pattern), data)]
            if offsets:
                print(word, "/".join(names), offsets)


def inspect_region(db, name, offset):
    data = db[offset:offset + 2048]
    summary = stats(data)
    frequency = summary.pop("frequency")
    print(f"\nREGION {name} {offset:#x}", summary)
    print("byte counts:", frequency)
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        chars = "".join(chr(b) if 32 <= b <= 126 else "." for b in row)
        print(f"{offset + i:08x}  {row.hex(' '):47}  {chars}")
    for label, pattern in (("printable", rb"[ -~]{4,}"), ("alphabetic", rb"[A-Za-z]{4,}")):
        print(label, [(offset + m.start(), m[0].decode("ascii")) for m in re.finditer(pattern, data)])
    hits(data, offset)


def monotonic_run(db, anchor):
    start = end = anchor
    while start >= 4 and U32.unpack_from(db, start - 4)[0] < U32.unpack_from(db, start)[0]:
        start -= 4
    while end + 8 <= len(db) and U32.unpack_from(db, end)[0] < U32.unpack_from(db, end + 4)[0]:
        end += 4
    return start, end + 4


def differences(values):
    return [b - a for a, b in zip(values, values[1:])]


def inspect_table(db, name, anchor):
    values = [v for (v,) in struct.iter_unpack(">I", db[anchor:anchor + 4096 * 4])]
    gaps = differences(values)
    print(f"\nTABLE {name} {anchor:#x}")
    print("sample first/last", values[:12], values[-12:])
    print("increasing, equal, decreasing", sum(d > 0 for d in gaps),
          gaps.count(0), sum(d < 0 for d in gaps))
    print("gap histogram", sorted(Counter(gaps).items()))
    print("four-byte gaps, even/odd", gaps[::2].count(4), gaps[1::2].count(4))
    start, end = monotonic_run(db, anchor)
    print("monotonic run [start,end), count", start, end, (end - start) // 4)
    print("boundary bytes", db[start - 16:start + 16].hex(" "), db[end - 16:end + 16].hex(" "))
    run = [v for (v,) in struct.iter_unpack(">I", db[start:end])]
    run_gaps = differences(run)
    print("run first/last", run[:6], run[-6:])
    print("run four-byte gaps, even/odd", run_gaps[::2].count(4), run_gaps[1::2].count(4))
    for value in values[:8]:
        byte, bit = divmod(value, 8)
        if value + 16 > len(db) or byte + 17 > len(db):
            continue
        raw = db[byte:byte + 17]
        msb = ((int.from_bytes(raw, "big") >> (8 - bit)) & (2**128 - 1)).to_bytes(16, "big")
        lsb = ((int.from_bytes(raw, "little") >> bit) & (2**128 - 1)).to_bytes(16, "little")
        print("destination", value, db[value:value + 16].hex(), byte, bit,
              raw.hex(), msb.hex(), lsb.hex())
    for label, offset in {**REGIONS, **TABLES}.items():
        if label not in ("file_header", "known_word_region"):
            print("distance to observed read", label, offset - values[0], offset - values[0] // 8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        for name, offset in REGIONS.items():
            inspect_region(db, name, offset)
        for name, anchor in TABLES.items():
            inspect_table(db, name, anchor)


if __name__ == "__main__":
    main()
