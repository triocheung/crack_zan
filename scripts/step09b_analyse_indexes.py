"""Validate header boundaries and walk the content frames."""

import argparse
import bz2
import lzma
import mmap
import struct
import zlib
from bisect import bisect_left
from collections import Counter
from pathlib import Path

from step09a_inspect_regions import REGIONS, ROOT, TABLES, U32

DIRECTORY = struct.Struct(">IIH")
INDEX_SLOT = 0x6E
CONTENT_SLOT = 0x14


def read_interval(db, slot):
    start, end, tag = DIRECTORY.unpack_from(db, slot)
    if tag != 1 or not 0 <= start <= end <= len(db):
        raise ValueError(f"Invalid directory entry at {slot:#x}")
    return start, end


def walk_frames(db, start, end):
    cursor = start
    while cursor + 4 <= end:
        length = U32.unpack_from(db, cursor)[0]
        if length == 0:
            yield cursor, length
            cursor += 4
            continue
        if length < 4 or cursor + length > end:
            raise ValueError(f"Invalid frame length {length} at {cursor:#x}")
        yield cursor, length
        cursor += length
    if cursor != end:
        raise ValueError(f"Unframed tail at {cursor:#x}")


def codec_tests(db, frames):
    codecs = (
        ("zlib", lambda: zlib.decompressobj(15)),
        ("raw DEFLATE", lambda: zlib.decompressobj(-15)),
        ("gzip", lambda: zlib.decompressobj(31)),
        ("bzip2", bz2.BZ2Decompressor),
        ("xz", lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ)),
    )
    matches = Counter()
    for offset, length in frames:
        for name, create in codecs:
            for prefix in range(4, min(20, length)):
                decoder = create()
                try:
                    decoder.decompress(db[offset + prefix:offset + length], 65536)
                except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
                    continue
                if decoder.eof and not decoder.unused_data:
                    matches[name, prefix] += 1
    print("Exact-consumption codec matches by codec and prefix:", matches)


def analyse(db):
    for slot in range(0x14, 0x96, DIRECTORY.size):
        start, end = read_interval(db, slot)
        print(f"directory {slot:#04x}: {start:#010x}..{end:#010x} ({end - start:,} bytes)")
    start, end = read_interval(db, CONTENT_SLOT)
    font_base = end + 10
    signature, count = struct.unpack_from(">IH", db, font_base)
    if signature == 0x10000 and 0 < count <= 64:
        records = [struct.unpack_from(">4sIII", db, font_base + 12 + i * 16) for i in range(count)]
        if all(font_base + offset + size <= len(db) for _, _, offset, size in records):
            print(f"SFNT directory at {font_base:#010x}:",
                  [tag.decode("ascii", errors="replace") for tag, _, _, _ in records])
    field_start, field_end = read_interval(db, 0x32)
    fields = db[field_start:field_end].decode("cp1252").split()
    print("Field-name and code pairs:", list(zip(fields[::2], fields[1::2])))
    index_start, index_end = read_interval(db, INDEX_SLOT)
    values = [value for (value,) in struct.iter_unpack(">I", db[index_start:index_end])]
    slots = set(values)
    matched_starts = matched_ends = paired_zero_words = direct_transitions = 0
    classes = Counter()
    first_frames = []
    for offset, length in walk_frames(db, start, end):
        relative = offset - start
        matched_starts += relative in slots
        if length:
            marker = struct.unpack_from(">h", db, offset + 4)[0] if length >= 6 else None
            classes["negative marker" if marker is not None and marker < 0 else "other frame"] += 1
            matched_ends += relative + length in slots
            if len(first_frames) < 64:
                first_frames.append((offset, length))
            direct_transitions += offset + length < end and U32.unpack_from(db, offset + length)[0] != 0
        else:
            classes["zero word"] += 1
            paired_zero_words += relative in slots and relative + 4 in slots
    print("frame classes:", classes)
    print("index values, matched frame or zero starts, matched nonzero frame ends:",
          len(values), matched_starts, matched_ends)
    print("zero words bounded by index values, direct nonzero transitions:",
          paired_zero_words, direct_transitions)
    print("terminal index value maps to", hex(start + values[-1]), "section ends at", hex(end))
    for label, offset in TABLES.items():
        ordinal = (offset - index_start) // 4
        upcoming = values[ordinal:ordinal + 131072]
        print(label, "index ordinal", ordinal, "first mapped offset", start + upcoming[0])
        for name, length in (("casa_32KB", 32768), ("libro_32KB", 32768),
                             ("casa_2KB_A", 2048), ("casa_2KB_B", 2048),
                             ("libro_2KB_A", 2048), ("libro_2KB_B", 2048)):
            if name.split("_")[0] != label.split("_")[0]:
                continue
            lower = REGIONS[name] - start
            left = bisect_left(upcoming, lower)
            right = bisect_left(upcoming, lower + length)
            print("  overlapping index boundaries", name, right - left,
                  [start + value for value in upcoming[left:min(left + 4, right)]])
        address = start + upcoming[0]
        count = U32.unpack_from(db, address)[0]
        if count >= 4 and address + count <= end:
            first_frames.append((address, count))
    codec_tests(db, first_frames)
    for control in (0, read_interval(db, 0x64)[0], read_interval(db, 0x1E)[0], start):
        sample = zip(values[:4096], values[1:4096])
        matches = sum(U32.unpack_from(db, control + a)[0] == b - a for a, b in sample)
        print(f"base {control:#010x}, aligned length matches in first 4095 gaps: {matches}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        analyse(db)


if __name__ == "__main__":
    main()
