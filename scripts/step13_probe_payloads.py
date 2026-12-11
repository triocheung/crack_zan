"""Compare verified content payloads and test shared-transform hypotheses."""

import argparse
import bz2
import lzma
import mmap
import statistics
import struct
import zlib
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT, stats
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step12_trace_lexical_postings import learn_masks, load_buckets, xor_bytes

SAMPLE_IDS = (0, 1, 9001, 15690, 15691, 50662, 50663, 50664, 90934, 101992, 827528, 853055)
TABLE_SLOTS = (0x3C, 0x46, 0x78, 0x8C)
REVERSE_BITS = bytes(int(f"{byte:08b}"[::-1], 2) for byte in range(256))
OUTPUT_LIMIT = 262144


def read_payload(db, offset):
    size, marker = struct.unpack_from(">Ih", db, offset)
    prefix = 10 if marker < 0 else 6
    return size, marker, db[offset + prefix:offset + size] if size >= prefix else b""


def transformed(data, masks):
    yield "original", data
    yield "reverse bits", data.translate(REVERSE_BITS)
    for shift in range(1, 8):
        yield f"MSB stream shift {shift}", bytes(
            ((a << shift) | (b >> (8 - shift))) & 255 for a, b in zip(data, data[1:]))
        yield f"LSB stream shift {shift}", bytes(
            (a >> shift) | ((b << (8 - shift)) & 255) for a, b in zip(data, data[1:]))
    for mask in masks:
        expanded = (mask * ((len(data) + len(mask) - 1) // len(mask)))[:len(data)]
        yield "repeat lexical mask " + mask[:2].hex(), xor_bytes(data, expanded)


def codec_probes(samples, masks):
    codecs = (
        ("zlib", lambda: zlib.decompressobj(15)),
        ("raw DEFLATE", lambda: zlib.decompressobj(-15)),
        ("gzip", lambda: zlib.decompressobj(31)),
        ("bzip2", bz2.BZ2Decompressor),
        ("xz", lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ)),
        ("LZMA alone", lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=2**24)),
    )
    complete = []
    for ordinal, data in samples:
        for label, candidate in transformed(data, masks):
            for name, create in codecs:
                for skip in (0, 1, 2, 4, 6):
                    decoder = create()
                    try:
                        result = decoder.decompress(candidate[skip:], OUTPUT_LIMIT)
                    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
                        continue
                    if decoder.eof and not decoder.unused_data:
                        complete.append((ordinal, label, name, skip, len(result)))
    print("Exact-consumption transformed codec hits:", complete)


def histogram_alignment(db, offsets):
    # Use the non-supplemental frames in the verified parent ordinal range.
    width = 24
    groups = defaultdict(lambda: [Counter() for _ in range(width)])
    for offset in offsets[:106305]:
        length, marker, data = read_payload(db, offset)
        if marker < 0 or length < width + 6:
            continue
        for column, byte in zip(groups[data[:6]], data):
            column[byte] += 1
    prefixes = sorted(groups)
    reference = groups[prefixes[0]]
    relative_masks = {}
    for prefix in prefixes:
        relative = []
        xor_scores = add_scores = 0
        for first, second in zip(reference, groups[prefix]):
            xor = Counter()
            add = Counter()
            for a, count_a in first.items():
                for b, count_b in second.items():
                    weight = count_a * count_b
                    xor[a ^ b] += weight
                    add[(a - b) & 255] += weight
            value, score = xor.most_common(1)[0]
            relative.append(value)
            xor_scores += score
            add_scores += add.most_common(1)[0][1]
        relative_masks[prefix] = bytes(relative)
        print(prefix.hex(), "frames", sum(groups[prefix][0].values()),
              "relative XOR", bytes(relative).hex(), "XOR/add fit", round(xor_scores / add_scores, 4))
    return relative_masks


def compare_tables(db, masks, relative_masks):
    lexical_deltas = {xor_bytes(a, b) for a in masks for b in masks if a != b}
    content_deltas = {xor_bytes(a, b) for a in relative_masks for b in relative_masks if a != b}
    six_byte_lexical = {delta[i:i + 6] for delta in lexical_deltas for i in range(len(delta) - 5)}
    six_byte_content = {delta[i:i + 6] for delta in content_deltas for i in range(len(delta) - 5)}
    print("Aligned prefix deltas found within lexical deltas:", len(six_byte_lexical & six_byte_content))
    # Use one well-sampled pair to avoid scanning unrelated large sections.
    a, b = sorted(relative_masks)[:2]
    differential = int.from_bytes(xor_bytes(a, b), "big")
    for slot in TABLE_SLOTS:
        start, end = read_interval(db, slot)
        data = db[start:end]
        words = {int.from_bytes(data[i:i + 6], "big") for i in range(len(data) - 5)}
        matches = sum((word ^ differential) in words for word in words)
        checksum = zlib.adler32(data)
        fdict_headers = [bytes([0x78, flag]) + checksum.to_bytes(4, "big")
                         for flag in range(0x20, 256)
                         if flag & 0x20 and ((0x78 << 8) | flag) % 31 == 0]
        key_hits = sum(data.find(xor_bytes(prefix, header)) >= 0
                       for prefix in relative_masks for header in fdict_headers)
        print(f"section {start:#010x}", "bytes", len(data), "Adler-32", f"{checksum:08x}",
              "pairwise key-window hits", matches, "literal zlib FDICT-derived mask hits", key_hits)


def analyse(db):
    start, end = read_interval(db, INDEX_SLOT)
    base, _ = read_interval(db, CONTENT_SLOT)
    offsets = [base + value for (value,) in struct.iter_unpack(">I", db[start:end])]
    samples = []
    for ordinal in SAMPLE_IDS:
        offset = offsets[ordinal]
        length, marker, data = read_payload(db, offset)
        summary = stats(data)
        top = sorted(summary["frequency"], key=lambda item: item[1], reverse=True)[:5]
        print(ordinal, offset, "frame", length, "marker", marker, "payload", len(data),
              "entropy", summary["entropy"], "ASCII", summary["ascii"],
              "zero bytes", summary["zeros"], "most frequent", top, "prefix", data[:16].hex())
        samples.append((ordinal, data))
    print("Median sampled payload size:", statistics.median(len(data) for _, data in samples))
    masks = tuple(learn_masks(db, load_buckets(db)).values())
    codec_probes(samples, masks)
    relative = histogram_alignment(db, offsets)
    compare_tables(db, masks, relative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        analyse(db)


if __name__ == "__main__":
    main()
