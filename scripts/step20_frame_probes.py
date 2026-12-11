"""Test known resource signatures and measure content-prefix associations."""

import argparse
import json
import math
import mmap
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import read_interval
from step20_second_index import LABELS, frame_metadata

MAGIC = re.compile(rb"RIFF|ID3|BM|\x89PNG\r\n\x1a\n|GIF8[79]a|OggS\x00|PK\x03\x04")


def check_resource(db, offset, end, signature):
    if offset + 32 > end:
        return False
    if signature == b"RIFF":
        length = struct.unpack_from("<I", db, offset + 4)[0]
        return db[offset + 8:offset + 12] in (b"WAVE", b"AVI ", b"WEBP") and 24 <= length <= end - offset - 8
    if signature == b"BM":
        size, reserved, pixels, dib, width, height, planes, depth = struct.unpack_from("<6I2H", db, offset + 2)
        return (reserved == 0 and dib in (40, 52, 56, 108, 124) and planes == 1
                and depth in (1, 4, 8, 16, 24, 32) and 0 < width <= 20000
                and 0 < height <= 20000 and 14 + dib <= pixels < size <= end - offset)
    if signature.startswith(b"\x89PNG"):
        return db[offset + 8:offset + 16] == b"\0\0\0\rIHDR"
    if signature == b"ID3":
        return (db[offset + 3] in (2, 3, 4) and db[offset + 4] != 255
                and all(byte < 128 for byte in db[offset + 6:offset + 10])
                and db[offset + 10:offset + 14] in (b"TIT2", b"TPE1", b"TALB", b"COMM", b"APIC"))
    if signature.startswith(b"GIF"):
        width, height = struct.unpack_from("<HH", db, offset + 6)
        next_block = offset + 13
        if db[offset + 10] & 128:
            next_block += 3 * (2 << (db[offset + 10] & 7))
        return 0 < width < 20000 and 0 < height < 20000 and db[next_block:next_block + 1] in (b"!", b",")
    if signature.startswith(b"OggS"):
        return db[offset + 5] & 0xFE == 2 and db[offset + 27] > 0 and (
            b"vorbis" in db[offset + 28:offset + 75] or b"OpusHead" in db[offset + 28:offset + 75]
        )
    return (offset + 30 < end and db[offset + 5] == 0
            and b"\0" not in db[offset + 30:offset + 35]
            and db[offset + 8:offset + 10] in (b"\0\0", b"\x08\0")
            and 0 < struct.unpack_from("<H", db, offset + 26)[0] <= 255)


def section_probe(db, start, end):
    raw = Counter()
    candidate = defaultdict(list)
    validated = Counter()
    for match in MAGIC.finditer(db, start, end):
        signature = match[0]
        label = signature.hex()
        raw[label] += 1
        if check_resource(db, match.start(), end, signature):
            validated[label] += 1
            if len(candidate[label]) < 16:
                candidate[label].append(match.start())
    lengths = {}
    be32_bodies = []
    for fmt in (">I", "<I", ">H", "<H"):
        width = struct.calcsize(fmt)
        for overhead in (0, width):
            cursor = start
            records = 0
            while cursor + width <= end:
                size = struct.unpack_from(fmt, db, cursor)[0]
                span = size + overhead
                if size == 0 or span < width or span > end - cursor:
                    break
                if fmt == ">I" and overhead == 4 and len(be32_bodies) < 64:
                    be32_bodies.append({"offset": cursor, "body_length": size,
                                        "suffix_hex": db[max(cursor + width, cursor + span - 12):cursor + span].hex()})
                cursor += span
                records += 1
            lengths[f"{fmt} + {overhead}"] = {"records": records, "covered_bytes": cursor - start}
    samples = []
    for fraction in (0, 1, 2, 3, 4):
        offset = start + max(0, end - start - 8192) * fraction // 4
        data = db[offset:offset + 8192]
        frequencies = Counter(data)
        entropy = -sum((n / len(data)) * math.log2(n / len(data)) for n in frequencies.values())
        samples.append({"offset": offset, "entropy": round(entropy, 4), "zeros": frequencies[0]})
    return {"start": start, "end": end, "sampled_byte_statistics": samples,
            "length_walks_from_section_start": lengths, "magic_hex_occurrences": dict(raw),
            "header_plausibility_hits": dict(validated), "candidate_addresses": dict(candidate),
            "initial_be32_payload_envelopes": be32_bodies}


def association(table):
    rows = {key: sum(counts.values()) for key, counts in table.items()}
    totals = Counter()
    for counts in table.values():
        totals.update(counts)
    total = sum(totals.values())
    chi = 0
    for key, count in rows.items():
        for prefix, prefix_count in totals.items():
            expected = count * prefix_count / total
            chi += (table[key][prefix] - expected) ** 2 / expected
    dimensions = min(len(rows) - 1, len(totals) - 1)
    return round(math.sqrt(chi / (total * dimensions)), 6) if dimensions else 0


def prefixes(db, nomenclature):
    offsets, classes = frame_metadata(db)
    tables = {name: defaultdict(Counter) for name in ("frame_class", "payload_log2_bytes",
                                                      "ordinal_100k", "class_and_payload_log2",
                                                      "positive_nomenclature_within_primary")}
    expected_pairs = Counter()
    observed_pairs = Counter()
    label_aliases = {0: LABELS[0], 1: LABELS[1], 2: LABELS[2], 3: LABELS[3]}
    prefix_count = Counter()
    for ordinal, offset in enumerate(offsets):
        category = label_aliases[classes[ordinal]]
        if classes[ordinal] == 1 and ordinal <= 106304:
            category = "nonnegative within referenced primary ordinal range"
        if not classes[ordinal]:
            continue
        size, marker = struct.unpack_from(">Ih", db, offset)
        skip = 10 if marker < 0 else 6
        if size < skip + 6:
            raise ValueError(f"Frame {ordinal} cannot supply a full prefix")
        prefix = db[offset + skip:offset + skip + 6].hex()
        power = (size - skip).bit_length() - 1
        tables["frame_class"][category][prefix] += 1
        tables["payload_log2_bytes"][power][prefix] += 1
        tables["ordinal_100k"][ordinal // 100000][prefix] += 1
        tables["class_and_payload_log2"][f"{category}:{power}"][prefix] += 1
        if classes[ordinal] == 3:
            tables["positive_nomenclature_within_primary"][str(ordinal in nomenclature)][prefix] += 1
        if marker < 0:
            target = struct.unpack_from(">I", db, offset + 6)[0]
            address = offsets[target] + 6
            parent = db[address:address + 6].hex()
            prefix_count[prefix] += 1
            expected_pairs[parent] += 1
            if parent == prefix:
                observed_pairs[prefix] += 1
    total_pairs = sum(prefix_count.values())
    expected = sum(count * expected_pairs[key] / total_pairs for key, count in prefix_count.items())
    return {"tables": tables, "cramers_v": {key: association(table) for key, table in tables.items()},
            "same_prefix_supplement_and_parent": sum(observed_pairs.values()),
            "expected_same_given_marginals": round(expected, 2), "supplement_pairs": total_pairs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    cross = json.loads((ROOT / "results/step20_cross_index.json").read_text(encoding="utf-8"))
    nomenclature = set(cross["lexical_buckets"][str(ord("J"))]["positive_posting_targets"])
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        sections = {slot: section_probe(db, *read_interval(db, slot)) for slot in (0x5A, 0x64)}
        report = prefixes(db, nomenclature)
    (ROOT / "results/step20_frame_probes.json").write_text(
        json.dumps({"unknown_sections": sections, "prefix_associations": report}, indent=2) + "\n", encoding="utf-8"
    )
    for slot, section in sections.items():
        print(f"Descriptor {slot:#x}", {key: value for key, value in section.items()
                                        if key != "initial_be32_payload_envelopes"})
    print("Prefix associations (Cramer's V):", report["cramers_v"])
    print("Same prefix for supplemental and parent:", report["same_prefix_supplement_and_parent"],
          "expected from marginals", report["expected_same_given_marginals"], "of", report["supplement_pairs"])


if __name__ == "__main__":
    main()
