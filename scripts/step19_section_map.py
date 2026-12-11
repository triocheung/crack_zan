"""Inventory both cdBook directories and verify resource envelopes."""

import argparse
import json
import mmap
import re
import re
import struct
from collections import Counter
from pathlib import Path

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import DIRECTORY
from step12_trace_lexical_postings import learn_masks, load_buckets, xor_bytes
from step17_frame_context import SAMPLE_ORDINALS
from step18_annotated_markup import FONT_TABLE

SLOTS = 1000
HEADER = 10
BANK_SIZE = SLOTS * DIRECTORY.size
BASE_ROLES = {
    1: "indexed content frames", 2: "dense and sparse lexical indexes",
    3: "lexical postings", 4: "field names and codes",
    5: "padded length-prefixed fields, role unknown",
    6: "padded length-prefixed fields with trailing uint32, role unknown",
    7: "padded length-prefixed fields with trailing uint32, role unknown",
    8: "unknown", 9: "unknown", 10: "content boundary table",
    11: "unknown", 12: "empty descriptor", 13: "unknown",
}


def describe_resource(db, start, end):
    size = end - start
    header = db[start:min(start + 16, end)]
    if header.startswith(b"BM") and size >= 26:
        stated = struct.unpack_from("<I", db, start + 2)[0]
        if stated == size:
            return "BMP", {}
    if header.startswith(b"RIFF") and header[8:12] == b"WAVE":
        stated = struct.unpack_from("<I", db, start + 4)[0]
        if stated + 8 == size:
            return "RIFF/WAVE", {}
    if header.startswith(b"\0\1\0\0") and size >= 12:
        count = struct.unpack_from(">H", db, start + 4)[0]
        directory_end = 12 + count * FONT_TABLE.size
        if 0 < count <= 64 and directory_end <= size:
            tables = list(FONT_TABLE.iter_unpack(db[start + 12:start + directory_end]))
            if all(directory_end <= offset <= offset + length <= size
                   for _, _, offset, length in tables):
                extent = max(offset + length for _, _, offset, length in tables)
                return "TrueType SFNT", {"tables": count, "table_extent": extent,
                                         "trailing_alignment_bytes": size - extent}
    if header.startswith(b";*\r\n;* File:"):
        first_lines = db[start:min(start + 512, end)].splitlines()
        path = first_lines[1].split(b"File:", 1)[1].strip()
        return "cdBook interface INF", {"source_basename": path.rsplit(b"\\", 1)[-1].decode("ascii")}
    return None, {}


def summarize_envelope(db, start, end, has_trailer):
    sizes = Counter()
    padding = Counter()
    references = []
    starts = []
    cursor = start
    while cursor < end:
        if cursor + 2 > end:
            raise ValueError(f"Truncated length at {cursor:#x}")
        size = struct.unpack_from("<H", db, cursor)[0]
        body_end = cursor + 2 + size
        trailer = body_end + (size & 1)
        following = trailer + 4 * has_trailer
        if not 0 < size <= 255 or following > end:
            raise ValueError(f"Invalid field at {cursor:#x}")
        sizes[size] += 1
        if size & 1:
            padding[db[body_end]] += 1
        if has_trailer:
            starts.append(cursor - start)
            references.append(struct.unpack_from(">I", db, trailer)[0])
        cursor = following
    return {"records": sum(sizes.values()), "minimum_body": min(sizes), "maximum_body": max(sizes),
            "odd_length_pad_values": dict(padding)}, references, starts


def inventory(db):
    header_end = HEADER + 2 * BANK_SIZE
    rows = []
    for bank in range(2):
        first = HEADER + bank * BANK_SIZE
        for slot, (start, end, tag) in enumerate(DIRECTORY.iter_unpack(db[first:first + BANK_SIZE])):
            if not (start or end or tag):
                continue
            if tag != 1 or not header_end <= start <= end <= len(db):
                raise ValueError(f"Invalid section bank {bank} slot {slot}")
            resource, details = describe_resource(db, start, end)
            rows.append({"bank": bank, "slot": slot, "descriptor_offset": first + slot * DIRECTORY.size,
                         "start": start, "end": end, "bytes": end - start,
                         "percent": 100 * (end - start) / len(db),
                         "role": resource or (BASE_ROLES.get(slot, "unknown") if bank == 0 else "unknown"),
                         **details})
    ranges = sorted(rows, key=lambda item: item["start"])
    gaps = []
    cursor = header_end
    for row in ranges:
        if row["start"] < cursor:
            raise ValueError(f"Overlapping descriptor at {row['descriptor_offset']:#x}")
        if row["start"] > cursor:
            gap = db[cursor:row["start"]]
            gaps.append({"start": cursor, "end": row["start"], "all_zero": not any(gap)})
        cursor = row["end"]
    if cursor != len(db):
        gaps.append({"start": cursor, "end": len(db), "all_zero": not any(db[cursor:])})
    accounted = header_end + sum(row["bytes"] for row in rows) + sum(g["end"] - g["start"] for g in gaps)
    if accounted != len(db):
        raise ValueError("Section inventory does not account for every byte")
    by_slot = {row["slot"]: row for row in rows if row["bank"] == 0}
    index = by_slot[10]
    ordinals = index["bytes"] // 4
    envelope_records = {}
    for slot in (5, 6, 7):
        row = by_slot[slot]
        summary, fields, starts = summarize_envelope(db, row["start"], row["end"], has_trailer=slot != 5)
        envelope_records[slot] = (fields, starts)
        if fields:
            summary.update(trailer_min=min(fields), trailer_max=max(fields),
                           trailer_in_content_ordinal_range=sum(0 <= v < ordinals for v in fields),
                           trailer_first_values=fields[:12])
        row["envelope"] = summary
    anchors, sample_starts = envelope_records[6]
    reference_values, dense_starts = envelope_records[7]
    dense_start_set = set(dense_starts)
    sparse_base, dense_base = by_slot[6]["start"], by_slot[7]["start"]
    matching_keys = 0
    matching_lengths = 0
    for relative, target in zip(sample_starts, anchors):
        if target not in dense_start_set:
            continue
        key_length = struct.unpack_from("<H", db, sparse_base + relative)[0]
        matching_lengths += key_length == struct.unpack_from("<H", db, dense_base + target)[0]
        matching_keys += (db[sparse_base + relative:sparse_base + relative + 2 + key_length] ==
                          db[dense_base + target:dense_base + target + 2 + key_length])
    row = by_slot[6]["envelope"]
    row["trailer_matches_dense_field_boundary"] = sum(target in dense_start_set for target in anchors)
    row["matching_raw_keys"] = matching_keys
    row["matching_key_lengths"] = matching_lengths
    targets = Counter()
    content_base = by_slot[1]["start"]
    for target in reference_values:
        if not 0 <= target < ordinals:
            targets["out of range"] += 1
            continue
        relative = struct.unpack_from(">I", db, index["start"] + target * 4)[0]
        size, marker = struct.unpack_from(">Ih", db, content_base + relative)
        targets["zero word" if size == 0 else "negative marker" if marker < 0 else "nonnegative marker"] += 1
    by_slot[7]["envelope"]["trailer_target_classes_if_ordinal"] = dict(targets)
    sample_ordinals = {ordinal for ordinals in SAMPLE_ORDINALS.values() for ordinal in ordinals}
    summary = by_slot[7]["envelope"]
    summary["sample_target_frequency"] = dict(sorted(Counter(
        value for value in reference_values if value in sample_ordinals
    ).items()))
    masks = learn_masks(db, load_buckets(db))
    known_keys = {xor_bytes(word.encode("ascii"), mask)
                  for word in SAMPLE_ORDINALS for mask in masks.values()
                  if len(mask) >= len(word)}
    summary["slot_2_mask_matches_for_sample_spellings"] = sum(
        db[dense_base + start + 2:dense_base + start + 2 +
           struct.unpack_from("<H", db, dense_base + start)[0]] in known_keys
        for start in dense_starts
    )
    bitmap_numbers = {SLOTS + row["slot"] for row in rows if row["role"] == "BMP"}
    referenced = Counter()
    for row in rows:
        if row["role"] != "cdBook interface INF":
            continue
        for match in re.finditer(rb"\[/BitmapPath\](\d+)\[/BitmapExt\]", db[row["start"]:row["end"]]):
            referenced[int(match[1])] += 1
    return {"file_bytes": len(db), "header_bytes": header_end, "header_hex": db[:HEADER].hex(),
            "descriptors": rows, "gaps": gaps,
            "bitmap_numbers_named_in_inf_and_mapped": sorted(bitmap_numbers & referenced.keys())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output", type=Path, default=ROOT / "results/step19_sections.json")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        result = inventory(db)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Descriptor counts:", Counter(row["bank"] for row in result["descriptors"]))
    print("Gap lengths and zero status:", Counter((g["end"] - g["start"], g["all_zero"])
                                                   for g in result["gaps"]))
    print("Interface bitmap numbers resolved as 1000 + slot:",
          result["bitmap_numbers_named_in_inf_and_mapped"])
    for row in result["descriptors"]:
        print(f"{row['bank']}:{row['slot']:03} {row['start']:#010x}..{row['end']:#010x}"
              f" {row['bytes']:>11,} {row['percent']:9.5f}% {row['role']}",
              row.get("source_basename", ""), row.get("envelope", ""))


if __name__ == "__main__":
    main()
