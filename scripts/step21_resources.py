"""Correlate observed resource references and inspect bounded unresolved records."""

import argparse
import hashlib
import json
import mmap
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

from parse_rendering import load_rendering, parse
from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import read_interval
from step12_trace_lexical_postings import LEXICAL_FRAME, POSTING_SLOT, load_buckets
from zing_dat import sections


def walk_lengths(db, start, stop, maximum):
    cursor = start
    lengths = []
    for _ in range(maximum):
        if stop - cursor < 4:
            break
        length = struct.unpack_from(">I", db, cursor)[0]
        if not 0 < length <= stop - cursor - 4:
            break
        lengths.append(length)
        cursor += 4 + length
    return lengths, cursor


def resource_report(db):
    slot8 = read_interval(db, 0x5A)
    slot9 = read_interval(db, 0x64)
    initial, initial_end = walk_lengths(db, *slot9, 128)
    starts = {}
    cursor = slot9[0]
    for ordinal, length in enumerate(initial):
        starts[cursor] = ordinal
        cursor += 4 + length
    forms = [row for row in sections(db) if row["resource_format"] == "cdBook interface INF"]
    body_refs = Counter()
    inline_refs = set()
    for row in forms:
        raw = db[row["start"]:row["end"]]
        body_refs.update(int(match[1]) for match in re.finditer(rb"\[/BitmapPath\](\d+)\[/BitmapExt\]", raw))
        inline_refs.update(int(match[1], 16) for match in re.finditer(rb"@BMP:@([0-9a-fA-F]+)", raw))
    rendering, _ = load_rendering(ROOT / "exports/libro_runtime_rendering.json")
    observed = {
        int(arg[6:], 16) for command in parse(rendering)["commands"] if command["name"] == "img"
        for arg in command["arguments"] if re.fullmatch(r"@BMP:@[0-9a-fA-F]+", arg)
    }
    candidates = {}
    for relative in sorted(observed | inline_refs):
        possibilities = {}
        for name, base, end in (("file", 0, len(db)), ("slot8", *slot8), ("slot9", *slot9)):
            address = base + relative
            if address + 4 <= end:
                lengths, _ = walk_lengths(db, address, end, 8)
                possibilities[name] = {
                    "offset": address, "first_u32be": struct.unpack_from(">I", db, address)[0],
                    "known_slot9_prefix_ordinal": starts.get(address),
                    "up_to_eight_following_lengths": lengths,
                }
        candidates[f"{relative:#x}"] = possibilities
    # Sample non-overlapping 4 KiB chunks throughout the large opaque region.
    page = 4096
    signatures = set()
    zero_pages = 0
    for index in range(64):
        address = slot8[0] + ((slot8[1] - slot8[0] - page) // page * index // 63) * page
        sample = db[address:address + page]
        signatures.add(hashlib.sha256(sample).digest())
        zero_pages += not any(sample)
    return {
        "slot8_page_samples": {"size": page, "count": 64, "unique": len(signatures), "all_zero": zero_pages},
        "slot9_initial_lengths": initial, "slot9_initial_end": initial_end,
        "interface_numbered_bitmap_references": sorted(body_refs),
        "interface_inline_bitmap_references": sorted(inline_refs),
        "article_bitmap_reference_tests": candidates,
    }


def negative_samples(db):
    base, post_end = read_interval(db, POSTING_SLOT)
    groups = defaultdict(list)
    for bucket, (end, keys) in load_buckets(db).items():
        if bucket not in (64, 65, 74, 79):
            continue
        cursor = keys[0]["referenced_offset"]
        samples = 0
        while cursor < end - 1 and samples < 24:
            length, _, relative, count = LEXICAL_FRAME.unpack_from(db, cursor)
            following = cursor + length
            if length <= LEXICAL_FRAME.size or following >= end:
                raise ValueError("Invalid lexical frame")
            if count < 0 and following < end - 1:
                start = base + relative
                limit = base + struct.unpack_from(">I", db, following + 2)[0]
                if not start < limit <= post_end:
                    raise ValueError("Invalid posting interval")
                digest = hashlib.sha256(db[start:limit]).hexdigest()
                groups[digest].append({"bucket": bucket, "lexical_offset": cursor, "count_field": count,
                                       "posting_offset": start, "bytes": limit - start})
                samples += 1
            cursor = following
    return {"samples": sum(map(len, groups.values())), "distinct_bodies": len(groups),
            "repeated_bodies": [members for members in groups.values() if len(members) > 1]}


def compare_articles():
    root = ROOT / "exports"
    inventory = json.loads((root / "rendering_sample_inventory.json").read_text(encoding="utf-8"))
    result = {}
    for word in ("libro", "zampillare", "casa"):
        metadata = json.loads((root / f"{word}_runtime_rendering.json").read_text(encoding="utf-8"))
        result[word] = {
            "lemma_linked_frames": [
                {**row, "payload_bytes_excluding_6_byte_header": row["frame_size"] - 6}
                for row in inventory[word]["lemma_field_candidate_frames"]
            ],
            "verified_rendering_span_bytes": metadata.get("byte_length"),
            "annotated_runtime_span_bytes": [span["byte_length"] for span in metadata.get("annotated_runtime_spans", [])],
            "fragments": [{"field": row["field"], "annotated": row["annotated"], "bytes": row["byte_length"]}
                          for row in metadata.get("fragments", [])],
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        report = {"resources": resource_report(db), "negative_postings": negative_samples(db)}
    cross = json.loads((ROOT / "results/step20_cross_index.json").read_text(encoding="utf-8"))
    report["uncovered_lemma_field_anchors"] = [
        row for row in cross["lemma_anchor_comparison"]
        if not any(target["slot7_record_count"] for target in row["targets"])
    ]
    report["article_representations"] = compare_articles()
    (ROOT / "results/step21_resources.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for key, result in report.items():
        print(key, result)


if __name__ == "__main__":
    main()
