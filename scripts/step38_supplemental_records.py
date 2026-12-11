"""Identify and export Slot 7 records targeting reference-bearing supplements."""

import argparse
import gzip
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step20_second_index import LABELS, frame_metadata
from step38_slot7_encoding import EXPECTED_DAT_SHA256, load_anchors, sha256

EXPECTED_CLASS_COUNTS = {
    "referenced primary frame": 431352,
    "other nonnegative frame": 174973,
    "supplemental frame": 122567,
}


def read_supplemental_frames(db, offsets, classes):
    frames = {}
    for ordinal, classification in enumerate(classes):
        if classification != 2:
            continue
        offset = offsets[ordinal]
        size = struct.unpack_from(">I", db, offset)[0]
        marker = struct.unpack_from(">h", db, offset + 4)[0]
        parent = struct.unpack_from(">I", db, offset + 6)[0]
        parent_offset = offsets[parent]
        parent_size = struct.unpack_from(">I", db, parent_offset)[0]
        parent_marker = struct.unpack_from(">h", db, parent_offset + 4)[0]
        if parent >= ordinal or parent_size < 6 or parent_marker < 0:
            raise ValueError(f"Invalid supplemental parent at ordinal {ordinal}")
        frames[ordinal] = {
            "supplemental_ordinal": ordinal,
            "supplemental_offset": offset,
            "supplemental_frame_size": size,
            "supplemental_marker_i16be": marker,
            "parent_ordinal": parent,
            "parent_offset": parent_offset,
            "parent_frame_size": parent_size,
            "parent_marker_i16be": parent_marker,
            "marker_relation": "opposite" if marker == -parent_marker else "other",
        }
    return frames


def lexical_matches(body, parent, watched):
    matches = []
    for key, anchor in watched.get(parent, {}).items():
        if len(body) == len(key) + 2:
            matches.append(anchor)
    return matches


def enrich_record(record, frame, watched):
    body = bytes.fromhex(record["body_hex"])
    matches = lexical_matches(body, frame["parent_ordinal"], watched)
    return {
        "record_ordinal": record["record_ordinal"],
        "source_offset": record["source_offset"],
        "record_length": record["record_length"],
        "body_length": record["body_length"],
        "body_hex": record["body_hex"],
        "trailer_u32be": record["trailer_u32be"],
        **frame,
        "parent_resolved_lexical_candidates": matches,
    }


def marker_boundary_match(body, value, boundary, byte_order):
    raw = body[:2] if boundary == "prefix" else body[-2:]
    return int.from_bytes(raw, byte_order) == value


def analyse(args):
    _, watched = load_anchors(args.lemma_anchors)
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        offsets, classes = frame_metadata(db)
        frames = read_supplemental_frames(db, offsets, classes)
    class_counts = Counter()
    distinct_targets = defaultdict(set)
    included = set()
    parent_counts = Counter()
    marker_pairs = Counter()
    marker_boundary_matches = Counter()
    lexical_candidates = []
    first_last = []
    previous_target = -1
    first_record = None
    previous_record = None
    export_count = 0

    with gzip.open(args.slot7, "rt", encoding="utf-8") as stream, gzip.open(args.export, "wt", encoding="utf-8", newline="\n") as output:
        output.write("[\n")
        for line in stream:
            if not line.startswith("{"):
                continue
            record = json.loads(line.rstrip().rstrip(","))
            target = record["content_ordinal"]
            classification = classes[target]
            class_counts[LABELS[classification]] += 1
            distinct_targets[LABELS[classification]].add(target)
            if classification != 2:
                continue
            if first_record is None:
                first_record = record["record_ordinal"]
            elif record["record_ordinal"] != previous_record + 1:
                raise ValueError("Supplemental-target Slot 7 records are not contiguous")
            if target <= previous_target:
                raise ValueError("Supplemental content targets are not strictly increasing")
            previous_record = record["record_ordinal"]
            previous_target = target
            included.add(target)
            row = enrich_record(record, frames[target], watched)
            if export_count:
                output.write(",\n")
            output.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            export_count += 1
            first_last.append((record["record_ordinal"], target)) if len(first_last) < 5 else None
            parent_counts[row["parent_ordinal"]] += 1
            marker_pairs[(row["parent_marker_i16be"], row["supplemental_marker_i16be"])] += 1
            if row["parent_resolved_lexical_candidates"]:
                lexical_candidates.append({
                    "record_ordinal": record["record_ordinal"],
                    "supplemental_ordinal": target,
                    "parent_ordinal": row["parent_ordinal"],
                    "body_hex": record["body_hex"],
                    "candidates": row["parent_resolved_lexical_candidates"],
                })
            body = bytes.fromhex(record["body_hex"])
            for marker_name, value in (
                ("supplemental_signed", row["supplemental_marker_i16be"] & 0xFFFF),
                ("supplemental_absolute", abs(row["supplemental_marker_i16be"])),
                ("parent_signed", row["parent_marker_i16be"] & 0xFFFF),
                ("parent_absolute", abs(row["parent_marker_i16be"])),
            ):
                for boundary in ("prefix", "suffix"):
                    for byte_order in ("big", "little"):
                        marker_boundary_matches[f"{marker_name}_{boundary}_{byte_order}"] += marker_boundary_match(
                            body, value, boundary, byte_order)
        output.write("\n]\n")

    if dict(class_counts) != EXPECTED_CLASS_COUNTS:
        raise ValueError(f"Unexpected target-class counts: {dict(class_counts)}")
    if export_count != 122567 or len(included) != export_count:
        raise ValueError("Supplemental-target records are not one-to-one")
    omitted = set(frames) - included
    group_stats = {}
    for name, members in (("included", included), ("omitted", omitted)):
        group_stats[name] = {
            "frames": len(members),
            "even_content_ordinals": sum(ordinal % 2 == 0 for ordinal in members),
            "opposite_markers": sum(frames[ordinal]["marker_relation"] == "opposite" for ordinal in members),
            "content_ordinal_min": min(members),
            "content_ordinal_max": max(members),
        }
    report = {
        "step": "38 supplemental",
        "source": {"path": str(args.source), "sha256": sha256(args.source)},
        "target_class_counts": dict(class_counts),
        "distinct_targets_by_class": {name: len(values) for name, values in distinct_targets.items()},
        "supplemental_slot7_records": {
            "count": export_count,
            "record_ordinal_range_inclusive": [first_record, previous_record],
            "distinct_content_targets": len(included),
            "distinct_primary_parents": len(parent_counts),
            "targets_strictly_increasing": True,
            "first_five_record_target_pairs": first_last,
            "last_record_target_pair": [previous_record, previous_target],
            "parent_fanout_histogram": dict(sorted(Counter(parent_counts.values()).items())),
            "marker_relation_counts": {
                "opposite": sum(frames[ordinal]["marker_relation"] == "opposite" for ordinal in included),
                "other": sum(frames[ordinal]["marker_relation"] == "other" for ordinal in included),
            },
            "common_parent_supplement_marker_pairs": [
                {"parent": pair[0], "supplement": pair[1], "count": count}
                for pair, count in marker_pairs.most_common(30)
            ],
            "raw_two_byte_marker_matches": dict(marker_boundary_matches),
        },
        "included_versus_omitted_supplemental_frames": group_stats,
        "selection_limit": (
            "All indexed supplemental targets are even, but parity is not a sufficient selection rule: "
            "80,078 even supplemental frames are omitted."
        ),
        "parent_resolved_lexical_candidates": {
            "rule": "Slot 7 body bytes == parent anchor CP1252 key bytes + 2",
            "record_count": len(lexical_candidates),
            "distinct_primary_parents": len({row["parent_ordinal"] for row in lexical_candidates}),
            "rows": lexical_candidates,
            "warning": "Parent and length agreement are candidate evidence, not verified plaintext.",
        },
        "export": {"path": str(args.export), "sha256": sha256(args.export), "bytes": args.export.stat().st_size},
    }
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--slot7", type=Path, default=ROOT / "exports/slot7_records.json.gz")
    parser.add_argument("--lemma-anchors", type=Path, default=ROOT / "exports/lemma_field_anchors.json")
    parser.add_argument("--output", type=Path, default=ROOT / "results/step38_supplemental_records.json")
    parser.add_argument("--export", type=Path, default=ROOT / "exports/slot7_supplemental_records.json.gz")
    args = parser.parse_args()
    if sha256(args.source) != EXPECTED_DAT_SHA256:
        parser.error("Source DAT SHA-256 does not match the verified input")
    report = analyse(args)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
