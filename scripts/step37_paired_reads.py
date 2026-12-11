"""Test saved DAT read pairs against bounded content-index candidate sectors."""
import hashlib
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step20_second_index import LABELS as FRAME_LABELS, lexical_comparison, records


REPO = ROOT.parent
RESULTS = ROOT / "results"
DAT_PATH = REPO / "ZING2008.DAT"
CAPTURES_PATH = RESULTS / "step27_runtime_stacks.json"
FRAME_REPORT_PATH = RESULTS / "step19_frames.json"
CROSS_INDEX_PATH = RESULTS / "step20_cross_index.json"
OUTPUT_PATH = RESULTS / "step37_paired_reads.json"

EXPECTED_HASHES = {
    "ZING2008.DAT": "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962",
    "zan.exe": "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d",
    "zan-analysis.exe": "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7",
}
ANALYSIS_PATH = ROOT / ".step30" / "zan-analysis.exe"
ORIGINAL_EXE = REPO / "zan.exe"

CAPTURE_NAMES = {
    "casa": "step27_casa.PML",
    "libro": "step27_libro.PML",
    "zampillare": "step27_zampillare.PML",
}
KNOWN_ARTICLE_ORDINALS = {
    "casa": [15690, 15691],
    "libro": [50662, 50663, 50664],
    "zampillare": [101992],
}
READ_PAIR_NUMBERS = {
    "paired_reads_2_3": (2, 3),
    "positive_control_reads_4_5": (4, 5),
}


def round_down(value, alignment=512):
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("alignment must be a positive power of two")
    return value & ~(alignment - 1)


def first_ordinal_for_read(read_offset, table_base, entry_width=4):
    if entry_width <= 0 or (read_offset - table_base) % entry_width:
        raise ValueError("read offset is not a content-index entry boundary")
    return (read_offset - table_base) // entry_width


def candidate_ordinals(read_offset, table_base, count=128, entry_width=4):
    first = first_ordinal_for_read(read_offset, table_base, entry_width)
    if count <= 0:
        raise ValueError("candidate count must be positive")
    return range(first, first + count)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def get_read_pair(reads, pair):
    first_number, second_number = pair
    if len(reads) < max(pair):
        raise ValueError("Saved capture is missing requested read events")
    return reads[first_number - 1], reads[second_number - 1]


def frame_row(db, offsets, classes, ordinal, table_base, content_base,
              content_end, known_prefixes, prefix_ids):
    if ordinal < 0 or ordinal + 1 >= len(offsets):
        raise ValueError(f"Ordinal outside the boundary table: {ordinal}")
    table_entry_offset = table_base + ordinal * 4
    relative = struct.unpack_from(">I", db, table_entry_offset)[0]
    next_relative = struct.unpack_from(">I", db, table_entry_offset + 4)[0]
    frame_offset = content_base + relative
    frame_end = content_base + next_relative
    if not content_base <= frame_offset < frame_end <= content_end:
        raise ValueError(f"Invalid frame boundaries at ordinal {ordinal}")
    span = frame_end - frame_offset
    size = struct.unpack_from(">I", db, frame_offset)[0]
    if (size or 4) != span:
        raise ValueError(f"Frame size field mismatch at ordinal {ordinal}")

    marker = struct.unpack_from(">h", db, frame_offset + 4)[0] if size else None
    is_supplemental = bool(size and marker is not None and marker < 0)
    header_bytes = 10 if is_supplemental else 6 if size else 4
    if is_supplemental and size < 10:
        raise ValueError(f"Supplemental frame is too short at ordinal {ordinal}")
    reference = struct.unpack_from(">I", db, frame_offset + 6)[0] if is_supplemental else None
    payload_start = frame_offset + header_bytes if size else frame_offset + 4
    payload_length = frame_end - payload_start
    prefix = bytes(db[payload_start:min(payload_start + 6, frame_end)]) if size else b""
    prefix_hex = prefix.hex()
    prefix_classification = (
        f"shared-prefix group {prefix_ids[prefix_hex]}" if prefix_hex in known_prefixes
        else "short payload prefix" if len(prefix) < 6
        else "not in established 16-prefix set"
    )
    return {
        "ordinal": ordinal,
        "table_entry_address": table_entry_offset,
        "raw_entry_u32be": bytes(db[table_entry_offset:table_entry_offset + 4]).hex(),
        "relative_content_offset_u32be": relative,
        "frame_offset": frame_offset,
        "frame_end_exclusive": frame_end,
        "frame_length": span,
        "stored_length_u32be": size,
        "marker_i16be": marker,
        "frame_class": FRAME_LABELS[classes[ordinal]],
        "header_classification": (
            "zero-word boundary" if not size else
            "10-byte reference-bearing supplemental header" if is_supplemental else
            "6-byte nonnegative primary header"
        ),
        "header_bytes": header_bytes,
        "payload_start": payload_start,
        "payload_length": payload_length,
        "payload_prefix_6_hex": prefix_hex,
        "payload_prefix_classification": prefix_classification,
        "supplemental_reference_ordinal": reference,
        "aligned_read_start_512": round_down(frame_offset),
        "frame_displacement_from_aligned_start": frame_offset - round_down(frame_offset),
    }


def read_pair_candidates(db, offsets, classes, table_base, content_base,
                         content_end, known_prefixes, prefix_ids, read_entry,
                         content_read):
    first = first_ordinal_for_read(read_entry["offset"], table_base)
    candidates = []
    direct_matches = []
    zero_word_alignment_candidates = []
    resolved_supplemental_matches = []
    for ordinal in candidate_ordinals(read_entry["offset"], table_base):
        row = frame_row(db, offsets, classes, ordinal, table_base, content_base,
                        content_end, known_prefixes, prefix_ids)
        row["candidate_sector_offset"] = read_entry["offset"]
        row["candidate_sector_entry_start"] = first
        row["candidate_sector_entry_end_exclusive"] = first + 128
        aligned_start_matches = row["aligned_read_start_512"] == content_read["offset"]
        row["aligned_start_matches_content_read"] = aligned_start_matches
        row["matches_content_read_start_directly"] = (
            row["frame_class"] != "zero word" and aligned_start_matches
        )
        row["fully_contained_in_content_read"] = (
            content_read["offset"] <= row["frame_offset"]
            and row["frame_end_exclusive"] <= content_read["end_exclusive"]
        )
        candidates.append(row)
        if row["matches_content_read_start_directly"]:
            direct_matches.append(row.copy())
        elif row["frame_class"] == "zero word" and aligned_start_matches:
            zero_word_alignment_candidates.append(row.copy())
        target = row["supplemental_reference_ordinal"]
        if target is not None:
            target_row = frame_row(db, offsets, classes, target, table_base,
                                   content_base, content_end, known_prefixes,
                                   prefix_ids)
            if target_row["aligned_read_start_512"] == content_read["offset"]:
                resolved_supplemental_matches.append({
                    "supplemental_candidate": row.copy(),
                    "resolved_primary_target": target_row,
                    "matches_content_read_start_after_reference_resolution": True,
                    "target_fully_contained_in_content_read": (
                        content_read["offset"] <= target_row["frame_offset"]
                        and target_row["frame_end_exclusive"] <= content_read["end_exclusive"]
                    ),
                })
    return {
        "candidate_ordinal_range": [first, first + 127],
        "candidate_count": len(candidates),
        "valid_nonzero_frame_candidates": sum(
            candidate["frame_class"] != "zero word" for candidate in candidates
        ),
        "zero_word_candidates": sum(
            candidate["frame_class"] == "zero word" for candidate in candidates
        ),
        "candidates": candidates,
        "direct_matches": direct_matches,
        "zero_word_alignment_candidates": zero_word_alignment_candidates,
        "supplemental_reference_matches": resolved_supplemental_matches,
    }


def main():
    actual_hashes = {
        "ZING2008.DAT": sha256(DAT_PATH),
        "zan.exe": sha256(ORIGINAL_EXE),
        "zan-analysis.exe": sha256(ANALYSIS_PATH),
    }
    if actual_hashes != EXPECTED_HASHES:
        raise ValueError(f"Original or analysis-copy hash mismatch: {actual_hashes}")

    captures = json.loads(CAPTURES_PATH.read_text(encoding="utf-8"))["captures"]
    frame_report = json.loads(FRAME_REPORT_PATH.read_text(encoding="utf-8"))
    cross_index = json.loads(CROSS_INDEX_PATH.read_text(encoding="utf-8"))
    known_prefixes = set()
    for summary in frame_report["frame_classes"].values():
        known_prefixes.update(prefix for prefix, _ in summary["common_prefixes"])
    prefix_ids = {prefix: i for i, prefix in enumerate(sorted(known_prefixes))}
    if len(known_prefixes) != 16:
        raise ValueError(f"Expected established 16 common prefixes, found {len(known_prefixes)}")

    actual_captures = {
        article: captures[name]["reads"] for article, name in CAPTURE_NAMES.items()
    }
    with DAT_PATH.open("rb") as source, mmap.mmap(
        source.fileno(), 0, access=mmap.ACCESS_READ
    ) as db:
        table_base, table_end = read_interval(db, INDEX_SLOT)
        content_base, content_end = read_interval(db, CONTENT_SLOT)
        entry_count, remainder = divmod(table_end - table_base, 4)
        if remainder or entry_count != 1_421_240:
            raise ValueError("Content index extent does not match verified structure")
        offsets = [content_base + value
                   for (value,) in struct.iter_unpack(">I", db[table_base:table_end])]
        if len(offsets) != entry_count:
            raise ValueError("Failed to load the full content boundary table")
        classes = bytearray(len(offsets))
        incoming = Counter()
        for ordinal, frame_offset in enumerate(offsets):
            size, marker = struct.unpack_from(">Ih", db, frame_offset)
            if size and marker < 0:
                target = struct.unpack_from(">I", db, frame_offset + 6)[0]
                if target >= ordinal:
                    raise ValueError(f"Non-backward supplemental reference at {ordinal}")
                incoming[target] += 1
                classes[ordinal] = 2
            elif size:
                classes[ordinal] = 1
        for target in incoming:
            if classes[target] != 1:
                raise ValueError(f"Supplemental target is not primary: {target}")
            classes[target] = 3

        candidate_sets = {}
        pair_results = {}
        known_overlaps = {}
        for article, reads in actual_captures.items():
            candidate_sets[article] = {}
            pair_results[article] = {}
            known_overlaps[article] = {}
            for label, numbers in READ_PAIR_NUMBERS.items():
                read_index, content_index = get_read_pair(reads, numbers)
                result = read_pair_candidates(
                    db, offsets, classes, table_base, content_base, content_end,
                    known_prefixes, prefix_ids, read_index, content_index
                )
                known = KNOWN_ARTICLE_ORDINALS[article]
                result["known_article_ordinals_in_candidate_sector"] = [
                    ordinal for ordinal in known
                    if result["candidate_ordinal_range"][0] <= ordinal
                    <= result["candidate_ordinal_range"][1]
                ]
                result["known_article_ordinals_that_match_content_read"] = [
                    ordinal for ordinal in known
                    if any(row["ordinal"] == ordinal for row in result["direct_matches"])
                ]
                result["read_index"] = {
                    "read_number": numbers[0],
                    "offset": read_index["offset"],
                    "length": read_index["length"],
                    "end_exclusive": read_index["end_exclusive"],
                }
                result["content_read"] = {
                    "read_number": numbers[1],
                    "offset": content_index["offset"],
                    "length": content_index["length"],
                    "end_exclusive": content_index["end_exclusive"],
                }
                pair_results[article][label] = result
                candidate_sets[article][label] = {
                    row["ordinal"] for row in result["candidates"]
                }
                known_overlaps[article][label] = result[
                    "known_article_ordinals_in_candidate_sector"
                ]
                if label == "paired_reads_2_3":
                    primary_read = reads[4]
                    resolutions = []
                    for match in result["direct_matches"]:
                        target_ordinal = match["supplemental_reference_ordinal"]
                        if target_ordinal is None:
                            continue
                        target = frame_row(
                            db, offsets, classes, target_ordinal, table_base,
                            content_base, content_end, known_prefixes, prefix_ids
                        )
                        target["aligned_read_start_matches_read3"] = (
                            target["aligned_read_start_512"] == content_index["offset"]
                        )
                        target["contained_in_read5"] = (
                            primary_read["offset"] <= target["frame_offset"]
                            and target["frame_end_exclusive"] <= primary_read["end_exclusive"]
                        )
                        target["read5_start"] = primary_read["offset"]
                        target["read5_end_exclusive"] = primary_read["end_exclusive"]
                        target["matches_known_article_ordinal"] = (
                            target_ordinal in KNOWN_ARTICLE_ORDINALS[article]
                        )
                        resolutions.append({
                            "supplemental_frame_ordinal": match["ordinal"],
                            "supplemental_frame_offset": match["frame_offset"],
                            "resolved_reference_ordinal": target_ordinal,
                            "resolved_primary_frame": target,
                        })
                    result["supplemental_target_resolutions"] = resolutions

        candidate_ordinals_all = set().union(*(
            candidate_sets[article]["paired_reads_2_3"] for article in candidate_sets
        ))
        dense_start, dense_end = read_interval(db, 0x50)
        dense_records_by_target = defaultdict(list)
        dense_counts = Counter()
        for record_ordinal, source_offset, body, pad, target in records(
            db, dense_start, dense_end
        ):
            if target in candidate_ordinals_all:
                dense_counts[target] += 1
                dense_records_by_target[target].append({
                    "slot7_record_ordinal": record_ordinal,
                    "source_offset": source_offset,
                    "body_hex": body.hex(),
                    "trailer_u32be": target,
                    "pad_hex": pad.hex(),
                })

        _, lexical_hits = lexical_comparison(
            db, dense_counts, candidate_ordinals_all, offsets
        )
        candidate_relationships = {}
        for article in candidate_sets:
            label = "paired_reads_2_3"
            for ordinal in sorted(candidate_sets[article][label]):
                matches = lexical_hits.get(ordinal, [])
                if not matches and not dense_records_by_target.get(ordinal):
                    continue
                candidate_relationships[f"{article}:{ordinal}"] = {
                    "ordinal": ordinal,
                    "article_read2_candidate_set": article,
                    "slot7_reference_count": dense_counts[ordinal],
                    "slot7_references": dense_records_by_target.get(ordinal, []),
                    "positive_lexical_posting_count": len(matches),
                    "positive_lexical_bucket_counts": dict(sorted(Counter(
                        item["bucket"] for item in matches
                    ).items())),
                    "positive_lexical_postings": matches,
                }

    # Cross-test each read-2 range against all three observed 2 KiB content reads.
    cross_tests = {}
    read3_offsets = {
        article: actual_captures[article][2]["offset"] for article in actual_captures
    }
    for source_article, source_sets in candidate_sets.items():
        source = source_sets["paired_reads_2_3"]
        cross_tests[source_article] = {}
        for target_article, read3_offset in read3_offsets.items():
            direct = []
            resolved = []
            for ordinal in sorted(source):
                result = pair_results[source_article]["paired_reads_2_3"]
                candidate = next(row for row in result["candidates"]
                                 if row["ordinal"] == ordinal)
                if (candidate["frame_class"] != "zero word"
                        and candidate["aligned_read_start_512"] == read3_offset):
                    direct.append(ordinal)
                reference = candidate["supplemental_reference_ordinal"]
                if reference is not None and round_down(offsets[reference]) == read3_offset:
                    resolved.append({"supplemental_ordinal": ordinal,
                                     "target_ordinal": reference})
            cross_tests[source_article][target_article] = {
                "target_read3_offset": read3_offset,
                "direct_match_ordinals": direct,
                "direct_match_count": len(direct),
                "supplemental_reference_matches": resolved,
                "supplemental_reference_match_count": len(resolved),
            }

    result = {
        "step": 37,
        "part": "A",
        "decision": None,
        "source": "Read-only DAT bytes, existing Step 27 PML analysis and existing Steps 19-20 structural reports",
        "sha256": actual_hashes,
        "content_index": {
            "base": table_base,
            "end_exclusive": table_end,
            "entry_width": 4,
            "entry_count": entry_count,
            "byte_order": "big-endian unsigned 32-bit",
            "ordinal_convention": "zero-based",
            "content_base": content_base,
            "alignment_bytes": 512,
            "candidate_entries_per_sector": 128,
        },
        "read_pairs": pair_results,
        "cross_tests": cross_tests,
        "known_article_positive_controls": known_overlaps,
        "candidate_relationships": candidate_relationships,
        "interpretation": {
            "direct_match_rule": "nonzero candidate frame offset rounded down to 512 equals recorded second read-pair content read start",
            "zero_word_rule": "zero words are structural 4-byte boundaries, not frames, so their aligned coincidences are listed separately",
            "supplemental_rule": "candidate supplemental frame's earlier primary reference, rounded down to 512, equals the recorded content read start",
            "payload_interpretation": "none; no decompression or speculative decoding performed",
            "known_frame_classes": FRAME_LABELS,
        },
    }

    read2_matches = sum(
        len(result["direct_matches"]) for rows in pair_results.values()
        for name, result in rows.items() if name == "paired_reads_2_3"
    )
    all_pairs_direct = all(
        len(pair_results[article]["paired_reads_2_3"]["direct_matches"]) > 0
        for article in actual_captures
    )
    result["decision"] = "A1" if all_pairs_direct else "A3" if not read2_matches else "A2"
    OUTPUT_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "decision": result["decision"],
        "direct_matches": {
            article: len(pair_results[article]["paired_reads_2_3"]["direct_matches"])
            for article in actual_captures
        },
        "supplemental_matches": {
            article: len(pair_results[article]["paired_reads_2_3"]["supplemental_reference_matches"])
            for article in actual_captures
        },
        "cross_test_direct_match_counts": {
            source: {target: row["direct_match_count"] for target, row in targets.items()}
            for source, targets in cross_tests.items()
        },
        "output": str(OUTPUT_PATH),
    }, indent=2))


if __name__ == "__main__":
    main()
