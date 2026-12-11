"""Export the two second-index sections and compare decoded lexical postings."""

import argparse
import gzip
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step17_frame_context import SAMPLE_ORDINALS
from step19_frame_architecture import distribution
from step12_trace_lexical_postings import LEXICAL_FRAME, POSTING_SLOT, decode_unsigned, load_buckets


def records(db, start, end):
    cursor = start
    ordinal = 0
    while cursor < end:
        if end - cursor < 6:
            raise ValueError(f"Truncated record at {cursor:#x}")
        length = struct.unpack_from("<H", db, cursor)[0]
        body_end = cursor + 2 + length
        trailer_at = body_end + (length & 1)
        limit = trailer_at + 4
        if not length or limit > end:
            raise ValueError(f"Invalid record length at {cursor:#x}")
        pad = db[body_end:trailer_at]
        if pad not in (b"", b"\0"):
            raise ValueError(f"Invalid padding at {body_end:#x}")
        yield ordinal, cursor, db[cursor + 2:body_end], pad, struct.unpack_from(">I", db, trailer_at)[0]
        ordinal += 1
        cursor = limit


def frame_metadata(db):
    base, _ = read_interval(db, CONTENT_SLOT)
    start, stop = read_interval(db, INDEX_SLOT)
    offsets = [base + value for (value,) in struct.iter_unpack(">I", db[start:stop])]
    classes = bytearray(len(offsets))
    targets = set()
    for ordinal, offset in enumerate(offsets):
        length, marker = struct.unpack_from(">Ih", db, offset)
        if length:
            classes[ordinal] = 2 if marker < 0 else 1
            if marker < 0:
                targets.add(struct.unpack_from(">I", db, offset + 6)[0])
    for target in targets:
        if classes[target] != 1:
            raise ValueError(f"Invalid supplemental target {target}")
        classes[target] = 3
    return offsets, classes


LABELS = ("zero word", "other nonnegative frame", "supplemental frame", "referenced primary frame")


def lexical_comparison(db, dense_counts, watched, offsets):
    base, end = read_interval(db, POSTING_SLOT)
    buckets = {}
    matches = defaultdict(list)
    for bucket, (directory, keys) in load_buckets(db).items():
        cursor = keys[0]["referenced_offset"]
        index_targets = set()
        opaque = 0
        while cursor < directory - 1:
            length, _, relative, count = LEXICAL_FRAME.unpack_from(db, cursor)
            following = cursor + length
            if length <= LEXICAL_FRAME.size or following >= directory:
                raise ValueError(f"Invalid lexical envelope at {cursor:#x}")
            if count < 0:
                opaque += 1
            elif count > 0:
                posting = base + relative
                stop = (base + struct.unpack_from(">I", db, following + 2)[0]
                        if following < directory - 1 else end)
                prior = 0
                entries = []
                for _ in range(count):
                    delta, posting = decode_unsigned(db, posting, stop)
                    value, posting = decode_unsigned(db, posting, stop)
                    prior += delta
                    if prior >= len(offsets):
                        raise ValueError(f"Posting target outside the index at {cursor:#x}")
                    index_targets.add(prior)
                    if prior in watched:
                        entries.append((prior, value))
                for target, value in entries:
                    matches[target].append({
                        "bucket": bucket, "lexical_offset": cursor, "position_value": value,
                        "body_hex": db[cursor + LEXICAL_FRAME.size:following].hex(),
                    })
            cursor = following
        overlap = sum(target in dense_counts for target in index_targets)
        buckets[bucket] = {"positive_posting_target_count": len(index_targets),
                           "targets_also_in_slot7": overlap, "opaque_lexical_records": opaque}
        if bucket == ord("J"):
            buckets[bucket]["positive_posting_targets"] = sorted(index_targets)
    return buckets, matches


def export_array(path, rows, exclusive=False):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "xt" if exclusive else "wt", encoding="utf-8", newline="\n") as dest:
        dest.write("[\n")
        separator = ""
        for row in rows:
            dest.write(separator)
            dest.write(json.dumps(row, separators=(",", ":")))
            separator = ",\n"
        dest.write("\n]\n")


def analyse(db, dest, export_only=False):
    dense_base, dense_end = read_interval(db, 0x50)
    sparse_base, sparse_end = read_interval(db, 0x46)
    sparse = list(records(db, sparse_base, sparse_end))
    by_target = {row[4]: row for row in sparse}
    offsets, classes = frame_metadata(db)
    watched = {ordinal for values in SAMPLE_ORDINALS.values() for ordinal in values}
    pairs = {}
    sample_hits = defaultdict(list)
    bodies = set()
    dense_counts = Counter()
    lengths = Counter()
    ascending = descending = repeated = 0
    previous = None
    body_ascending = 0
    previous_body = None

    def dense_export():
        nonlocal ascending, descending, repeated, previous, body_ascending, previous_body
        for ordinal, address, body, pad, target in records(db, dense_base, dense_end):
            if target >= len(offsets) or not classes[target]:
                raise ValueError(f"Invalid dense target at {address:#x}")
            if previous is not None:
                ascending += previous < target
                descending += previous > target
                repeated += previous == target
            previous = target
            if previous_body is not None:
                body_ascending += previous_body < body
            previous_body = body
            bodies.add(body)
            lengths[len(body)] += 1
            dense_counts[target] += 1
            relative = address - dense_base
            row = {"record_ordinal": ordinal, "source_offset": address,
                   "record_length": 6 + len(body) + len(pad), "body_length": len(body),
                   "body_hex": body.hex(), "pad_hex": pad.hex(), "trailer_u32be": target,
                   "content_ordinal": target, "content_offset": offsets[target],
                   "classification": LABELS[classes[target]]}
            if relative in by_target:
                sparse_ordinal, _, sparse_body, _, _ = by_target[relative]
                pairs[sparse_ordinal] = {
                    "dense_ordinal": ordinal, "dense_offset": address, "dense_body_hex": body.hex(),
                    "equal_length": len(sparse_body) == len(body), "equal_body": sparse_body == body,
                    "pairwise_xor_hex": bytes(a ^ b for a, b in zip(sparse_body, body)).hex(),
                    "content_ordinal": target, "content_offset": offsets[target],
                    "referenced_frame_classification": LABELS[classes[target]],
                }
            if target in watched:
                sample_hits[target].append(row)
            yield row

    export_array(dest / "slot7_records.json.gz", dense_export())
    if len(pairs) != len(sparse):
        raise ValueError("Sparse trailer did not resolve to a dense boundary")
    export_array(dest / "slot6_records.json", (
        {"record_ordinal": ordinal, "source_offset": address,
         "record_length": 6 + len(body) + len(pad), "body_length": len(body),
         "body_hex": body.hex(), "pad_hex": pad.hex(), "trailer_u32be": target,
         "classification": "sparse navigation anchor", **pairs[ordinal]}
        for ordinal, address, body, pad, target in sparse
    ))
    dense_anchor_ordinals = [pairs[i]["dense_ordinal"] for i in range(len(pairs))]
    buckets, lexical_hits = ({}, defaultdict(list)) if export_only else lexical_comparison(
        db, dense_counts, watched, offsets)
    anchors = [] if export_only else json.loads(
        (ROOT / "exports/lemma_field_anchors.json").read_text(encoding="utf-8"))
    anchor_rows = [
        {"lemma_key": row["lemma_key"], "lexical_offset": row["lexical_offset"],
         "targets": [{"ordinal": item["content_ordinal"],
                      "slot7_record_count": dense_counts[item["content_ordinal"]]}
                     for item in row["postings"]]}
        for row in anchors
    ]
    all_classes = Counter(LABELS[c] for c in classes)
    distinct_classes = Counter(LABELS[classes[ordinal]] for ordinal in dense_counts)
    row_classes = Counter()
    for ordinal, count in dense_counts.items():
        row_classes[LABELS[classes[ordinal]]] += count
    return {
        "dense_records": sum(dense_counts.values()), "unique_raw_dense_bodies": len(bodies),
        "dense_body_lengths": dict(sorted(lengths.items())),
        "adjacent_ordinal_comparisons": {"increasing": ascending, "decreasing": descending, "equal": repeated},
        "adjacent_raw_body_increases": body_ascending,
        "sparse_anchors": len(pairs), "anchor_body_matches": sum(p["equal_body"] for p in pairs.values()),
        "anchor_length_matches": sum(p["equal_length"] for p in pairs.values()),
        "anchor_steps_in_records": dict(Counter(b - a for a, b in zip(dense_anchor_ordinals, dense_anchor_ordinals[1:]))),
        "first_last_anchor_ordinals": [dense_anchor_ordinals[0], dense_anchor_ordinals[-1]],
        "last_group_records": sum(dense_counts.values()) - dense_anchor_ordinals[-1],
        "distinct_content_targets": len(dense_counts), "content_records_by_target_class": row_classes,
        "distinct_targets_by_class": distinct_classes, "unreferenced_by_class": all_classes - distinct_classes,
        "records_per_referenced_ordinal": distribution(Counter(dense_counts.values())),
        "reference_fanout_histogram": dict(sorted(Counter(dense_counts.values()).items())),
        "lexical_buckets": buckets, "lemma_anchor_comparison": anchor_rows,
        "known_ordinals": {
            ordinal: {"slot7_records": sample_hits[ordinal], "positive_lexical_postings": lexical_hits[ordinal]}
            for ordinal in sorted(watched)
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output-directory", type=Path, default=ROOT / "exports")
    parser.add_argument("--export-only", action="store_true",
                        help="Use only the DAT and skip the existing lexical-anchor comparison")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        report = analyse(db, args.output_directory, args.export_only)
    if args.export_only:
        print("Exported", report["dense_records"], "dense records and", report["sparse_anchors"], "anchors")
        return
    (ROOT / "results/step20_cross_index.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for key, value in report.items():
        if key not in ("lemma_anchor_comparison", "known_ordinals", "dense_body_lengths",
                       "reference_fanout_histogram", "lexical_buckets"):
            print(key, value)
    for ordinal, row in report["known_ordinals"].items():
        print(ordinal, "slot7", len(row["slot7_records"]), "positive lexical postings",
              dict(sorted(Counter(x["bucket"] for x in row["positive_lexical_postings"]).items())))
    print("Bucket A coverage:", report["lexical_buckets"][65])
    print("Bucket J coverage:", report["lexical_buckets"][74])
    samples = report["lemma_anchor_comparison"]
    print("Lemma anchors represented:", sum(any(t["slot7_record_count"] for t in row["targets"])
                                             for row in samples), "/", len(samples))


if __name__ == "__main__":
    main()
