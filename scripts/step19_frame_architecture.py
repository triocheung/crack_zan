"""Classify indexed content without interpreting or decoding payload bytes."""

import argparse
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step17_frame_context import SAMPLE_ORDINALS


def distribution(histogram):
    total = sum(histogram.values())
    ranks = [1, (total + 9) // 10, (total + 1) // 2, (9 * total + 9) // 10, total]
    values = []
    seen = 0
    for size, count in sorted(histogram.items()):
        seen += count
        values.extend([size] * sum(seen - count < rank <= seen for rank in ranks))
    return dict(zip(("min", "p10", "median", "p90", "max"), values))


def classify(db, posting_samples):
    base, end = read_interval(db, CONTENT_SLOT)
    first, stop = read_interval(db, INDEX_SLOT)
    offsets = [base + value for (value,) in struct.iter_unpack(">I", db[first:stop])]
    headers = []
    incoming = Counter()
    for ordinal, start in enumerate(offsets):
        limit = offsets[ordinal + 1] if ordinal + 1 < len(offsets) else end
        size = struct.unpack_from(">I", db, start)[0]
        if (size or 4) != limit - start or size and size < 6:
            raise ValueError(f"Frame size mismatch at ordinal {ordinal}")
        marker = struct.unpack_from(">h", db, start + 4)[0] if size else None
        target = None
        if marker is not None and marker < 0:
            if size < 10:
                raise ValueError(f"Truncated supplemental frame {ordinal}")
            target = struct.unpack_from(">I", db, start + 6)[0]
            if target >= ordinal or not headers[target][0] or headers[target][1] < 0:
                raise ValueError(f"Invalid earlier primary reference from {ordinal}")
            incoming[target] += 1
        headers.append((size, marker, target))
    largest_target = max(incoming)
    categories = defaultdict(Counter)
    markers = defaultdict(Counter)
    prefixes = defaultdict(Counter)
    subdivisions = defaultdict(Counter)
    for ordinal, (size, marker, target) in enumerate(headers):
        if not size:
            subdivisions[ordinal // 100000]["zero"] += 1
            continue
        category = ("supplemental" if target is not None else
                    "referenced primary" if ordinal in incoming else
                    "unreferenced within linked range" if ordinal <= largest_target else
                    "nonnegative beyond linked range")
        overhead = 10 if target is not None else 6
        categories[category][size - overhead] += 1
        markers[category][marker] += 1
        subdivisions[ordinal // 100000][category] += 1
        if size - overhead >= 6:
            start = offsets[ordinal] + overhead
            prefixes[category][db[start:start + 6]] += 1
    roles_by_ordinal = defaultdict(set)
    for row in posting_samples:
        for hit in row["postings"] or ():
            if row["bucket"] in (65, 74, 76, 79, 83):
                roles_by_ordinal[hit["content_ordinal"]].add((row["query"], row["bucket"]))
    samples = {}
    for word, ordinals in SAMPLE_ORDINALS.items():
        samples[word] = [
            {"ordinal": ordinal, "offset": offsets[ordinal],
             "size": headers[ordinal][0], "marker": headers[ordinal][1],
             "supplemental_references": incoming[ordinal],
             "observed_query_buckets": sorted(roles_by_ordinal[ordinal])}
            for ordinal in ordinals
        ]
    return {
        "indexed_boundaries": len(offsets),
        "largest_supplemental_target": largest_target,
        "frame_classes": {
            key: {"count": sum(counts.values()), "payload_bytes": sum(size * count for size, count in counts.items()),
                  "payload_size": distribution(counts), "marker_range": [min(markers[key]), max(markers[key])],
                  "common_markers": markers[key].most_common(12),
                  "prefix_distinct": len(prefixes[key]),
                  "common_prefixes": [[prefix.hex(), count] for prefix, count in prefixes[key].most_common(16)]}
            for key, counts in categories.items()
        },
        "ranges_of_100000_ordinals": dict(subdivisions),
        "supplemental_fanout": distribution(Counter(incoming.values())),
        "samples": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output", type=Path, default=ROOT / "results/step19_frames.json")
    args = parser.parse_args()
    postings = json.loads((ROOT / "exports/lexical_posting_samples.json").read_text(encoding="utf-8"))
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        report = classify(db, postings)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for key, summary in report["frame_classes"].items():
        print(key, summary["count"], "payload size", summary["payload_size"],
              "marker range", summary["marker_range"], "six-byte prefixes", summary["prefix_distinct"])
    print("Largest supplemental target ordinal:", report["largest_supplemental_target"])
    print("Supplemental reference fanout:", report["supplemental_fanout"])
    print("Ranges of 100,000 ordinals:", report["ranges_of_100000_ordinals"])
    for key, samples in report["samples"].items():
        print(key, samples)


if __name__ == "__main__":
    main()
