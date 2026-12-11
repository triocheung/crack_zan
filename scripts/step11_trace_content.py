"""Trace supplemental frames to earlier content frames and save sample metadata."""

import argparse
import json
import mmap
import struct
from bisect import bisect_left
from collections import Counter
from pathlib import Path

from step09a_inspect_regions import REGIONS, ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval

FRAME_HEADER = struct.Struct(">Ih")
REFERENCE = struct.Struct(">I")
CASES = {
    "casa": (15688, 15689, 15690, 15691, 103152, 103153),
    "libro": (50662,),
}


def trace(db):
    index_start, index_end = read_interval(db, INDEX_SLOT)
    base, limit = read_interval(db, CONTENT_SLOT)
    offsets = [base + value for (value,) in struct.iter_unpack(">I", db[index_start:index_end])]
    ids = {record_id for selections in CASES.values() for record_id in selections}
    parents = {}
    links = {record_id: [] for record_id in ids}
    reference_counts = Counter()
    prefix_counts = Counter()
    first_positive_prefixes = Counter()
    for ordinal, offset in enumerate(offsets):
        if offset + 4 > limit:
            raise ValueError(f"Truncated frame length at {offset:#x}")
        length = REFERENCE.unpack_from(db, offset)[0]
        end = offsets[ordinal + 1] if ordinal + 1 < len(offsets) else limit
        if (length or 4) != end - offset:
            raise ValueError(f"Frame/index length disagreement at {offset:#x}")
        if not length:
            continue
        if length < FRAME_HEADER.size:
            raise ValueError(f"Truncated frame header at {offset:#x}")
        _, marker = FRAME_HEADER.unpack_from(db, offset)
        payload_offset = offset + FRAME_HEADER.size
        frame = {
            "record_id": ordinal,
            "source_offset": offset,
            "frame_size": length,
            "header_marker": marker,
        }
        if marker < 0:
            if length < FRAME_HEADER.size + REFERENCE.size:
                raise ValueError(f"Truncated parent reference at {offset:#x}")
            target = REFERENCE.unpack_from(db, payload_offset)[0]
            payload_offset += REFERENCE.size
            if target >= ordinal:
                raise ValueError(f"Invalid backward reference {target} at {offset:#x}")
            target_size, target_marker = FRAME_HEADER.unpack_from(db, offsets[target])
            if target_size < FRAME_HEADER.size or target_marker < 0:
                raise ValueError(f"Reference to an incompatible frame at {offset:#x}")
            reference_counts[target] += 1
            if target in ids:
                frame["referenced_record_id"] = target
                frame["payload_offset"] = payload_offset
                links[target].append(frame)
        elif ordinal in ids:
            frame["payload_offset"] = payload_offset
            parents[ordinal] = frame
        if payload_offset + 6 <= end:
            prefix = db[payload_offset:payload_offset + 6].hex()
            prefix_counts[prefix] += 1
            if ordinal < 106305 and marker >= 0:
                first_positive_prefixes[prefix] += 1
    print("Verified backward references:", sum(reference_counts.values()))
    print("Distinct destinations and range:", len(reference_counts), min(reference_counts), max(reference_counts))
    print("Six-byte payload prefix distribution, first 106305 ordinals:", first_positive_prefixes)
    print("Top six-byte payload prefixes, all frames:", prefix_counts.most_common(16))
    samples = []
    for lookup, selections in CASES.items():
        lower = REGIONS[f"{lookup}_2KB_A"]
        upper = REGIONS[f"{lookup}_2KB_B"] + 2048
        print(lookup, "first frame boundary in 32 KiB read",
              offsets[bisect_left(offsets, REGIONS[f"{lookup}_32KB"])])
        for record_id in selections:
            nearby = [frame for frame in links[record_id] if lower <= frame["source_offset"] < upper]
            print(lookup, record_id, parents[record_id]["source_offset"], "links in observed 2 KiB reads:",
                  [frame["source_offset"] for frame in nearby])
            samples.append({
                "lookup_context": lookup,
                "content_frame": parents[record_id],
                "supplemental_frames_in_observed_reads": nearby,
            })
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output", type=Path, default=ROOT / "exports" / "content_frame_samples.json")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        samples = trace(db)
    args.output.write_text(json.dumps(samples, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
