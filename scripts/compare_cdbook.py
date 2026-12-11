"""Compare read-only structural probes on authorised cdBook database files."""

import argparse
import json
import mmap
import os
import struct
import subprocess
from collections import Counter
from pathlib import Path

from step09b_analyse_indexes import DIRECTORY, walk_frames
from step10_extract_lexical_data import LEXICAL_HEADER, read_keys
from step19_section_map import BANK_SIZE, HEADER
from step20_second_index import records
from step23_pe_inventory import inventory
from zing_dat import sections


def generated_probe(db, section):
    start, end = section["start"], section["end"]
    if (end - start) % 2 or end - start < 128:
        return {"status": "inapplicable size"}
    size = min(4096, (end - start) // 2)
    positions = sorted({0, ((end - start) // 2 - size) // 2, (end - start) // 2 - size})
    windows = []
    for position in positions:
        offset = start + 2 * position
        words = struct.unpack_from(f">{size}H", db, offset)
        mismatches = sum(((words[i - 1] or 43) + (words[i - 18] or 43)) % 32768 != words[i]
                         for i in range(18, size))
        windows.append({"offset": offset, "predictions": size - 18, "mismatches": mismatches,
                        "out_of_range_words": sum(word >= 32768 for word in words)})
    match = all(not row["mismatches"] and not row["out_of_range_words"] for row in windows)
    return {"status": "sampled match" if match else "sampled mismatch", "windows": windows,
            "tested_rule": {"lags": [1, 18], "modulus": 32768, "zero_operand": 43},
            "seed_candidate": list(struct.unpack_from(">18H", db, start)) if match else None}


def frame_probe(db, content, boundaries):
    start, end = content["start"], content["end"]
    lo, hi = boundaries["start"], boundaries["end"]
    if (hi - lo) % 4:
        raise ValueError("Candidate boundary table is not word-aligned")
    offsets = iter(struct.iter_unpack(">I", db[lo:hi]))
    count = 0
    classes = Counter()
    samples = []
    supplemental = []
    for offset, length in walk_frames(db, start, end):
        if next(offsets, None) != (offset - start,):
            raise ValueError(f"Boundary mismatch at {offset}")
        if length and length < 6:
            raise ValueError(f"Truncated frame at {offset}")
        marker = struct.unpack_from(">h", db, offset + 4)[0] if length else None
        kind = "zero word" if marker is None else "supplemental" if marker < 0 else "nonnegative"
        if kind == "supplemental":
            if length < 10:
                raise ValueError(f"Truncated supplemental frame at {offset}")
            supplemental.append(struct.unpack_from(">I", db, offset + 6)[0])
        classes[kind] += 1
        if count < 5:
            samples.append({"ordinal": count, "offset": offset, "length_field": length, "marker": marker})
        count += 1
    if not count or next(offsets, None) is not None:
        raise ValueError("Frame and boundary table counts differ")
    return {"count": count, "header_classes": dict(classes), "sample": samples,
            "out_of_range_supplemental_ordinals": sum(value >= count for value in supplemental)}


def index_probe(db, sparse, dense, frame_count):
    anchors = {trailer for _, _, _, _, trailer in records(db, sparse["start"], sparse["end"])}
    hits = set()
    sizes = Counter()
    count = out_of_range = 0
    for _, offset, body, _, trailer in records(db, dense["start"], dense["end"]):
        relative = offset - dense["start"]
        if relative in anchors:
            hits.add(relative)
        sizes[len(body)] += 1
        count += 1
        out_of_range += frame_count is not None and trailer >= frame_count
    return {"sparse_count": sum(1 for _ in records(db, sparse["start"], sparse["end"])),
            "unique_sparse_trailers": len(anchors), "sparse_trailers_at_dense_starts": len(hits),
            "dense_count": count, "dense_body_size_counts": dict(sizes),
            "dense_trailers_checked_against_frame_count": frame_count,
            "dense_trailers_outside_frame_range": out_of_range if frame_count is not None else None}


def lexical_probe(db, collection):
    start, end = collection["start"], collection["end"]
    if end - start < LEXICAL_HEADER.size + 1024:
        raise ValueError("Lexical directory truncated")
    header = LEXICAL_HEADER.unpack_from(db, start)
    offsets = struct.iter_unpack(">I", db[start + LEXICAL_HEADER.size:start + LEXICAL_HEADER.size + 1024])
    keys = {bucket: len(read_keys(db, start, end, offset))
            for bucket, (offset,) in enumerate(offsets) if offset}
    return {"header_words_u32be": header, "sparse_key_counts_by_bucket": keys,
            "sparse_key_count": sum(keys.values())}


def probe(function, *args):
    if any(arg is None for arg in args[1:]):
        return {"status": "candidate slots absent"}
    try:
        return {"status": "structurally traversed", **function(*args)}
    except (ValueError, struct.error) as error:
        return {"status": "profile mismatch", "reason": str(error)}


def application(path):
    if path is None:
        return None
    report = inventory(path.read_bytes())
    if os.name == "nt":
        env = dict(os.environ, CDBOOK_COMPARISON_EXE=str(path.resolve()))
        command = ("[System.Diagnostics.FileVersionInfo]::GetVersionInfo($env:CDBOOK_COMPARISON_EXE) | "
                   "Select-Object FileVersion,ProductVersion,ProductName,CompanyName | ConvertTo-Json -Compress")
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                             env=env, capture_output=True, text=True, errors="replace", check=True)
        report["version_info"] = json.loads(out.stdout)
    return report


def inspect(path, exe, generated_slot):
    with path.open("rb") as source:
        size = path.stat().st_size
        if not size:
            return {"source": str(path), "status": "empty file"}
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
            result = {"source": str(path), "file_bytes": len(db), "prefix_hex": db[:HEADER].hex(),
                      "application": application(exe)}
            if len(db) < HEADER + 2 * BANK_SIZE or db[:4] != struct.pack(">I", 2 * BANK_SIZE // DIRECTORY.size):
                return {**result, "status": "two-bank Zingarelli 2008 profile not recognised"}
            try:
                rows = list(sections(db))
            except (ValueError, struct.error) as error:
                return {**result, "status": "descriptor profile mismatch", "reason": str(error)}
            primary = {row["slot"]: row for row in rows if row["bank"] == 0}
            frames = probe(frame_probe, db, primary.get(1), primary.get(10))
            indexes = (probe(index_probe, db, primary[6], primary[7], frames["count"])
                       if 6 in primary and 7 in primary and "count" in frames else
                       {"status": "requires candidate slots 6 and 7 and verified frame count"})
            resource_formats = Counter(row["resource_format"] for row in rows if row["resource_format"])
            return {**result, "status": "descriptor profile traversed", "sections": rows, "frames": frames,
                    "indexes": indexes, "lexical_index": probe(lexical_probe, db, primary.get(2)),
                    "resource_formats": dict(resource_formats),
                    "generated_section": probe(generated_probe, db, primary.get(generated_slot))}


def compare(left, right):
    first = {(row["bank"], row["slot"]): row for row in left.get("sections", [])}
    second = {(row["bank"], row["slot"]): row for row in right.get("sections", [])}
    return [{"bank": bank, "slot": slot, "baseline": first.get((bank, slot)),
             "candidate": second.get((bank, slot))}
            for bank, slot in sorted(first.keys() | second.keys())
            if first.get((bank, slot)) != second.get((bank, slot))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline-exe", type=Path)
    parser.add_argument("--candidate-exe", type=Path)
    parser.add_argument("--candidate-generated-slot", type=int, default=8)
    args = parser.parse_args()
    first = inspect(args.baseline, args.baseline_exe, 8)
    second = (first if args.baseline.resolve() == args.candidate.resolve()
              and args.baseline_exe == args.candidate_exe and args.candidate_generated_slot == 8 else
              inspect(args.candidate, args.candidate_exe, args.candidate_generated_slot))
    print(json.dumps({"baseline": first, "candidate": second, "descriptor_differences": compare(first, second),
                      "scope": "Matching probes are structural observations, not binary compatibility."}, indent=2))


if __name__ == "__main__":
    main()
