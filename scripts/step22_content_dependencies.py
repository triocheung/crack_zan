"""Measure slot 8 word lanes and inventory evidence-backed article dependencies."""

import argparse
import json
import mmap
import re
import struct
from collections import Counter
from pathlib import Path

from parse_rendering import load_rendering, parse
from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import read_interval
from step17_frame_context import SAMPLE_ORDINALS
from step21_resources import compare_articles, walk_lengths
from zing_dat import frame_rows, sections

CHUNK = 2 * 1024 * 1024
HIGH_BYTES = bytes(range(128, 256))
SLOT8_DESCRIPTOR = 0x5A
SLOT9_DESCRIPTOR = 0x64


def byte_lanes(db, start, end):
    nul4 = 0
    high = [0, 0]
    carry = b""
    for offset in range(start, end, CHUNK):
        block = db[offset:min(offset + CHUNK, end)]
        for lane in (0, 1):
            lane_bytes = block[lane::2]
            high[lane] += len(lane_bytes) - len(lane_bytes.translate(None, HIGH_BYTES))
        merged = carry + block
        nul4 += merged.count(b"\0\0\0\0")
        carry = merged[-3:]
    return {"bytes": end - start, "high_bit_clear_lane_0": high[0] == 0,
            "lane_high_bit_counts": high, "four_byte_zero_group_count": nul4}


def word_sample(db, offset):
    raw = db[offset:offset + 2 * 65536]
    counts = Counter(value for (value,) in struct.iter_unpack(">H", raw))
    return {"offset": offset, "words": len(raw) // 2, "distinct": len(counts),
            "maximum": max(counts), "first_words": list(struct.unpack_from(">8H", raw))}


def known_generator_matches(db, starts):
    """Check public 15-bit generator signatures, without outputting candidate states."""
    models = {
        "MSVCRT": (214013, 2531011),
        "ANSI-style LCG": (1103515245, 12345),
        "Borland-style LCG": (22695477, 1),
        "Numerical Recipes LCG": (1664525, 1013904223),
    }
    result = {}
    for offset in starts:
        values = struct.unpack_from(">32H", db, offset)
        matches = []
        for name, (multiplier, increment) in models.items():
            for low_bits in range(65536):
                state = (values[0] << 16) | low_bits
                for observed in values[1:]:
                    state = (state * multiplier + increment) & 0x7FFFFFFF
                    if state >> 16 != observed:
                        break
                else:
                    matches.append(name)
                    break
        result[offset] = matches
    return result


def slot8_report(db, all_sections, frames):
    start, end = read_interval(db, SLOT8_DESCRIPTOR)
    controls = {
        "early_slot9": byte_lanes(db, 250004824, 250004824 + 131072),
        "indexed_content": byte_lanes(db, 425089977, 425089977 + 131072),
    }
    samples = [start, start + ((end - start) // 4) * 2, end - 131072]
    signatures = [db[offset:offset + 48] for offset in samples]
    outside_hits = []
    for row in all_sections:
        if row["bank"] == 0 and row["slot"] == 8:
            continue
        for sample, signature in zip(samples, signatures):
            hit = db.find(signature, row["start"], row["end"])
            if hit >= 0:
                outside_hits.append({"slot8_sample": sample, "matched_offset": hit,
                                     "bank": row["bank"], "slot": row["slot"]})
    frame_hits = [
        ordinal for ordinal, row in frames.items()
        if db.find(bytes.fromhex(row["unidentified_payload_hex"])[:48], start, end) >= 0
    ]
    return {"start": start, "end": end, "lanes": byte_lanes(db, start, end),
            "controls": controls, "word_samples": [word_sample(db, x) for x in samples],
            "public_generator_signature_matches": known_generator_matches(db, samples),
            "sample_signatures_outside_slot8": outside_hits,
            "sample_content_prefixes_found_in_slot8": frame_hits}


def dependencies(db, frames):
    prior = compare_articles()
    supplemental = json.loads((ROOT / "exports/content_frame_samples.json").read_text(encoding="utf-8"))
    slot9_start, slot9_end = read_interval(db, SLOT9_DESCRIPTOR)
    for word, ordinals in SAMPLE_ORDINALS.items():
        if word not in prior:
            continue
        entry = prior[word]
        entry["frames"] = [frames[ordinal] for ordinal in ordinals]
        entry["observed_supplemental"] = [
            row for sample in supplemental if sample["lookup_context"] == word
            for row in sample["supplemental_frames_in_observed_reads"]
            if row["referenced_record_id"] in ordinals
        ]
        entry["nomenclature_candidate_ordinals"] = {"casa": [15691], "libro": [50663]}.get(word, [])
        path = ROOT / f"exports/{word}_runtime_rendering.json"
        if not path.exists() or word == "casa":
            continue
        raw, _ = load_rendering(path)
        commands = parse(raw)["commands"]
        refs = []
        for row in commands:
            for value in row["arguments"]:
                if re.fullmatch(r"@BMP:@[0-9a-fA-F]+", value):
                    relative = int(value[6:], 16)
                    absolute = slot9_start + relative
                    lengths, _ = walk_lengths(db, absolute, slot9_end, 2)
                    refs.append({"argument": value, "slot9_candidate_offset": absolute,
                                 "bounded_length_envelopes": lengths})
        entry["bitmap_arguments"] = refs
        entry["observed_formatting_commands"] = sorted({row["name"] for row in commands})
    return prior


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        ordinals = {item for values in SAMPLE_ORDINALS.values() for item in values}
        first, end = min(ordinals), max(ordinals) + 1
        frames = {row["ordinal"]: row for row in frame_rows(db, first, end - first, True)
                  if row["ordinal"] in ordinals}
        report = {"slot8": slot8_report(db, list(sections(db)), frames),
                  "article_dependencies": dependencies(db, frames)}
    (ROOT / "results/step22_content_dependencies.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for key, value in report["slot8"].items():
        print(key, value)
    for word, entry in report["article_dependencies"].items():
        print(word, "supplemental samples", len(entry["observed_supplemental"]),
              "bitmap references", entry.get("bitmap_arguments"))


if __name__ == "__main__":
    main()
