"""Check frame classes around zero words and build a sample frame inventory."""

import argparse
import json
import mmap
import struct
from collections import Counter
from pathlib import Path

from parse_rendering import load_rendering, parse
from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval

HEADER = struct.Struct(">Ih")
SAMPLE_ORDINALS = {"libro": (50662, 50663, 50664), "casa": (15690, 15691),
                   "stracciare": (90934,), "zampillare": (101992,)}


def analyse(db, rendering):
    body, _ = read_interval(db, CONTENT_SLOT)
    first, end = read_interval(db, INDEX_SLOT)
    offsets = [body + value for (value,) in struct.iter_unpack(">I", db[first:end])]
    classes = bytearray()
    for offset in offsets:
        size, marker = HEADER.unpack_from(db, offset)
        classes.append(0 if size == 0 else (1 if marker >= 0 else 2))
    names = ("zero", "nonnegative", "negative")
    neighborhoods = Counter(
        (names[classes[index - 1]] if index else "start",
         names[classes[index + 1]] if index + 1 < len(classes) else "end")
        for index, kind in enumerate(classes) if kind == 0
    )
    print("Zero-word predecessor/successor classes:", sorted(neighborhoods.items()))
    signatures = (b"{f|4|11}FLESSIONE", b"L_1649_A02000000", b"Vedi nomenclatura{lh-}{ql}")
    for signature in signatures:
        print("Literal DAT signature", repr(signature), "first offset", db.find(signature))
    samples = {}
    for query, ordinals in SAMPLE_ORDINALS.items():
        frames = []
        for ordinal in ordinals:
            offset = offsets[ordinal]
            size, marker = HEADER.unpack_from(db, offset)
            frames.append({"ordinal": ordinal, "file_offset": offset, "frame_size": size,
                           "marker": marker})
        samples[query] = {"search_term": query, "lemma_field_candidate_frames": frames}
        print(query, frames)
    raw, metadata = load_rendering(rendering)
    parsed = parse(raw)
    bases = {0, *(read_interval(db, slot)[0] for slot in range(0x14, 0x96, 10))}
    for command in parsed["commands"]:
        if command["name"] != "img" or not command["arguments"][0].startswith("@BMP:@"):
            continue
        argument = command["arguments"][0]
        candidate = int(argument[len("@BMP:@"):], 16)
        matches = [base + candidate for base in sorted(bases)
                   if db[base + candidate:base + candidate + 2] == b"BM"]
        print("BMP argument", argument, "BMP signature matches at section-base translations:", matches)
    samples["libro"].update({
        "displayed_headword": metadata["headword"],
        "rendering_reference": rendering.name,
        "rendering_byte_length": len(raw),
        "rendering_sha256": parsed["sha256"],
        "numbered_senses": [row["number"] for row in parsed["numbered_senses"]],
        "validation": "Visually verified against the running application and two matching rendering buffers",
        "frame_to_rendering_cardinality": "unverified",
    })
    second = ROOT / "exports/zampillare_runtime_rendering.json"
    if second.exists():
        raw, metadata = load_rendering(second)
        parsed = parse(raw)
        samples["zampillare"].update({
            "displayed_headword": metadata["displayed_spelling"],
            "rendering_reference": second.name,
            "rendering_byte_length": len(raw),
            "rendering_sha256": parsed["sha256"],
            "lettered_sections": [section["label"] for section in parsed["lettered_sections"]],
            "validation": "Visually verified against the running application and two matching rendering buffers",
            "frame_to_rendering_cardinality": "unverified",
        })
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        samples = analyse(db, ROOT / "exports/libro_runtime_rendering.json")
    (ROOT / "exports/rendering_sample_inventory.json").write_text(
        json.dumps(samples, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
