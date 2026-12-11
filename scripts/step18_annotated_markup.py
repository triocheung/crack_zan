"""Compare verified annotated spans and inspect the unprotected DAT font tail."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from parse_rendering import load_rendering, parse, remove_observed_annotations
from step09a_inspect_regions import ROOT

FONT_START = 0x25406604
FONT_TABLE = struct.Struct(">4sIII")
FONT_TAGS = {b"head", b"cmap", b"name", b"maxp", b"glyf", b"loca"}
ANCHOR = re.compile(r"([A-Z])_(\d+)_([A-Z][0-9A-F]+)")


def verify_span(raw, metadata):
    computed = parse(raw)
    if (computed["sha256"], computed["byte_length"]) != (metadata["sha256"], metadata["byte_length"]):
        raise ValueError("Annotated source checksum or length mismatch")
    return computed


def describe_annotations(name, parsed):
    selected = {"#z", "#wi", "lt", "lh"}
    print(name, "all command counts:", parsed["command_counts"])
    print(name, "annotation arguments:", sorted(Counter(
        (row["name"], tuple(row["arguments"])) for row in parsed["commands"]
        if row["name"] in selected
    ).items()))
    return {(row["name"], arg) for row in parsed["commands"] if row["name"] in selected
            for arg in row["arguments"] if arg}


def font_inventory(path):
    with path.open("rb") as source:
        source.seek(FONT_START)
        tail = source.read(1024 * 1024)
    for match in re.finditer(rb"\x00\x01\x00\x00\x00[\x06-\x28]", tail):
        base = match.start()
        count = tail[base + 5]
        directory_end = 12 + count * FONT_TABLE.size
        if base + directory_end > len(tail):
            continue
        tables = dict(
            (tag, (offset, size))
            for tag, _, offset, size in FONT_TABLE.iter_unpack(tail[base + 12:base + directory_end])
            if offset >= directory_end and base + offset + size <= len(tail)
        )
        if not FONT_TAGS <= tables.keys() or len(tables) != count:
            continue
        offset, size = tables[b"name"]
        name = tail[base + offset:base + offset + size]
        _, names, strings = struct.unpack_from(">HHH", name)
        labels = set()
        for platform, _, _, kind, length, offset in struct.iter_unpack(">6H", name[6:6 + 12 * names]):
            if kind in (1, 4, 6) and platform in (0, 3):
                labels.add(name[strings + offset:strings + offset + length].decode("utf-16-be", "replace"))
        maxp, _ = tables[b"maxp"]
        glyphs = struct.unpack_from(">H", tail, base + maxp + 4)[0]
        yield FONT_START + base, sorted(labels), glyphs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    args = parser.parse_args()
    exports = ROOT / "exports"
    zamp, zamp_meta = load_rendering(exports / "zampillare_runtime_rendering.json")
    upstream, = zamp_meta["annotated_runtime_spans"]
    raw = upstream["markup"].encode("cp1252", errors="surrogateescape")
    zamp_parsed = verify_span(raw, upstream)
    if remove_observed_annotations(raw, upstream["comparison_start"]) != zamp:
        raise ValueError("Zampillare annotation removal differs from the rendering")
    (exports / "zampillare_annotated_parsed.json").write_text(
        json.dumps({**zamp_parsed, "headword": "zampillare",
                    "comparison_start": upstream["comparison_start"]},
                   ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    casa = json.loads((exports / "casa_runtime_rendering.json").read_text(encoding="utf-8"))
    pairs = {item["annotated"]: item for item in casa["fragments"] if item["field"] == "etymology"}
    casa_spans = {}
    for annotated, item in pairs.items():
        raw = item["markup"].encode("cp1252", errors="surrogateescape")
        casa_spans[annotated] = (raw, verify_span(raw, item))
    if remove_observed_annotations(casa_spans[True][0]) != casa_spans[False][0]:
        raise ValueError("Casa etymology annotation removal differs from the rendering")
    libro, _ = load_rendering(exports / "libro_runtime_rendering.json")
    libro_parsed = parse(libro)
    zamp_args = describe_annotations("zampillare annotated", zamp_parsed)
    casa_args = describe_annotations("casa annotated etymology", casa_spans[True][1])
    describe_annotations("libro rendering", libro_parsed)
    print("Shared observed annotation arguments:", sorted(zamp_args & casa_args))
    print("Exact removal verified for zampillare rendering and casa etymology.")
    print("Embedded fonts (file offset, names, glyph count):", list(font_inventory(args.source)))
    for name, sample, ordinal in (("libro", libro_parsed, 50662), ("zampillare", zamp_parsed, 101992)):
        anchors = sorted({arg for row in sample["commands"] for arg in row["arguments"]
                          if ANCHOR.fullmatch(arg)})
        match = ANCHOR.fullmatch(anchors[0])
        print(name, "anchors:", anchors, "ordinal minus decimal identifier:", ordinal - int(match[2]))
    print("casa anchor C_2353_A02010000, ordinal minus decimal identifier:", 15690 - 2353)


if __name__ == "__main__":
    main()
