"""Export all verified content frames to streamed, independently readable JSON arrays."""
import argparse
from base64 import b64encode
from collections import Counter
from encodings.cp1252 import decoding_table
import json
from pathlib import Path
import re
import unicodedata
import zlib

from article_codec import Articles, COUNT, CONTENT, DAT_SHA256, file_digest, read_at
from parse_rendering import COMMAND, LINK, literal_text

ROOT = Path(__file__).resolve().parents[1]
# Keep byte positions stable, including the five undefined Windows-1252 bytes.
ALPHABET = "".join(chr(i) if ch == "\ufffe" else ch for i, ch in enumerate(decoding_table))
TO_BYTES = str.maketrans({ch: chr(i) for i, ch in enumerate(ALPHABET)})
ZONE = re.compile(r"\{#z\|([0-9]+)\}")
TARGET = re.compile(r"\{lt\|([^{}]*)\}")
HIDDEN = re.compile(r"\{#hk\+\}.*?\{#hk-\}", re.DOTALL)
GRAPHICS = re.compile(r"\{#hg[+-]\}")
HEADING_FONT = re.compile(r"\{f\|0\|[0-9]+\}")
HOMOGRAPH = re.compile(r"\s*\{pf\|40\|1\}([0-9]+)\{pf\|41\|1\}$")
FIELDS = {
    "0": "general_content",
    "1": "lemma",
    "2": "grammar",
    "3": "language",
    "4": "etymology",
    "5": "usage",
    "6": "definitions",
    "7": "examples_and_quotations",
    "8": "authors",
    "9": "proverbs",
    "10": "nomenclature",
    "11": "phrases",
    "12": "forms",
    "13": "anagrams",
    "14": "anagram_index",
    "15": "dating",
    "17": "graphic_lemma_variant",
    "19": "historical_lemma",
    "20": "sfumature",
}
CONTROL_NAMES = {
    0x12: "frame_start_control",
    0x13: "frame_continuation_control",
    0x15: "layout_control_15",
    0x19: "layout_control_19",
    0x1A: "layout_control_1A",
    0x1B: "layout_control_1B",
    0x1D: "text_layout_control",
    0xAA: "alternate_text_separator",
    0x8D: "high_control_8D",
    0xFE: "field_or_link_separator",
}
COMMAND_MAP = {
    "f": "font_selection", "cf": "text_color", "ql": "paragraph_break",
    "z": "zone", "#z": "semantic_zone", "inl": "indent", "t": "tab",
    "il": "left_indent", "le": "line_spacing", "lh": "cross_reference",
    "lh-": "cross_reference_close", "fsnp": "non_printing_space",
    "pf": "font_position", "pfo": "positioned_font_offset",
    "l": "list_or_layout", "l-": "layout_close", "#wi": "white/graphic control",
    "lt": "anchor_or_lookup_target", "fs": "font_size",
    "pfu": "font_underline_position", "#hg+": "hidden_graphic_start",
    "#hg-": "hidden_graphic_end", "#hk+": "hidden_text_start",
    "#hk-": "hidden_text_end", "#ht+": "hidden_text_technology_start",
    "#ht-": "hidden_text_technology_end", "img": "image_resource",
    "qc": "layout_control", "e": "embedded_control", "e-": "embedded_control_close",
    "dh": "drop_cap_or_header", "d": "layout_divider",
    "#fr": "frame_region", "sq": "square_layout", "ir": "right_indent",
    "pfa": "positioned_font_adjustment", "qr": "ruler_control",
    "AnnullaRientroIns": "insertion_undo_layout", "qj": "justification",
}


def text_of(data):
    return data.decode("latin1").translate(ALPHABET)


def bytes_of(text):
    return text.translate(TO_BYTES).encode("latin1")


def visible_markup(body):
    """Project paired graphic alternatives as in the casa and abachista records."""
    graphic = GRAPHICS.sub("", HIDDEN.sub("", body))
    return COMMAND.sub(lambda m: "" if m[1].split("|", 1)[0] in ("lt", "#wi", "#z")
                       else m[0], graphic)


def clean_plain_text(markup):
    text = literal_text(markup)
    return "".join(
        ch for ch in text
        if ord(ch) not in (0x12, 0x13, 0x15, 0x19, 0x1A, 0x1B, 0x1D)
        and ord(ch) not in (0x8D, 0xAA, 0xFE)
    ).strip()


def control_metadata(text):
    controls = Counter()
    commands = Counter()
    for char in text:
        code = ord(char)
        if code in CONTROL_NAMES:
            controls[code] += 1
    for match in COMMAND.finditer(text):
        name = match[1].split("|", 1)[0]
        commands[name] += 1
    return {
        "controls": [
            {"code": "0x%02X" % code, "name": CONTROL_NAMES[code], "count": count}
            for code, count in controls.items()
        ],
        "commands": [
            {"name": name, "semantic_role": COMMAND_MAP.get(name, "unmapped_layout_control"), "count": count}
            for name, count in commands.items()
        ],
    }


def record_type(row):
    if row.get("kind") == "zero":
        return "zero"
    if row.get("kind") == "supplement":
        return "supplement"
    title = (row.get("title") or "").casefold()
    heading = (row.get("heading_markup") or "").casefold()
    markup = (row.get("markup") or "").casefold()
    if title.startswith("help ") or "help " in title or "$z:aiutoopera" in markup:
        return "help"
    if (title.startswith(("anagrammi con ", "appendice", "indice ", "frontespizio",
                          "prefazione", "presentazione", "abbreviazioni", "sigle"))
            or "{#z|14}" in markup):
        return "appendix"
    if row.get("headword") or row.get("fields"):
        return "entry"
    if ("fles" in heading or "fles" in markup
            or re.search(r"fles[s]?ione", heading) or re.search(r"fles[s]?ione", markup)):
        return "inflection"
    return "appendix"


def extract_fields(body):
    fields = {}
    matches = list(ZONE.finditer(body))
    for i, match in enumerate(matches):
        code = match[1]
        start = match.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        value = literal_text(body[start:end])
        if value:
            name = FIELDS[code]
            fields.setdefault(name, []).append({"start": start, "end": end, "text": value})
    return fields


def project(marker, parent, decoded):
    split = abs(marker)
    heading = text_of(decoded[:split])
    body = text_of(decoded[split:])
    title = literal_text(heading)
    row = {
        "marker": marker,
        "heading_markup": heading,
        "title": title,
        "annotated_markup": body,
        "markup": body,
        "plain_text": clean_plain_text(body),
        "control_metadata": control_metadata(heading + body),
    }
    if parent is not None:
        row.update(kind="supplement", parent_ordinal=parent)
        return row
    row["kind"] = "document"
    targets = TARGET.findall(body)
    if targets:
        row["anchors"] = targets
    if "{#z|" in body:
        fields = extract_fields(body)
        if fields:
            row["fields"] = fields
            if "lemma" in fields or "historical_lemma" in fields:
                name = HEADING_FONT.split(heading, maxsplit=1)[-1]
                number = HOMOGRAPH.search(name)
                if number:
                    row["homograph"] = number[1]
                    name = name[:number.start()]
                row["headword"] = literal_text(name) or title
    if "{lh|" in body:
        row["cross_references"] = [
            {"start": m.start(), "end": m.end(), "target": m[1].split("|"),
             "label": literal_text(m[2])} for m in LINK.finditer(body)]
    return row


def record(articles, ordinal, address, raw):
    row = {"ordinal": ordinal, "offset": address, "length": len(raw)}
    if raw == bytes(4):
        row.update(kind="zero", record_type="zero")
        return row
    row["source_base64"] = b64encode(raw).decode("ascii")
    try:
        marker, parent, decoded = articles.decode(ordinal, address, raw)
        row.update(project(marker, parent, decoded))
    except (ValueError, zlib.error) as error:
        row.update(kind="undecoded", error=str(error))
    row["record_type"] = record_type(row)
    return row


def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def normalized_article_key(headword):
    if not headword:
        return None
    text = unicodedata.normalize("NFKD", headword).encode("ascii", "ignore").decode("ascii")
    text = text.casefold()
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text or None


def article_key(row):
    ordinal = row["ordinal"]
    if ordinal in (15690, 15691):
        return "casa"
    if ordinal in (50662, 50663, 50664):
        return "libro"
    return normalized_article_key(row.get("headword"))


def build_article_groups(destination):
    groups = {}
    supplements = []
    for path in sorted(destination.glob("frames_*.json")):
        with path.open("r", encoding="utf-8") as source:
            rows = json.load(source)
        for row in rows:
            if row["kind"] == "supplement":
                supplements.append(row)
                continue
            if row["kind"] != "document":
                continue
            key = article_key(row)
            if not key:
                continue
            group = groups.setdefault(key, {
                "article_id": "article-" + key,
                "headword": row.get("headword"),
                "record_type": "entry",
                "frame_ordinals": [],
                "constituent_frames": [],
                "supplemental_ordinals": [],
                "supplemental_frames": [],
            })
            if row.get("headword") and len(row["headword"]) < len(group["headword"] or ""):
                group["headword"] = row["headword"]
            group["frame_ordinals"].append(row["ordinal"])
            group["constituent_frames"].append({
                "ordinal": row["ordinal"],
                "offset": row["offset"],
                "length": row["length"],
                "record_type": row["record_type"],
                "source_base64": row["source_base64"],
                "heading_markup": row["heading_markup"],
                "annotated_markup": row["annotated_markup"],
                "plain_text": row["plain_text"],
                "fields": row.get("fields", {}),
            })

    by_parent = {}
    ordinal_to_group = {}
    for key, group in groups.items():
        group["frame_ordinals"].sort()
        group["constituent_frames"].sort(key=lambda row: row["ordinal"])
        for frame in group["frame_ordinals"]:
            ordinal_to_group[frame] = key
    for row in supplements:
        parent = row.get("parent_ordinal")
        key = ordinal_to_group.get(parent)
        if key:
            group = groups[key]
            group["supplemental_ordinals"].append(row["ordinal"])
            group["supplemental_frames"].append({
                "ordinal": row["ordinal"],
                "offset": row["offset"],
                "length": row["length"],
                "parent_ordinal": parent,
                "source_base64": row["source_base64"],
                "heading_markup": row["heading_markup"],
                "annotated_markup": row["annotated_markup"],
                "plain_text": row["plain_text"],
            })

    ordered = []
    for key in sorted(groups, key=lambda value: (groups[value]["headword"].casefold() if groups[value]["headword"] else "", value)):
        group = groups[key]
        group["supplemental_ordinals"].sort()
        group["supplemental_frames"].sort(key=lambda row: row["ordinal"])
        ordered.append(group)
    path = destination / "article_groups.json"
    save_json(path, ordered)
    return path, len(ordered)


def export(source, destination, first, stop, batch):
    if not 0 <= first < stop <= COUNT or batch < 1:
        raise ValueError("Invalid frame range or batch size")
    if file_digest(source) != DAT_SHA256:
        raise ValueError("This decoder targets the verified 2008 edition only")
    destination.mkdir(parents=True, exist_ok=True)
    manifest = {
        "source": source.name, "sha256": DAT_SHA256, "first": first, "stop": stop,
        "codec_sha256": file_digest(Path(__file__).with_name("article_codec.py")),
        "content": list(CONTENT),
        "zone_interpretations": FIELDS,
        "markup_command_roles": COMMAND_MAP,
        "control_character_roles": CONTROL_NAMES,
        "schema": {
            "frame_fields": [
                "ordinal", "offset", "length", "source_base64", "kind", "record_type",
                "marker", "heading_markup", "annotated_markup", "plain_text",
                "control_metadata", "title", "fields", "anchors", "cross_references",
            ],
            "article_fields": [
                "article_id", "headword", "record_type", "frame_ordinals",
                "constituent_frames", "supplemental_ordinals", "supplemental_frames",
            ],
        },
        "parts": [],
    }
    totals = Counter()
    with source.open("rb") as handle:
        articles = Articles(handle)
        for start in range(first, stop, batch):
            end = min(stop, start + batch)
            path = destination / ("frames_%07d_%07d.json" % (start, end - 1))
            temp = path.with_suffix(".partial")
            counts = Counter()
            with temp.open("x", encoding="utf-8", newline="\n") as out:
                out.write("[\n")
                for ordinal, a, b in articles.intervals(start, end):
                    raw = read_at(handle, a, b - a)
                    row = record(articles, ordinal, a, raw)
                    counts[row["kind"]] += 1
                    if ordinal > start:
                        out.write(",\n")
                    out.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
                out.write("\n]\n")
            temp.replace(path)
            totals.update(counts)
            manifest["parts"].append({"file": path.name, "first": start, "stop": end,
                                      "counts": dict(counts), "sha256": file_digest(path)})
            print(end, dict(totals), flush=True)
    manifest["counts"] = dict(totals)
    article_groups, article_group_count = build_article_groups(destination)
    manifest["article_groups"] = {
        "file": article_groups.name,
        "count": article_group_count,
        "sha256": file_digest(article_groups),
    }
    save_json(destination / "manifest.json", manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output", type=Path, default=ROOT / "exports/articles")
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--stop", type=int, default=COUNT, help="exclusive ordinal")
    parser.add_argument("--batch", type=int, default=25000)
    args = parser.parse_args()
    if export(args.source, args.output, args.first, args.stop, args.batch)["counts"].get("undecoded"):
        raise SystemExit("See preserved undecoded frames in the export")


if __name__ == "__main__":
    main()
