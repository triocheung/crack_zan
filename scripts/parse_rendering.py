"""Parse observed Zanichelli rendering markup while preserving source bytes."""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

COMMAND = re.compile(r"\{([A-Za-z#][A-Za-z0-9#-]*(?:\|[^{}]*)?)\}")
LINK = re.compile(r"\{lh\|([^{}]*)\}(.*?)\{lh-\}", re.DOTALL)
FONT_RUN = re.compile(r"\{f\|6\|13\}(.*?)(?=\{f\||$)", re.DOTALL)
OBSERVED_ANNOTATIONS = frozenset(("#z", "#wi", "lt"))
LIBRO_HEADER = re.compile(
    r"\{pf\|168\|8\|13\}(?P<headword>.*?)\{ql\}.*?"
    r"\{pf\|91\|5\|13\}(?P<etymology>.*?)\{pf\|93\|5\|13\}.*?"
    r"\{f\|0\|11\}(?P<grammar>[^{}]+)\{ql\}", re.DOTALL
)


def literal_text(markup):
    """Return literal text, leaving glyph placement to a future resource parser."""
    return COMMAND.sub("", markup).strip()


def remove_observed_annotations(raw, start=0):
    """Apply only the demonstrated annotation removal to an aligned span."""
    if type(start) is not int or not 0 <= start < len(raw):
        raise ValueError("Invalid annotation comparison start")
    markup = raw[start:].decode("cp1252", errors="surrogateescape")
    return COMMAND.sub(
        lambda match: "" if match[1].split("|", 1)[0] in OBSERVED_ANNOTATIONS else match[0],
        markup,
    ).encode("cp1252", errors="surrogateescape")


def span(markup, start, end):
    return {"start": start, "end": end, "literal_text": literal_text(markup[start:end])}


def parse(raw):
    markup = raw.decode("cp1252", errors="surrogateescape")
    commands = []
    for match in COMMAND.finditer(markup):
        name, *arguments = match[1].split("|")
        commands.append({"start": match.start(), "end": match.end(), "name": name,
                         "arguments": arguments, "raw": match[0]})
    links = []
    for match in LINK.finditer(markup):
        linked = span(markup, match.start(2), match.end(2))
        linked["target"] = match[1].split("|")
        linked["command_start"] = match.start()
        linked["command_end"] = match.end()
        links.append(linked)
    numbered = [link for link in links if link["literal_text"].isdigit()
                and link["target"][0] == "1" and len(link["target"]) == 2]
    senses = []
    for index, link in enumerate(numbered):
        start = link["command_end"]
        end = numbered[index + 1]["command_start"] if index + 1 < len(numbered) else len(markup)
        # The repeated empty anchor begins the derived-form list in libro.
        for following in links:
            if (start <= following["command_start"] < end
                    and following["target"] == link["target"] and not following["literal_text"]):
                end = following["command_start"]
                break
        sense = span(markup, start, end)
        sense["number"] = int(link["literal_text"])
        sense["anchor"] = link["target"][1]
        sense["example_style_runs"] = [
            span(markup, start + run.start(1), start + run.end(1))
            for run in FONT_RUN.finditer(markup[start:end]) if literal_text(run[1])
        ]
        senses.append(sense)
    header = LIBRO_HEADER.match(markup) or LIBRO_HEADER.search(markup[:2048])
    fields = ({name: span(markup, *header.span(name)) for name in header.groupdict()}
              if header else {})
    lettered = [link for link in links if re.fullmatch(r"[A-Z]", link["literal_text"])
                and link["target"][0] == "1" and len(link["target"]) == 2]
    sections = []
    for index, link in enumerate(lettered):
        start = link["command_end"]
        end = lettered[index + 1]["command_start"] if index + 1 < len(lettered) else len(markup)
        grammar_end = markup.find("{ql}", start, end)
        if grammar_end < 0:
            continue
        section = span(markup, grammar_end + len("{ql}"), end)
        section["label"] = link["literal_text"]
        section["anchor"] = link["target"][1]
        section["grammar"] = span(markup, start, grammar_end)
        section["styled_runs"] = [
            span(markup, section["start"] + run.start(1), section["start"] + run.end(1))
            for run in FONT_RUN.finditer(markup[section["start"]:end]) if literal_text(run[1])
        ]
        sections.append(section)
    if sections and not fields:
        introduction = re.search(r"\{pf\|91\|5\|13\}(.*?)\{pf\|93\|5\|13\}", markup[:2048], re.DOTALL)
        if introduction:
            fields["etymology"] = span(markup, *introduction.span(1))
    return {
        "encoding": "Windows-1252",
        "byte_length": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "markup": markup,
        "command_counts": dict(Counter(command["name"] for command in commands)),
        "commands": commands,
        "sample_layout_fields": fields,
        "numbered_senses": senses,
        "lettered_sections": sections,
        "links": links,
    }


def load_rendering(path):
    if path.suffix.casefold() != ".json":
        return path.read_bytes(), {}
    metadata = json.loads(path.read_text(encoding="utf-8"))
    raw = metadata["markup"].encode("cp1252", errors="surrogateescape")
    if ("sha256" in metadata and hashlib.sha256(raw).hexdigest() != metadata["sha256"]
            or "byte_length" in metadata and len(raw) != metadata["byte_length"]):
        raise ValueError(f"Rendering byte length or checksum mismatch in {path}")
    return raw, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw, metadata = load_rendering(args.input)
    result = parse(raw)
    if "headword" in metadata:
        result["displayed_headword"] = metadata["headword"]
    if "displayed_spelling" in metadata:
        result["displayed_spelling"] = metadata["displayed_spelling"]
    args.output.write_text(json.dumps(result, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print("Bytes:", len(raw), "commands:", len(result["commands"]),
          "numbered senses:", len(result["numbered_senses"]), "complete links:", len(result["links"]))


if __name__ == "__main__":
    main()
