"""Check decoder output against independently observed rendering references."""

import argparse
import json
import re
import unicodedata
from pathlib import Path

from parse_rendering import literal_text, load_rendering, parse, remove_observed_annotations


def normalize(value):
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def check_sample(reference_path, candidate_path, annotated=False):
    reference, metadata = load_rendering(reference_path)
    candidate, declared = load_rendering(candidate_path)
    if annotated:
        candidate = remove_observed_annotations(candidate, declared.get("comparison_start", 0))
    if not metadata.get("headword"):
        raise ValueError(f"Reference needs a visually verified headword: {reference_path}")
    expected = parse(reference)
    actual = parse(candidate)
    exact = reference == candidate
    expected_fields = expected["sample_layout_fields"]
    actual_fields = actual["sample_layout_fields"]
    headword = normalize(metadata["headword"])
    visible = normalize(literal_text(actual["markup"]))
    headword_ok = exact or (
        normalize(declared.get("headword", "")) == headword
        and bool(re.search(r"(?<!\w)" + re.escape(headword) + r"(?!\w)", visible[:120]))
    )
    known_fields = [key for key in ("etymology", "grammar") if key in expected_fields]
    fields_ok = bool(known_fields) and all(
        key in actual_fields and normalize(actual_fields[key]["literal_text"]) ==
        normalize(expected_fields[key]["literal_text"]) for key in known_fields
    )
    section_key = "numbered_senses" if expected["numbered_senses"] else "lettered_sections"
    label_key = "number" if section_key == "numbered_senses" else "label"
    expected_senses = expected[section_key]
    actual_senses = actual[section_key]
    numbered_senses_ok = bool(expected_senses) and [
        (row[label_key], normalize(row["literal_text"]),
         normalize(row.get("grammar", {}).get("literal_text", ""))) for row in expected_senses
    ] == [(row[label_key], normalize(row["literal_text"]),
           normalize(row.get("grammar", {}).get("literal_text", ""))) for row in actual_senses]
    text_ok = len(re.findall(r"[^\W\d_]{3,}", visible)) >= 3 and any(
        normalize(row["literal_text"]) in visible for row in expected_senses
        if len(normalize(row["literal_text"])) >= 20
    )
    # Exact recovery of an independently observed reference remains valid for short,
    # unnumbered articles. Non-exact output must satisfy the explicit field checks.
    passed = exact or all((headword_ok, fields_ok, numbered_senses_ok, text_ok))
    return {"headword": metadata["headword"], "reference_sha256": expected["sha256"],
            "annotation_removal_applied": annotated,
            "exact_bytes": exact, "headword_check": headword_ok, "fields_check": fields_ok,
            "sense_sections_check": numbered_senses_ok, "reference_text_check": text_ok,
            "passed": passed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", action="append", nargs=2, default=[],
                        metavar=("REFERENCE", "CANDIDATE"), type=Path)
    parser.add_argument("--annotated-sample", action="append", nargs=2, default=[],
                        metavar=("REFERENCE", "CANDIDATE"), type=Path)
    args = parser.parse_args()
    if not args.sample and not args.annotated_sample:
        parser.error("Supply --sample or --annotated-sample")
    results = [check_sample(reference, candidate) for reference, candidate in args.sample]
    results.extend(check_sample(reference, candidate, annotated=True)
                   for reference, candidate in args.annotated_sample)
    headwords = {normalize(row["headword"]) for row in results}
    digests = {row["reference_sha256"] for row in results}
    independent = len(headwords) >= 2 and len(digests) >= 2
    passed = independent and all(row["passed"] for row in results)
    print(json.dumps({"independent_references": independent, "passed": passed,
                      "samples": results}, indent=2))
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
