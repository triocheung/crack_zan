"""Verify the supplemental Slot 7 XOR model using saved DAT and lookup evidence."""

import argparse
import hashlib
import json
import math
import mmap
import struct
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

from slot7_lexical import annotate_body, frame, raw_row, xor_bytes
from step09a_inspect_regions import ROOT
from step12_trace_lexical_postings import learn_masks, load_buckets
from step20_second_index import LABELS, frame_metadata, read_interval, records
from step37_paired_reads import (ANALYSIS_PATH, CAPTURE_NAMES, CAPTURES_PATH,
                                 EXPECTED_HASHES, ORIGINAL_EXE)
from step38_slot7_encoding import analyse as prior_analysis, load_anchors, sha256

RESULTS = ROOT / "results"
EXPORTS = ROOT / "exports"
QUERIES = {"casa", "libro", "zampillare"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(directory, name, data):
    (directory / f"step38_{name}.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def spelling(text):
    return "".join(c for c in unicodedata.normalize("NFKD", text.casefold())
                   if not unicodedata.combining(c))


def partition(key, reserved):
    normalized = spelling(key.decode("cp1252"))
    if normalized in reserved:
        return "reserved"
    return "training" if hashlib.sha256(normalized.encode()).digest()[0] < 171 else "validation"


def fit_family(rows, max_payload):
    train = [row for row in rows if row["partition"] == "training"]
    validation = [row for row in rows if row["partition"] == "validation"]
    positions = []
    mask = bytearray()
    for index in range(max_payload):
        def votes(examples):
            # An anchor spelling contributes at most one vote per byte value.
            by_key = defaultdict(set)
            for row in examples:
                pad = bytes.fromhex(row["proposed_mask_hex"])
                if index < len(pad):
                    by_key[spelling(row["lemma_key"])].add(pad[index])
            return Counter(next(iter(values)) for values in by_key.values() if len(values) == 1)

        training_votes, validation_votes = votes(train), votes(validation)
        first = training_votes.most_common(1)
        winner = first[0][0] if first and first[0][1] > sum(training_votes.values()) / 2 else None
        supported = winner is not None and validation_votes[winner] > 0
        usable = supported and len(mask) == index
        if usable:
            mask.append(winner)
        positions.append({"position": index, "training_votes": dict(training_votes),
                          "validation_votes": dict(validation_votes),
                          "training_winner": winner, "supported": supported,
                          "validation_dissenting_lemmas": sum(validation_votes.values()) -
                          validation_votes[winner] if winner is not None else None,
                          "decoder_uses_position": usable})
    counts = defaultdict(Counter)
    for row in rows:
        proposed = bytes.fromhex(row["proposed_mask_hex"])
        mismatches = [i for i, (a, b) in enumerate(zip(proposed, mask)) if a != b]
        status = ("disagrees_with_anchor" if mismatches else
                  "exact" if len(proposed) <= len(mask) else "partial")
        row.update(status=status, mismatching_positions=mismatches)
        counts[row["partition"]][status] += 1
    return {"mask_hex": mask.hex(), "known_payload_positions": len(mask),
            "unknown_payload_positions_through_observed_max": max_payload - len(mask),
            "positions": positions, "training_examples": len(train),
            "validation_examples": len(validation), "outcomes": dict(counts), "examples": rows}


def first_read_relation(row, first_read):
    start, stop = first_read["offset"], first_read["end_exclusive"]
    left, right = row["source_offset"], row["end_exclusive"]
    if start <= left and right <= stop:
        return "contained"
    return "partial_overlap" if left < stop and start < right else "outside"


def resolve_candidates(db, offsets, paired, captures, by_target, masks, postings):
    results = {}
    for word, pair in paired["read_pairs"].items():
        first_read = captures[CAPTURE_NAMES[word]]["reads"][0]
        rows = []
        for saved in pair["paired_reads_2_3"]["direct_matches"]:
            target = saved["ordinal"]
            supplement = frame(db, offsets, target)
            parent = struct.unpack_from(">I", db, supplement["offset"] + 6)[0]
            if (parent, supplement["offset"], supplement["end_exclusive"]) != (
                    saved["supplemental_reference_ordinal"], saved["frame_offset"],
                    saved["frame_end_exclusive"]):
                raise ValueError(f"Step 37 evidence disagrees at ordinal {target}")
            references = []
            for row in by_target.get(target, []):
                body = bytes.fromhex(row["body_hex"])
                decoded = annotate_body(body, masks, True)
                known = bytes.fromhex(decoded["decoded_prefix_hex"])
                query = word.encode("cp1252")
                if decoded["decoded_text"] == word:
                    relation = "exact"
                elif len(body) - 3 != len(query) or not query.startswith(known):
                    relation = "excluded"
                else:
                    relation = "unresolved"
                references.append({**row, **decoded, "query_comparison": relation,
                                   "first_read_relation": first_read_relation(row, first_read)})
            rows.append({"supplemental_frame": supplement, "primary_frame": frame(db, offsets, parent),
                         "primary_in_read5_control": any(
                             candidate["ordinal"] == parent for candidate in
                             pair["positive_control_reads_4_5"]["direct_matches"]),
                         "primary_query_positive_postings": postings.get(word, {}).get(parent, []),
                         "slot7_reference_count": len(references), "slot7_references": references})
        exact = [row["supplemental_frame"]["ordinal"] for row in rows
                 if any(ref["query_comparison"] == "exact" for ref in row["slot7_references"])]
        unresolved = [row["supplemental_frame"]["ordinal"] for row in rows
                      if not row["slot7_references"] or any(
                          ref["query_comparison"] == "unresolved" for ref in row["slot7_references"])]
        results[word] = {"first_read": {key: first_read[key] for key in ("offset", "end_exclusive", "length")},
                         "exact_indexed_matches": exact, "unresolved_candidates": unresolved,
                         "unique_among_decodable_indexed_candidates": len(exact) == 1,
                         "unique_across_all_direct_candidates": len(exact) == 1 and not unresolved,
                         "runtime_selection_proven": False, "candidates": rows}
    return results


def positive_postings():
    postings = defaultdict(lambda: defaultdict(list))
    for filename in ("lexical_posting_samples.json", "libro_family_postings.json"):
        for row in read_json(EXPORTS / filename):
            for posting in row["postings"] or []:
                ordinal = posting["content_ordinal"]
                evidence = {"bucket": row["bucket"], "lexical_offset": row["lexical_offset"],
                            "position_value": posting["position_value"]}
                if "referenced_ordinal" in posting:
                    evidence["referenced_ordinal"] = posting["referenced_ordinal"]
                if evidence not in postings[row["query"]][ordinal]:
                    postings[row["query"]][ordinal].append(evidence)
    return postings


def cramers_v(rows):
    columns = Counter()
    for row in rows:
        columns.update(row)
    total = sum(columns.values())
    chi_squared = 0.0
    for row in rows:
        size = sum(row.values())
        for column, count in columns.items():
            expected = size * count / total
            chi_squared += (row.get(column, 0) - expected) ** 2 / expected
    return math.sqrt(chi_squared / (total * min(len(rows) - 1, len(columns) - 1)))


def scan(db, offsets, classes, anchors, watched, reserved):
    prefixes = defaultdict(Counter)
    lengths = defaultdict(Counter)
    family_lengths = defaultdict(Counter)
    family_range = {}
    families_by_ordinal_bucket = defaultdict(Counter)
    short = []
    examples = defaultdict(list)
    supplemental = []
    for ordinal, offset, body, pad, target in records(db, *read_interval(db, 0x50)):
        kind = LABELS[classes[target]]
        lengths[kind][len(body)] += 1
        if len(body) >= 3:
            prefixes[body[:3].hex()][kind] += 1
        if len(body) <= 3:
            short.append({**raw_row(ordinal, offset, body, pad, target), "target_class": kind})
        if classes[target] != 2:
            continue
        prefix = body[:3]
        if len(body) <= 3:
            raise ValueError(f"Unexpected empty supplemental key at {ordinal}")
        family_lengths[prefix][len(body)] += 1
        family_range.setdefault(prefix, [ordinal, None])[1] = ordinal
        families_by_ordinal_bucket[prefix][ordinal // 10000] += 1
        parent = struct.unpack_from(">I", db, offsets[target] + 6)[0]
        if classes[parent] != 3 or parent >= target:
            raise ValueError(f"Invalid supplemental parent at ordinal {target}")
        supplemental.append((ordinal, offset, body, pad, target, parent))
        candidates = [(key, anchor) for key, anchor in watched.get(parent, {}).items()
                      if len(key) == len(body) - 3]
        for key, anchor in candidates:
            example = {**anchor, **raw_row(ordinal, offset, body, pad, target), "parent_ordinal": parent,
                       "partition": partition(key, reserved), "association_count": len(candidates),
                       "proposed_mask_hex": xor_bytes(body[3:], key).hex()}
            if len(candidates) > 1:
                example["partition"] = "ambiguous"
            examples[prefix].append(example)
    families = {prefix.hex(): fit_family(examples[prefix], max(hist) - 3)
                for prefix, hist in sorted(family_lengths.items())}
    structure = {"total_records": sum(sum(hist.values()) for hist in lengths.values()),
                 "distinct_complete_prefixes": len(prefixes), "prefix_counts_by_class": dict(sorted(prefixes.items())),
                 "body_lengths_by_class": dict(lengths), "short_records_at_most_three_bytes": short,
                 "supplemental_families": {
                     prefix.hex(): {"record_count": sum(hist.values()), "body_lengths": hist,
                                    "record_ordinal_range_inclusive": family_range[prefix],
                                    "counts_by_10000_ordinal_bucket": families_by_ordinal_bucket[prefix]}
                     for prefix, hist in sorted(family_lengths.items())},
                 "supplemental_record_range_inclusive": [supplemental[0][0], supplemental[-1][0]],
                 "supplemental_prefix_association_cramers_v": {
                     "body_length": cramers_v(list(family_lengths.values())),
                     "ordinal_bucket_width_10000": cramers_v(list(families_by_ordinal_bucket.values()))},
                 "lemma_anchors": len(anchors)}
    return structure, families, supplemental


def check_corpus(db, supplemental, masks, postings, watched_targets):
    ordering = Counter()
    coverage = defaultdict(Counter)
    positives = defaultdict(list)
    by_target = defaultdict(list)
    previous = None
    for ordinal, offset, body, pad, target, parent in supplemental:
        row = raw_row(ordinal, offset, body, pad, target)
        decoded = annotate_body(body, masks, True)
        known = bytes.fromhex(decoded["decoded_prefix_hex"])
        text = decoded["decoded_text"]
        stats = coverage[body[:3].hex()]
        stats["decoded_payload_bytes"] += len(known)
        stats["unknown_payload_bytes"] += len(bytes.fromhex(decoded["unknown_bytes_hex"]))
        stats["complete_printable_records"] += text is not None
        stats["complete_nonprintable_records"] += text is None and not decoded["unknown_bytes_hex"]
        stats["partial_records"] += bool(decoded["unknown_bytes_hex"])
        rebuilt = (struct.pack("<H", len(body)) + body[:3] + xor_bytes(known, masks[body[:3]])
                   + bytes.fromhex(decoded["unknown_bytes_hex"]) + pad + struct.pack(">I", target))
        if rebuilt != db[offset:row["end_exclusive"]]:
            raise ValueError(f"Failed byte round trip at {ordinal}")
        if previous:
            for label, key, prior in (
                ("raw_prefix", body[:3], previous[0]),
                ("first_decoded_byte", known[:1], previous[1]),
                ("folded_complete_text", spelling(text) if text else None, previous[2]),
            ):
                relation = ("uncompared" if not key or not prior else
                            "ascending" if prior < key else "equal" if prior == key else "descending")
                ordering[f"{label}_{relation}"] += 1
        previous = body[:3], known[:1], spelling(text) if text else None
        if target in watched_targets:
            by_target[target].append(row)
        if text in postings:
            positive = postings[text]
            positives[text].append({**row, "parent_ordinal": parent,
                                    "direct_postings": positive.get(target, []),
                                    "parent_postings": positive.get(parent, [])})
    return ordering, coverage, dict(positives), by_target


def run(source, output):
    hashes = {path.name: sha256(path) for path in (source, ORIGINAL_EXE, ANALYSIS_PATH)}
    if hashes != EXPECTED_HASHES:
        raise ValueError(f"Step 37 SHA-256 mismatch: {hashes}")
    paired = read_json(RESULTS / "step37_paired_reads.json")
    captures = read_json(CAPTURES_PATH)["captures"]
    postings = positive_postings()
    reserved = {spelling(word) for word in QUERIES | postings.keys()}
    anchors, watched = load_anchors(EXPORTS / "lemma_field_anchors.json")
    with source.open("rb") as input_file, mmap.mmap(input_file.fileno(), 0, access=mmap.ACCESS_READ) as db:
        offsets, classes = frame_metadata(db)
        structure, families, supplemental = scan(db, offsets, classes, anchors, watched, reserved)
        masks = {bytes.fromhex(prefix): bytes.fromhex(family["mask_hex"]) for prefix, family in families.items()}
        slot2 = learn_masks(db, load_buckets(db))
        for prefix, mask in masks.items():
            family = families[prefix.hex()]
            family["complete_mask_matches_in_slot2"] = [
                {"slot2_first_byte": f"{first:02x}", "start": start}
                for first, pad in slot2.items()
                for start in range(len(pad) - len(mask) + 1)
                if mask and pad[start:start + len(mask)] == mask
            ]
            family["supported_periods_with_four_or_more_compared_bytes"] = [
                period for period in range(1, len(mask) - 3) if mask[period:] == mask[:-period]]
            toggled = bytes([prefix[0], prefix[1] ^ 8, prefix[2]]).hex()
            family["second_byte_xor_08_prefix_counts"] = structure["prefix_counts_by_class"].get(toggled, {})
        targets = {row["ordinal"] for pair in paired["read_pairs"].values()
                   for row in pair["paired_reads_2_3"]["direct_matches"]}
        saved_relationships = paired["candidate_relationships"].values()
        watched_targets = targets | {row["ordinal"] for row in saved_relationships}
        ordering, coverage, positives, by_target = check_corpus(db, supplemental, masks, postings, watched_targets)
        for relationship in saved_relationships:
            for saved in relationship["slot7_references"]:
                raw = by_target[relationship["ordinal"]]
                if not any(all(row[key] == saved[key] for key in ("source_offset", "body_hex",
                           "pad_hex", "trailer_u32be")) and
                           row["record_ordinal"] == saved["slot7_record_ordinal"] for row in raw):
                    raise ValueError("Saved Step 37 Slot 7 reference differs from DAT")
        resolution = resolve_candidates(db, offsets, paired, captures, by_target, masks, postings)
    structure["ordering"] = ordering
    structure["saved_step37_references"] = dict(Counter(
        row["body_hex"][:6] for item in paired["candidate_relationships"].values()
        for row in item["slot7_references"]))
    prior = prior_analysis(argparse.Namespace(source=source, lemma_anchors=EXPORTS / "lemma_field_anchors.json",
                                             slot7=EXPORTS / "slot7_records.json.gz",
                                             slot6=EXPORTS / "slot6_records.json"))
    prior["supplemental_prefix_audit"] = structure
    prior["sha256"] = hashes
    prior["conclusion"] = ("Earlier two-byte-surplus controls remain negative. Independently "
                           "supported XOR masks decode the three-byte-prefix supplemental cohort "
                           "within validated byte coverage.")
    prior["step38_decision"] = "A (supplemental Slot 7 decoder within validated byte coverage)"
    write_json(output, "slot7_encoding", prior)
    supplemental_targets = {target for _, _, _, _, target, _ in supplemental}
    write_json(output, "mask_validation", {
        "source_sha256": hashes[source.name],
        "partition": "Group by NFKD casefolded accent-stripped lemma; SHA-256 first byte <171 trains, otherwise holdout. Saved posting queries are reserved. Multiple length-compatible lemma labels for one record are excluded.",
        "fit": "Per-position strict majority of distinct training lemmas with at least one independent holdout lemma confirming that byte. Dissent is retained. Use only the contiguous supported prefix. Never repeat or extrapolate.",
        "slot2_masks": {f"{first:02x}": pad.hex() for first, pad in slot2.items()},
        "families": families, "corpus_coverage_by_family": dict(coverage),
        "independent_saved_positive_posting_matches": {
            word: [row for row in rows if row["direct_postings"] or row["parent_postings"]]
            for word, rows in positives.items()},
        "decoded_spellings_for_saved_queries": positives,
        "saved_positive_posting_targets": {
            word: {ordinal: {"slot7_supplemental_target": ordinal in supplemental_targets,
                             "verified_postings": all_postings}
                   for ordinal, all_postings in target_postings.items()}
            for word, target_postings in postings.items()},
        "record_byte_round_trips": len(supplemental)})
    write_json(output, "candidate_resolution", {
        "step": 38, "source_sha256": hashes[source.name], "direct_candidate_count": len(targets),
        "runtime_limit": "Saved reads show containment and address alignment. They do not identify the in-memory comparison or selected record.",
        "queries": resolution})
    print(json.dumps({"sha256": hashes, "records": structure["total_records"], "hashes_verified": len(hashes),
                      "decoded_families": sum(bool(mask) for mask in masks.values()),
                      "exact_candidates": {word: row["exact_indexed_matches"] for word, row in resolution.items()}},
                     indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output-directory", type=Path, default=RESULTS)
    args = parser.parse_args()
    run(args.source, args.output_directory)
