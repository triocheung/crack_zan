"""Reproduce the Step 39B primary Slot 7 correction and validation audit."""

import argparse
import gzip
import hashlib
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from slot7_lexical import primary_prefix_map, xor_bytes
from step09a_inspect_regions import ROOT
from step20_second_index import frame_metadata
from step09b_analyse_indexes import read_interval
from step12_trace_lexical_postings import LEXICAL_FRAME, POSTING_SLOT, read_postings
from step38_lexical_audit import spelling


DAT = ROOT.parent / "ZING2008.DAT"
EXE = ROOT.parent / "zan.exe"
ANALYSIS_EXE = ROOT / ".step30" / "zan-analysis.exe"
EXPECTED_HASHES = {
    DAT.name: "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962",
    EXE.name: "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d",
    ANALYSIS_EXE.name: "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7",
}
PRIMARY_FIRST = 403396
PRIMARY_LAST = 543286
SUPPLEMENTAL_FIRST = 543288
SUPPLEMENTAL_LAST = 665854
QUERIES = {"casa", "libro", "zampillare"}


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_records(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("{"):
                yield json.loads(line.rstrip().rstrip(","))


def decode_body(body, masks, prefix_map):
    prefix = body[:3]
    if not prefix:
        return None
    family = prefix_map.get(prefix)
    if family is None:
        return None
    mask = masks[family]
    payload = body[3:]
    known_length = min(len(payload), len(mask))
    known = xor_bytes(payload[:known_length], mask[:known_length])
    unknown = payload[known_length:]
    text = None
    if known and not unknown:
        try:
            candidate = known.decode("cp1252")
        except UnicodeDecodeError:
            candidate = ""
        if candidate and candidate.isprintable():
            text = candidate
    return {
        "family_prefix": family.hex(),
        "primary_prefix": prefix.hex(),
        "decoded_prefix_hex": known.hex(),
        "decoded_text": text,
        "unknown_bytes_hex": unknown.hex(),
        "known_payload_bytes": known_length,
        "unknown_payload_bytes": len(unknown),
        "byte_round_trip": prefix + xor_bytes(known, mask[:known_length]) + unknown == body,
    }


def reconstruct_envelope(row, masks):
    mask = masks[bytes.fromhex(row["family_prefix"])]
    known = bytes.fromhex(row["decoded_prefix_hex"])
    suffix = bytes.fromhex(row["unknown_bytes_hex"])
    body = bytes.fromhex(row["primary_prefix"]) + xor_bytes(known, mask) + suffix
    return (struct.pack("<H", len(body)) + body + bytes.fromhex(row["pad_hex"])
            + struct.pack(">I", row["trailer_u32be"]))


MARKERS = {b"\xfe": "FE", b"\x53\x5f\xfe": "53_5F_FE"}


def folded_ascii(field):
    letters = bytes(byte for byte in field if 65 <= byte <= 90 or 97 <= byte <= 122)
    return letters.lower().decode("ascii") if letters else None


def extract_first_field(data, *, require_marker=True):
    """Return the marker label, payload span, terminator, and ASCII projection."""
    marker = next((value for value in MARKERS if data.startswith(value)), b"")
    label = MARKERS.get(marker, "15" if data.startswith(b"\x15") else "OTHER")
    if require_marker and not marker:
        return label, None, None, None
    start = len(marker)
    for end in range(start, len(data)):
        if data[end] in (0xFE, 0xF4):
            return label, (start, end), data[end], folded_ascii(data[start:end])
    if not require_marker:
        # A fully decoded printable supplemental body may be a bare spelling.
        return label, (start, len(data)), None, folded_ascii(data[start:])
    return label, None, None, None


def load_exclusions(offsets, classes, db, evidence):
    anchors = json.loads((ROOT / "exports/lemma_field_anchors.json").read_text(encoding="utf-8"))
    reserved_spellings = QUERIES | {spelling(row["lemma_key"]) for row in anchors}
    direct_targets = {posting["content_ordinal"]
                      for anchor in anchors for posting in anchor["postings"]}
    example_parents = {example["parent_ordinal"]
                       for family in evidence["families"].values()
                       for example in family["examples"]}
    positive_references = []
    posting_base, posting_end = read_interval(db, POSTING_SLOT)
    for name in ("lexical_posting_samples.json", "libro_family_postings.json"):
        rows = json.loads((ROOT / "exports" / name).read_text(encoding="utf-8"))
        for row in rows:
            reserved_spellings.add(spelling(row["query"]))
            postings = row["postings"] or []
            direct_targets.update(posting["content_ordinal"] for posting in postings)
            if not any(classes[posting["content_ordinal"]] == 2 for posting in postings):
                continue
            # Re-read positive postings so the supplemental-to-primary exclusion
            # does not rely on the saved referenced_ordinal alone.
            _, _, relative, count = LEXICAL_FRAME.unpack_from(db, row["lexical_offset"])
            cursor = posting_base + relative
            if cursor != row["posting_offset"] or count != len(postings):
                raise ValueError(f"Saved posting header differs at {row['lexical_offset']}")
            _, verified = read_postings(db, cursor, posting_end, count, offsets)
            if verified != postings:
                raise ValueError(f"Saved postings differ at {row['lexical_offset']}")
            for posting in postings:
                target = posting["content_ordinal"]
                if classes[target] == 2:
                    frame_offset = offsets[target]
                    positive_references.append({
                        "source": f"exports/{name}",
                        "query": row["query"],
                        "lexical_offset": row["lexical_offset"],
                        "posting_offset": row["posting_offset"],
                        "position_value": posting["position_value"],
                        "supplemental_ordinal": target,
                        "supplemental_frame_offset": frame_offset,
                        "supplemental_frame_marker": posting["content_marker"],
                        "primary_ordinal": posting["referenced_ordinal"],
                    })
    direct = direct_targets | example_parents
    projected = {struct.unpack_from(">I", db, offsets[target] + 6)[0]
                 for target in direct_targets if classes[target] == 2}
    return direct, direct | projected, reserved_spellings, positive_references


def field_ineligibility(row):
    if row["first_marker"] not in MARKERS.values():
        return "unsupported_initial_marker"
    if row["first_field_terminator"] is None:
        return "incomplete_or_unterminated"
    candidate = row["first_field_ascii"]
    if not candidate or len(candidate) < 4:
        return "ineligible_primary_spelling"


def comparison_status(row, parent_to_spellings, reserved_parents, shift):
    parent = row["trailer_u32be"]
    target = parent + shift
    if parent in reserved_parents or target in reserved_parents:
        return "excluded_validation"
    ineligibility = field_ineligibility(row)
    if ineligibility:
        return ineligibility
    possible = parent_to_spellings.get(target)
    if not possible:
        return "missing_comparison_target"
    return "match" if row["first_field_ascii"] in possible else "mismatch"


def compare(primary_rows, parent_to_spellings, reserved_parents, shift=0, *, keep_rows=False):
    counts = Counter({status: 0 for status in (
        "excluded_validation", "unsupported_initial_marker", "incomplete_or_unterminated",
        "ineligible_primary_spelling", "missing_comparison_target", "match", "mismatch",
    )})
    families = defaultdict(Counter)
    distinct_matches = set()
    mismatches = []
    matched_rows = []
    for row in primary_rows:
        status = comparison_status(row, parent_to_spellings, reserved_parents, shift)
        counts[status] += 1
        families[row["family_prefix"]][status] += 1
        parent = row["trailer_u32be"]
        candidate = row["first_field_ascii"]
        if status == "match":
            distinct_matches.add((parent, candidate))
            if keep_rows:
                matched_rows.append(row)
        elif status == "mismatch" and keep_rows:
            mismatches.append({
                "record_ordinal": row["record_ordinal"],
                "source_offset": row["source_offset"],
                "primary_ordinal": parent,
                "family_prefix": row["family_prefix"],
                "candidate": candidate,
                "first_field_payload_span": row["first_field_payload_span"],
                "possible_supplemental_spellings": sorted(parent_to_spellings[parent + shift]),
            })
    comparable = counts["match"] + counts["mismatch"]
    report = {
        "evaluated_primary_records": sum(counts.values()),
        "eligible_primary_fields": comparable + counts["missing_comparison_target"],
        "comparable_record_count": comparable,
        "matched_record_count": counts["match"],
        "mismatched_record_count": counts["mismatch"],
        "distinct_primary_candidate_matches": len(distinct_matches),
        "distinct_primary_parents_with_matches": len({parent for parent, _ in distinct_matches}),
        "classifications": dict(counts),
        "per_family": {family: dict(values) for family, values in sorted(families.items())},
    }
    return report, matched_rows, mismatches


def cross_validation(primary_rows, supplemental_rows, offsets, classes, db, evidence):
    direct, projected, reserved_spellings, positive_references = load_exclusions(
        offsets, classes, db, evidence,
    )
    parent_to_spellings = defaultdict(set)
    supplemental_mapping = defaultdict(list)
    for row in supplemental_rows:
        if row["decoded_text"] is None:
            continue
        target = row["trailer_u32be"]
        if classes[target] != 2:
            raise ValueError(f"Expected supplemental frame at ordinal {target}")
        frame_offset = offsets[target]
        parent = struct.unpack_from(">I", db, frame_offset + 6)[0]
        raw = row["decoded_text"].encode("cp1252")
        _, span, terminator, candidate = extract_first_field(raw, require_marker=False)
        if candidate is None or len(candidate) < 4 or candidate in reserved_spellings:
            continue
        parent_to_spellings[parent].add(candidate)
        supplemental_mapping[parent].append({
            "supplemental_ordinal": target,
            "supplemental_frame_offset": frame_offset,
            "supplemental_slot7_ordinal": row["record_ordinal"],
            "source_offset": row["source_offset"],
            "supplemental_spelling": candidate,
            "decoded_prefix_hex": row["decoded_prefix_hex"],
            "first_field_payload_span": span,
            "first_field_terminator": terminator,
        })

    report, matched_rows, mismatches = compare(
        primary_rows, parent_to_spellings, projected, keep_rows=True,
    )
    direct_report, _, direct_mismatches = compare(
        primary_rows, parent_to_spellings, direct, keep_rows=True,
    )
    report["method"] = {
        "field_eligibility": "Initial FE or 53 5F FE, known FE or F4 terminator, at least four ASCII letters after projection.",
        "supplemental_eligibility": "Completely decoded printable body, at least four ASCII letters, reserved spellings excluded.",
        "classification_priority": ["excluded_validation", "unsupported_initial_marker",
                                    "incomplete_or_unterminated", "ineligible_primary_spelling",
                                    "missing_comparison_target", "match_or_mismatch"],
        "shift_control": "Shift the supplemental lookup parent. Apply the same eligibility rules and exclude both source and lookup parents if reserved.",
        "preferred_exclusions": "Saved anchor and positive posting targets, Step 38 training and validation parents, and DAT-confirmed primary parents of supplemental anchor and positive posting targets.",
        "direct_target_exclusions": "Same exclusions without projecting saved supplemental target ordinals to their DAT primary parents.",
    }
    report["negative_controls"] = {}
    direct_report["negative_controls"] = {}
    for shift in (1, -1, 10, -10, 1000):
        report["negative_controls"][str(shift)], _, _ = compare(
            primary_rows, parent_to_spellings, projected, shift,
        )
        direct_report["negative_controls"][str(shift)], _, _ = compare(
            primary_rows, parent_to_spellings, direct, shift,
        )
    report["mismatches"] = mismatches
    direct_report["mismatches"] = direct_mismatches
    field_screen_count = sum(field_ineligibility(row) is None for row in primary_rows)
    report["primary_field_screen_before_parent_exclusions"] = field_screen_count
    for policy in (report, direct_report):
        policy["field_screen_passes_excluded_by_parent"] = (
            field_screen_count - policy["eligible_primary_fields"]
        )
    report["direct_target_policy"] = direct_report
    report["verified_positive_supplemental_postings"] = positive_references
    report["additional_excluded_parents"] = sorted(projected - direct)
    report["policy_differences"] = [
        {
            "record_ordinal": row["record_ordinal"],
            "source_offset": row["source_offset"],
            "primary_ordinal": row["trailer_u32be"],
            "candidate": row["first_field_ascii"],
            "decoded_prefix_hex": row["decoded_prefix_hex"],
            "direct_target_status": comparison_status(row, parent_to_spellings, direct, 0),
            "preferred_status": "excluded_validation",
            "eligible_supplemental_rows": supplemental_mapping.get(row["trailer_u32be"], []),
        }
        for row in primary_rows if row["trailer_u32be"] in projected - direct
    ]
    return report, matched_rows


def field_analysis(primary_rows):
    bytes_by_family = defaultdict(Counter)
    position_by_family = defaultdict(Counter)
    position_overall = Counter()
    primary_merged = defaultdict(list)
    repeated_fragments = Counter()
    controls = tuple(bytes.fromhex(value) for value in
                     ("fe", "535ffe", "dc", "d8", "aa", "ab", "bc", "bd", "bf", "f4", "15"))
    control_counts = Counter()
    first_field_counts = Counter()
    for row in primary_rows:
        data = bytes.fromhex(row["decoded_prefix_hex"])
        family = row["family_prefix"]
        target = row["trailer_u32be"]
        primary_merged[target].append(row)
        for control in controls:
            control_counts[control.hex()] += data.count(control)
        first_field_counts[row["first_marker"], row["first_field_terminator"]] += 1
        for position, byte in enumerate(data):
            position_by_family[family][position, byte] += 1
            position_overall[position, byte] += 1
            bytes_by_family[family][byte] += 1
        fields = []
        start = 0
        for index, byte in enumerate(data):
            if byte in (0xFE, 0xF4):
                if index > start:
                    fields.append(data[start:index])
                start = index + 1
        if len(fields) > 1:
            for field in fields:
                if len(field) >= 2:
                    repeated_fragments[field[:2]] += 1
        for size in (2, 3, 4):
            for index in range(len(data) - size + 1):
                fragment = data[index:index + size]
                if 1 < sum(65 <= byte <= 122 for byte in fragment) <= size:
                    repeated_fragments[fragment] += 1

    families = {}
    for family in sorted(bytes_by_family):
        families[family] = {
            "byte_counts": {f"{byte:02x}": count for byte, count in sorted(bytes_by_family[family].items())},
            "position_counts": [
                {f"{byte:02x}": count for (position, byte), count in sorted(
                    position_by_family[family].items(), key=lambda item: item[0])
                 if position == index}
                for index in range(max((position for position, _ in position_by_family[family]), default=-1) + 1)
            ],
        }
    shared_primary = []
    for ordinal, rows in primary_merged.items():
        if len(rows) > 1:
            shared_primary.append({
                "primary_ordinal": ordinal,
                "record_count": len(rows),
                "record_ordinals": [row["record_ordinal"] for row in rows],
                "families": sorted({row["family_prefix"] for row in rows}),
                "candidate_fields": [row["first_field_ascii"] for row in rows
                                     if row["first_field_ascii"]],
            })
            if len(shared_primary) >= 1000:
                break
    return {
        "byte_frequency_by_family": families,
        "overall_control_byte_counts": dict(control_counts),
        "first_field_termination_by_marker": {
            marker: {
                "FE": first_field_counts[marker, 0xFE],
                "F4": first_field_counts[marker, 0xF4],
                "no_extracted_terminator": first_field_counts[marker, None],
            }
            for marker in ("FE", "53_5F_FE", "15", "OTHER")
        },
        "overall_position_byte_counts": [
            {f"{byte:02x}": count for (position, byte), count in sorted(position_overall.items())
             if position == index}
            for index in range(max((position for position, _ in position_overall), default=-1) + 1)
        ],
        "repeated_fragments": {fragment.hex(): count for fragment, count in repeated_fragments.most_common(100)},
        "records_sharing_primary_ordinal": {
            "count": sum(len(rows) > 1 for rows in primary_merged.values()),
            "rows": shared_primary,
            "rows_truncated": sum(len(rows) > 1 for rows in primary_merged.values()) > len(shared_primary),
        },
        "interpretation_limit": "Counts identify repeated bytes and field candidates; no control-byte meaning is inferred from appearance alone.",
    }


def mask_extension(masks, matched_rows):
    # A cross-population spelling match is lexical evidence. Neither side
    # supplies independently observed plaintext at raw primary byte positions.
    lexical_matches = Counter(row["family_prefix"] for row in matched_rows)
    return {
        "status": "validated_masks_retained_unchanged",
        "method": "Extension requires independently observed primary plaintext at verified raw payload positions, with separate training and held-out evidence.",
        "reason": "ASCII projection drops markers, non-ASCII bytes and case. The supplemental spelling also uses the same Step 38 mask family. No position-verified independent plaintext beyond the masks was established.",
        "priority_families": ["abc0fa", "b4d614"],
        "families": {
            family.hex(): {
                "retained_mask_hex": mask.hex(),
                "retained_payload_positions": len(mask),
                "lexically_matched_rows": lexical_matches[family.hex()],
                "independent_position_verified_rows": 0,
                "added_positions": [],
            }
            for family, mask in sorted(masks.items())
        },
    }


def run(args):
    hashes = {path.name: sha256(path) for path in (DAT, EXE, ANALYSIS_EXE)}
    if hashes != EXPECTED_HASHES:
        raise ValueError(f"SHA-256 mismatch: {hashes}")

    evidence = json.loads((ROOT / "results/step38_mask_validation.json").read_text(encoding="utf-8"))
    if evidence["source_sha256"] != EXPECTED_HASHES[DAT.name]:
        raise ValueError("Step 38 mask evidence SHA-256 mismatch")
    masks = {bytes.fromhex(prefix): bytes.fromhex(row["mask_hex"])
             for prefix, row in evidence["families"].items()}
    prefix_map = primary_prefix_map(masks)
    supplemental_prefix_map = {prefix: prefix for prefix in masks}

    primary_rows = []
    primary_prefix_counts = Counter()
    decoded_prefix_counts = Counter()
    partial_count = 0
    complete_count = 0
    exceptional = []
    round_trip_counts = Counter()

    supplemental_rows = []
    with DAT.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        offsets, classes = frame_metadata(db)
        for row in load_records(ROOT / "exports/slot7_records.json.gz"):
            ordinal = row["record_ordinal"]
            if ordinal > SUPPLEMENTAL_LAST:
                break
            if SUPPLEMENTAL_FIRST <= ordinal <= SUPPLEMENTAL_LAST:
                body = bytes.fromhex(row["body_hex"])
                decoded = decode_body(body, masks, supplemental_prefix_map)
                if decoded is not None:
                    row.update(decoded)
                    supplemental_rows.append(row)
            if PRIMARY_FIRST <= ordinal <= PRIMARY_LAST:
                body = bytes.fromhex(row["body_hex"])
                prefix = body[:3]
                primary_prefix_counts[prefix.hex()] += 1
                decoded = decode_body(body, masks, prefix_map)
                if decoded is None:
                    exceptional.append({
                        "record_ordinal": ordinal,
                        "source_offset": row["source_offset"],
                        "body_hex": row["body_hex"],
                        "trailer_u32be": row["trailer_u32be"],
                        "reason": "primary prefix not in toggled family map",
                    })
                    continue
                decoded_bytes = bytes.fromhex(decoded["decoded_prefix_hex"])
                first_marker, field_span, terminator, candidate = extract_first_field(decoded_bytes)
                decoded_prefix_counts[first_marker] += 1
                if decoded["unknown_payload_bytes"]:
                    partial_count += 1
                else:
                    complete_count += 1
                row.update(decoded)
                row["first_marker"] = first_marker
                row["first_field_ascii"] = candidate
                row["first_field_payload_span"] = field_span
                row["first_field_terminator"] = terminator
                primary_rows.append(row)
                if first_marker == "OTHER":
                    exceptional.append({
                        "record_ordinal": ordinal,
                        "source_offset": row["source_offset"],
                        "body_hex": row["body_hex"],
                        "decoded_prefix_hex": decoded["decoded_prefix_hex"],
                        "trailer_u32be": row["trailer_u32be"],
                        "reason": "exceptional decoded prefix",
                    })
                elif first_marker == "15" and b"000Fronte" in decoded_bytes:
                    exceptional.append({
                        "record_ordinal": ordinal,
                        "source_offset": row["source_offset"],
                        "body_hex": row["body_hex"],
                        "decoded_prefix_hex": decoded["decoded_prefix_hex"],
                        "trailer_u32be": row["trailer_u32be"],
                        "reason": "exceptional 15 record containing 000Fronte",
                    })

        for block, rows, first, last in (
            ("primary", primary_rows, PRIMARY_FIRST, PRIMARY_LAST),
            ("supplemental", supplemental_rows, SUPPLEMENTAL_FIRST, SUPPLEMENTAL_LAST),
        ):
            if len(rows) != last - first + 1:
                raise ValueError(f"Incomplete {block} record block")
            for ordinal, row in enumerate(rows, first):
                offset = row["source_offset"]
                envelope = reconstruct_envelope(row, masks)
                if (row["record_ordinal"] != ordinal
                        or db[offset:offset + row["record_length"]] != envelope):
                    raise ValueError(f"{block} record failed source byte round-trip at {ordinal}")
                round_trip_counts[block] += 1

        if len(primary_rows) + sum(row["reason"] == "primary prefix not in toggled family map"
                                   for row in exceptional) != PRIMARY_LAST - PRIMARY_FIRST + 1:
            raise ValueError("Primary block count mismatch")

        cross_report, matched_rows = cross_validation(
            primary_rows, supplemental_rows, offsets, classes, db, evidence,
        )

    family_coverage = defaultdict(Counter)
    family_counts = Counter()
    for row in primary_rows:
        family = row["family_prefix"]
        family_counts[family] += 1
        family_coverage[family]["complete_printable_records"] += row["unknown_payload_bytes"] == 0 and row["decoded_text"] is not None
        family_coverage[family]["partial_records"] += row["unknown_payload_bytes"] > 0
        family_coverage[family]["known_payload_bytes"] += row["known_payload_bytes"]
        family_coverage[family]["unknown_payload_bytes"] += row["unknown_payload_bytes"]
    primary_encoding = {
        "step": "39B",
        "source_hashes": hashes,
        "source_sha256": hashes[DAT.name],
        "primary_record_range_inclusive": [PRIMARY_FIRST, PRIMARY_LAST],
        "primary_record_count": len(primary_rows),
        "prefix_family_count": len(prefix_map),
        "primary_prefix_counts": dict(sorted(primary_prefix_counts.items())),
        "decoded_initial_prefix_counts": dict(sorted(decoded_prefix_counts.items())),
        "fully_covered_records": complete_count,
        "complete_printable_records": sum(row["decoded_text"] is not None for row in primary_rows),
        "partial_records": partial_count,
        "exception_count": len(exceptional),
        "exceptions": exceptional,
        "representatives": {},
        "family_coverage": {
            family: dict(counts) for family, counts in sorted(family_coverage.items())
        },
        "negative_cyclic_control": {},
        "source_envelope_round_trips": dict(round_trip_counts),
    }
    for word, ordinal, parent in (
        ("casa", 532412, 15690),
        ("libro", 536687, 50662),
        ("zampillare", 518205, 101992),
    ):
        row = next((row for row in primary_rows if row["record_ordinal"] == ordinal), None)
        if row is None:
            raise ValueError(f"Missing representative record {word}")
        if row["trailer_u32be"] != parent:
            raise ValueError(f"Representative primary mismatch for {word}")
        primary_encoding["representatives"][word] = {
            "slot7_record_ordinal": ordinal,
            "primary_ordinal": parent,
            "source_offset": row["source_offset"],
            "body_hex": row["body_hex"],
            "pad_hex": row["pad_hex"],
            "trailer_u32be": row["trailer_u32be"],
            "family_prefix": row["family_prefix"],
            "primary_prefix": row["primary_prefix"],
            "decoded_prefix_hex": row["decoded_prefix_hex"],
            "unknown_bytes_hex": row["unknown_bytes_hex"],
            "body_length": row["body_length"],
            "first_field_payload_span": row["first_field_payload_span"],
            "first_field_ascii": row["first_field_ascii"],
        }

    primary_encoding["representative_expected_prefixes"] = {
        "casa": "fedc6361aa73bf61fedc63",
        "libro": "fedc6c69aa62726ffedc6c69aa6272",
        "zampillare": "fe7a616d70696c6c61aa7265fe7a616d70",
    }
    actual = {word: row["decoded_prefix_hex"] for word, row in
              primary_encoding["representatives"].items()}
    for word, hex_value in actual.items():
        expected = primary_encoding["representative_expected_prefixes"][word]
        if not hex_value.startswith(expected):
            raise ValueError(f"Representative prefix mismatch for {word}: {hex_value}")

    # Stable 15-shift negative controls.
    ordered_primary = sorted(prefix_map)
    cyclic_controls = {}
    for shift in range(1, 16):
        shifted_primary_map = {
            primary_prefix: ordered_primary[(index + shift) % len(ordered_primary)]
            for index, primary_prefix in enumerate(ordered_primary)
        }
        complete = 0
        known_bytes = 0
        unknown_bytes = 0
        first_counts = Counter()
        for row in primary_rows:
            body = bytes.fromhex(row["body_hex"])
            original_primary_prefix = bytes.fromhex(row["primary_prefix"])
            wrong_primary_prefix = shifted_primary_map[original_primary_prefix]
            mask_family = prefix_map[wrong_primary_prefix]
            mask = masks[mask_family]
            payload = body[3:]
            known = xor_bytes(payload[:len(mask)], mask)
            unknown = payload[len(mask):]
            known_bytes += len(known)
            unknown_bytes += len(unknown)
            if known and not unknown:
                try:
                    text = known.decode("cp1252")
                    if text.isprintable():
                        complete += 1
                    first = "FE" if known.startswith(b"\xfe") else ("53_5F_FE" if known.startswith(b"\x53\x5f\xfe") else "OTHER")
                except UnicodeDecodeError:
                    first = "OTHER"
                first_counts[first] += 1
        cyclic_controls[str(shift)] = {
            "complete_printable_records": complete,
            "known_payload_bytes": known_bytes,
            "unknown_payload_bytes": unknown_bytes,
            "decoded_initial_prefix_counts": dict(first_counts),
        }
    primary_encoding["negative_cyclic_control"] = {
        "stable_primary_family_order": [prefix.hex() for prefix in ordered_primary],
        "shifts": cyclic_controls,
    }

    field_report = field_analysis(primary_rows)
    mask_report = mask_extension(masks, matched_rows)

    field_report["known_markers"] = {
        "fe": decoded_prefix_counts["FE"],
        "53_5f_fe": decoded_prefix_counts["53_5F_FE"],
        "15": decoded_prefix_counts["15"],
    }

    outputs = {
        "step39b_primary_encoding.json": primary_encoding,
        "step39b_cross_validation.json": cross_report,
        "step39b_field_analysis.json": field_report,
        "step39b_mask_extension.json": mask_report,
    }
    for name in outputs:
        path = args.output_directory / name
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite existing evidence: {path}")
    args.output_directory.mkdir(parents=True, exist_ok=True)
    for name, report in outputs.items():
        (args.output_directory / name).write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "sha256": hashes,
        "primary_count": len(primary_rows),
        "decoded_initial_prefix_counts": decoded_prefix_counts,
        "complete_count": complete_count,
        "partial_count": partial_count,
        "exception_count": len(exceptional),
        "cross_comparable": cross_report["comparable_record_count"],
        "cross_matches": cross_report["matched_record_count"],
        "cross_mismatches": cross_report["mismatched_record_count"],
        "cross_distinct_parents": cross_report["distinct_primary_parents_with_matches"],
    }, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-directory", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
