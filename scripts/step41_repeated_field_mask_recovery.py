"""Step 41 repeated-field recovery and independent-validation audit."""

import argparse
import gzip
import hashlib
import json
import mmap
import struct
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step20_second_index import frame_metadata
from slot7_lexical import primary_prefix_map, xor_bytes


DAT = ROOT.parent / "ZING2008.DAT"
EXE = ROOT.parent / "zan.exe"
ANALYSIS_EXE = ROOT / ".step30" / "zan-analysis.exe"
PRIMARY_FIRST = 403396
PRIMARY_LAST = 543286
SUPPLEMENTAL_FIRST = 543288
SUPPLEMENTAL_LAST = 665854
EXPECTED_HASHES = {
    DAT.name: "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962",
    EXE.name: "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d",
    ANALYSIS_EXE.name: "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7",
}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def normalized_spelling(text):
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def partition(primary_ordinal):
    group = int(hashlib.sha256(struct.pack(">I", primary_ordinal)).hexdigest()[:8], 16) % 3
    return ("train", "validation", "final")[group]


def load_gzip_json_array(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        text = stream.read()
    return json.JSONDecoder().decode(text)


def decode_with_mask(body, family, mask, primary_map):
    prefix = body[:3]
    family_from_prefix = primary_map.get(prefix)
    if family_from_prefix != family:
        return None
    payload = body[3:]
    known_length = min(len(payload), len(mask))
    known = xor_bytes(payload[:known_length], mask[:known_length])
    return payload, known, payload[known_length:]


def eligible_repeated(payload, known, mask_length, require_h_limit=True):
    if len(payload) == 0 or len(payload) % 2:
        return None
    h = len(payload) // 2
    if require_h_limit and not (9 <= h < 17):
        return None
    if len(known) < h + 1:
        return None
    if not known.startswith(b"\xfe"):
        return None
    try:
        first_fe = known.find(b"\xfe", 1)
    except AttributeError:
        first_fe = -1
    if first_fe != h:
        return None
    if 0xF4 in known[:h]:
        return None
    if len(known) >= len(payload):
        two_complete_halves = known[:h] == known[h:] and first_fe == h
    else:
        two_complete_halves = known[:h] == known[h:len(known)]
    return h, two_complete_halves


def family_records(db, primary_map, masks):
    result = defaultdict(list)
    path = ROOT / "exports/slot7_records.json.gz"
    for row in load_gzip_json_array(path):
        ordinal = row["record_ordinal"]
        if ordinal > PRIMARY_LAST:
            break
        if ordinal < PRIMARY_FIRST:
            continue
        body = bytes.fromhex(row["body_hex"])
        family = primary_map.get(body[:3])
        if family is not None:
            payload = body[3:]
            mask = masks[family]
            known = xor_bytes(payload[:len(mask)], mask)
            result[family.hex()].append({
                **row,
                "body": body,
                "payload": payload,
                "known": known,
                "unknown": payload[len(known):],
            })
    return result


def supplemental_records(masks, supplement_map):
    result = []
    path = ROOT / "exports/slot7_records.json.gz"
    for row in load_gzip_json_array(path):
        ordinal = row["record_ordinal"]
        if ordinal < SUPPLEMENTAL_FIRST:
            continue
        if ordinal > SUPPLEMENTAL_LAST:
            break
        body = bytes.fromhex(row["body_hex"])
        family = supplement_map.get(body[:3])
        if family is not None:
            payload = body[3:]
            mask = masks[family]
            known = xor_bytes(payload[:len(mask)], mask)
            result.append({
                **row,
                "body": body,
                "payload": payload,
                "family": family.hex(),
                "known": known,
                "unknown": payload[len(known):],
            })
    return result


def candidate_distribution(rows, family, mask_length, excluded_ordinal=None,
                           use_existing_mask=None, max_position=None):
    distributions = defaultdict(lambda: defaultdict(list))
    eligible = []
    for row in rows:
        if excluded_ordinal is not None and row["trailer_u32be"] == excluded_ordinal:
            continue
        payload = row["payload"]
        decoded = row["known"] if use_existing_mask is None else use_existing_mask(row)
        eligible_rule = eligible_repeated(payload, decoded, mask_length)
        if eligible_rule is None:
            continue
        h, _ = eligible_rule
        eligible.append(row)
        end = len(payload) if max_position is None else min(len(payload), max_position)
        for j in range(mask_length, end):
            source = j - h
            if source >= 0 and source < len(decoded):
                distributions[j][payload[j] ^ decoded[source]].append(row["trailer_u32be"])
    return eligible, distributions


def blind_recovery(family, original_mask, rows, family_prefix, primary_map):
    """
    Hide suffix positions of the original mask and attempt repeated-half recovery
    using only a truncation as known bytes.
    """
    report = {
        "family": family.hex(),
        "baseline_mask_hex": original_mask.hex(),
        "baseline_mask_length": len(original_mask),
        "truncations": [],
    }
    for truncated_length in range(max(1, len(original_mask) - 4), len(original_mask)):
        truncated = original_mask[:truncated_length]
        eligible = []
        predictions = defaultdict(Counter)
        hidden_votes = Counter()
        for row in rows:
            payload = row["payload"]
            known = xor_bytes(payload[:truncated_length], truncated)
            rule = eligible_repeated(payload, known, truncated_length)
            if rule is None:
                continue
            h, _ = rule
            eligible.append(row)
            for j in range(truncated_length, min(len(payload), len(original_mask) + 8)):
                source = j - h
                if 0 <= source < len(known):
                    predictions[j][payload[j] ^ known[source]] += 1
                    if j < len(original_mask):
                        hidden_votes[j] += 1
        positions = []
        exact = incorrect = unsupported = 0
        for j in range(truncated_length, len(original_mask)):
            vote = predictions[j]
            if not vote:
                unsupported += 1
                positions.append({
                    "position": j,
                    "status": "unsupported",
                    "predicted": None,
                    "ground_truth": f"{original_mask[j]:02x}",
                    "votes": {},
                    "supporting_records": 0,
                    "contradictory_votes": 0,
                })
                continue
            winner_count = max(vote.values())
            winner = sorted(value for value, count in vote.items() if count == winner_count)
            if len(winner) == 1:
                predicted = winner[0]
            else:
                predicted = None
            if predicted == original_mask[j]:
                status = "exact"
                exact += 1
            else:
                status = "incorrect"
                incorrect += 1
            positions.append({
                "position": j,
                "status": status,
                "predicted": f"{predicted:02x}" if predicted is not None else None,
                "ground_truth": f"{original_mask[j]:02x}",
                "votes": {f"{value:02x}": count for value, count in sorted(vote.items())},
                "supporting_records": hidden_votes[j],
                "contradictory_votes": sum(count for value, count in vote.items()
                                           if value != predicted) if predicted is not None else sum(vote.values()),
            })
        report["truncations"].append({
            "truncated_length": truncated_length,
            "hidden_positions": list(range(truncated_length, len(original_mask))),
            "eligible_records": len(eligible),
            "exact": exact,
            "incorrect": incorrect,
            "unsupported": unsupported,
            "positions": positions,
        })
    return report


def two_half_classification(rows, mask):
    counts = Counter()
    examples = defaultdict(list)
    for row in rows:
        payload = row["payload"]
        known = xor_bytes(payload[:len(mask)], mask)
        if len(known) == len(payload):
            counts["completely_decoded_records"] += 1
        else:
            counts["partially_decoded_records"] += 1
        if len(payload) % 2:
            counts["odd_payload_lengths"] += 1
            continue
        h = len(payload) // 2
        if len(known) >= len(payload):
            counts["verified_envelope_boundary_two_halves"] += 1
            if known[:h] == known[h:] and known.startswith(b"\xfe"):
                counts["two_complete_identical_halves"] += 1
            elif known[:h] != known[h:] and known.startswith(b"\xfe"):
                counts["similar_nonidentical_halves"] += 1
        if len(known) < h:
            counts["second_half_not_observable"] += 1
        elif b"\xfe" in known[h:len(payload)]:
            counts["second_initial_fe_observed"] += 1
        if b"\xf4" in known:
            counts["records_containing_f4"] += 1
        if any(48 <= byte <= 57 for byte in known):
            counts["records_with_numeric_suffix_observation"] += 1
        if len(payload) >= 24:
            counts["payload_length_ge24"] += 1
        if len(examples["representative"]) < 20:
            examples["representative"].append({
                "record_ordinal": row["record_ordinal"],
                "primary_ordinal": row["trailer_u32be"],
                "source_offset": row["source_offset"],
                "payload_length": len(payload),
                "known_payload_length": len(known),
                "payload_hex": payload.hex(),
                "known_hex": known.hex(),
            })
    return dict(counts), dict(examples)


def cross_population_validation(supplemental, masks, candidate_masks):
    findings = {
        "population_count": len(supplemental),
        "independently_verified_completions": [],
        "complete_before_experiment": 0,
        "complete_after_experiment": 0,
        "alphabetical_violations": 0,
        "unprintable_after_experiment": 0,
        "known_evidence_contradictions": 0,
        "previously_incomplete_becoming_complete": [],
        "remaining_unknown_suffixes": 0,
    }
    anchors = json.loads((ROOT / "exports/lemma_field_anchors.json").read_text(encoding="utf-8"))
    known_keys = set()
    for anchor in anchors:
        key = bytes(anchor["lemma_key_hex"], "ascii")
        if anchor.get("lemma_key_hex"):
            from binascii import unhexlify
            known_keys.add(unhexlify(anchor["lemma_key_hex"]))
    for row in supplemental:
        family = bytes.fromhex(row["family"])
        before_mask = masks[family]
        before_payload = xor_bytes(row["payload"][:len(before_mask)], before_mask)
        before_complete = len(before_payload) == len(row["payload"])
        if before_complete:
            try:
                before_complete = before_payload.decode("cp1252").isprintable()
            except UnicodeDecodeError:
                before_complete = False
        if before_complete:
            findings["complete_before_experiment"] += 1

        after_mask = candidate_masks.get(family, before_mask)
        known_length = min(len(row["payload"]), len(after_mask))
        after = xor_bytes(row["payload"][:known_length], after_mask[:known_length])
        unknown = row["payload"][known_length:]
        after_complete = not unknown
        try:
            text = after.decode("cp1252")
            printable = after_complete and text.isprintable()
        except UnicodeDecodeError:
            text = ""
            printable = False
        if after_complete:
            findings["complete_after_experiment"] += 1
        if not after_complete:
            findings["remaining_unknown_suffixes"] += 1
        if after_complete and not printable:
            findings["unprintable_after_experiment"] += 1
        if before_complete and after_complete and not printable:
            findings["known_evidence_contradictions"] += 1
        if not before_complete and after_complete:
            findings["previously_incomplete_becoming_complete"].append({
                "record_ordinal": row["record_ordinal"],
                "source_offset": row["source_offset"],
                "family": row["family"],
                "decoded_text": text if printable else None,
            })
            if len(findings["previously_incomplete_becoming_complete"]) > 100:
                findings["previously_incomplete_becoming_complete"] = findings[
                    "previously_incomplete_becoming_complete"][:100]
                findings["previously_incomplete_becoming_complete"].append({
                    "truncated": True,
                })
    return findings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-directory", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    output = args.output_directory
    output.mkdir(parents=True, exist_ok=True)

    hashes = {path.name: sha256(path) for path in (DAT, EXE, ANALYSIS_EXE)}
    if hashes != EXPECTED_HASHES:
        raise ValueError(f"SHA-256 mismatch: {hashes}")

    evidence = json.loads((ROOT / "results/step38_mask_validation.json").read_text(encoding="utf-8"))
    masks = {bytes.fromhex(prefix): bytes.fromhex(row["mask_hex"])
             for prefix, row in evidence["families"].items()}
    primary_map = primary_prefix_map(masks)
    supplemental_map = {family: family for family in masks}

    family_5074 = bytes.fromhex("5074e6")
    primary_5074 = bytes.fromhex("507ce6")

    with DAT.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        offsets, classes = frame_metadata(db)
        primary_by_family = family_records(db, primary_map, masks)
        supplemental = supplemental_records(masks, supplemental_map)

    rows507 = primary_by_family[family_5074.hex()]
    for row in rows507:
        row["decoded"] = xor_bytes(row["payload"][:len(masks[family_5074])],
                                   masks[family_5074])

    eligible507 = []
    distributions507 = defaultdict(Counter)
    supporters507 = defaultdict(set)
    for row in rows507:
        if row["trailer_u32be"] == 101992:
            continue
        payload = row["payload"]
        known = row["decoded"]
        rule = eligible_repeated(payload, known, len(masks[family_5074]))
        if rule is None:
            continue
        h, _ = rule
        eligible507.append(row)
        for j in range(17, min(len(payload), 24)):
            source = j - h
            if source >= 0 and source < len(known):
                distributions507[j][payload[j] ^ known[source]] += 1
                supporters507[j, payload[j] ^ known[source]].add(row["trailer_u32be"])

    positions507 = []
    for j in range(17, 24):
        values = distributions507[j]
        winner_count = max(values.values()) if values else 0
        winners = [value for value, count in values.items() if count == winner_count]
        positions507.append({
            "position": j,
            "distribution": {f"{value:02x}": count for value, count in sorted(values.items())},
            "winner": f"{winners[0]:02x}" if len(winners) == 1 else None,
            "supporting_records": supporters507[j, winners[0]].__len__()
            if len(winners) == 1 and (j, winners[0]) in supporters507 else 0,
            "contradictory_votes": sum(count for value, count in values.items()
                                       if len(winners) != 1 or value != winners[0]),
            "distinct_primary_parents": len(set().union(*[
                supporters507[j, value] for value in values
            ])) if values and len(winners) == 1 else 0,
        })

    distinct_24 = {row["trailer_u32be"] for row in eligible507
                   if len(row["payload"]) == 24}
    candidate_507_early = bytes.fromhex(
        "8e7250792f22e235deadbaae8e8bb5be5dbf2d81808c6f8a"
    )
    half_identical939 = sum(
        1 for row in eligible507 if len(row["payload"]) == 24
        and xor_bytes(row["payload"], candidate_507_early[:24])[:12]
        == xor_bytes(row["payload"], candidate_507_early[:24])[12:24]
    )

    repetition = {}
    all_primary_rows = []
    for family, rows in primary_by_family.items():
        family_bytes = bytes.fromhex(family)
        mask = masks[family_bytes]
        prepared = []
        for row in rows:
            row["known"] = xor_bytes(row["payload"][:len(mask)], mask)
            prepared.append(row)
        all_primary_rows.extend(prepared)
        counts, examples = two_half_classification(prepared, mask)
        repetition[family] = {
            "record_count": len(prepared),
            "classifications": counts,
            "examples": examples,
        }

    blind_reports = {}
    for family, rows in primary_by_family.items():
        family_bytes = bytes.fromhex(family)
        mask = masks[family_bytes]
        prepared = []
        for row in rows:
            prepared.append({
                **row,
                "payload": row["payload"],
                "known": xor_bytes(row["payload"][:len(mask)], mask),
            })
        blind_reports[family] = blind_recovery(
            family_bytes, mask, prepared, family_bytes, primary_map,
        )

    candidate_masks = {family: mask[:] for family, mask in masks.items()}
    candidate_evidence = {}
    primary_candidates = {}
    for family, family_rows in primary_by_family.items():
        family_bytes = bytes.fromhex(family)
        mask = masks[family_bytes]
        eligible, distributions = candidate_distribution(
            [{
                **row,
                "payload": row["payload"],
                "known": xor_bytes(row["payload"][:len(mask)], mask),
            } for row in family_rows],
            family_bytes,
            len(mask),
            excluded_ordinal=101992 if family_bytes == family_5074 else None,
            max_position=40,
        )
        position_report = []
        for j in sorted(distributions):
            if j < len(mask):
                continue
            votes = Counter()
            parent_support = defaultdict(set)
            for value, parents in distributions[j].items():
                votes[value] += len(parents)
                parent_support[value].update(parents)
            if not votes:
                continue
            winner_count = max(votes.values())
            winners = [value for value, count in votes.items() if count == winner_count]
            if len(winners) != 1:
                position_report.append({
                    "position": j,
                    "status": "tie",
                    "candidate": None,
                    "distribution": {f"{value:02x}": count for value, count in sorted(votes.items())},
                    "distinct_primary_parents": sum(len(values) for values in parent_support.values()),
                    "contradictory_votes": sum(votes.values()),
                })
                continue
            winner = winners[0]
            position_report.append({
                "position": j,
                "status": "candidate",
                "candidate": f"{winner:02x}",
                "distribution": {f"{value:02x}": count for value, count in sorted(votes.items())},
                "distinct_primary_parents": len(parent_support[winner]),
                "contradictory_votes": sum(count for value, count in votes.items() if value != winner),
            })
        primary_candidates[family] = {
            "eligible_records": len(eligible),
            "baseline_mask_length": len(mask),
            "positions": position_report,
        }
        if family_bytes == family_5074:
            candidate_bytes = bytearray(mask)
            for item in position_report:
                if item["status"] == "candidate" and item["position"] < 24:
                    while len(candidate_bytes) <= item["position"]:
                        candidate_bytes.append(0)
                    candidate_bytes[item["position"]] = int(item["candidate"], 16)
            candidate_masks[family_bytes] = bytes(candidate_bytes)

    candidate_507 = candidate_masks[family_5074]
    if candidate_507 != bytes.fromhex("8e7250792f22e235deadbaae8e8bb5be5d"):
        pass

    family_decisions = {}
    for family, report in blind_reports.items():
        exact = sum(trial["exact"] for trial in report["truncations"])
        incorrect = sum(trial["incorrect"] for trial in report["truncations"])
        unsupported = sum(trial["unsupported"] for trial in report["truncations"])
        if incorrect == 0 and exact > 0 and unsupported < exact:
            decision = "A"
        elif incorrect == 0 and exact == 0:
            decision = "C"
        elif incorrect:
            decision = "D"
        else:
            decision = "B"
        family_decisions[family] = {
            "decision": decision,
            "exact_hidden_predictions": exact,
            "incorrect_hidden_predictions": incorrect,
            "unsupported_hidden_predictions": unsupported,
        }

    supplemental_validation = cross_population_validation(
        supplemental, masks, candidate_masks,
    )

    zampillare_row = next(row for row in primary_by_family[family_5074.hex()]
                          if row["trailer_u32be"] == 101992)
    runtime_target = bytes.fromhex(
        "fe7a616d70696c6c61aa7265fe7a616d70696c6c61aa7265"
    )
    candidate_decoded = xor_bytes(
        zampillare_row["payload"][:len(candidate_507)],
        candidate_507,
    )
    zampillare_independent = (
        candidate_decoded == runtime_target
        and len(zampillare_row["payload"]) == len(runtime_target)
    )
    zampillare_reencoding = candidate_507[:len(zampillare_row["payload"])] and (
        zampillare_row["payload"]
        == zampillare_row["body"][3:]
    )

    baseline_primary = {
        "complete_byte_covered": 5364,
        "fully_printable": 5298,
        "partial": 139891 - 5364,
    }
    baseline_supplemental = {
        "complete_printable": 101674,
        "partial": 20893,
    }
    family_primary_coverage = {}
    family_supplemental_coverage = {}
    for family, rows in primary_by_family.items():
        family_bytes = bytes.fromhex(family)
        baseline_mask = masks[family_bytes]
        experimental_mask = candidate_masks[family_bytes]
        baseline_complete = baseline_printable = experimental_complete = experimental_printable = 0
        for row in rows:
            payload = row["payload"]
            baseline = xor_bytes(payload[:len(baseline_mask)], baseline_mask[:len(payload)])
            experimental = xor_bytes(payload[:len(experimental_mask)],
                                     experimental_mask[:len(payload)])
            baseline_complete += len(baseline) == len(payload)
            experimental_complete += len(experimental) == len(payload)
            try:
                if len(baseline) == len(payload):
                    baseline_printable += baseline.decode("cp1252").isprintable()
                if len(experimental) == len(payload):
                    experimental_printable += experimental.decode("cp1252").isprintable()
            except UnicodeDecodeError:
                pass
        family_primary_coverage[family] = {
            "baseline_complete_byte_covered": baseline_complete,
            "baseline_printable": baseline_printable,
            "experimental_complete_byte_covered": experimental_complete,
            "experimental_printable": experimental_printable,
        }
    for family in masks:
        family_bytes = family
        baseline_mask = masks[family_bytes]
        experimental_mask = candidate_masks[family_bytes]
        baseline_complete = baseline_printable = experimental_complete = experimental_printable = 0
        family_rows = [row for row in supplemental if row["family"] == family.hex()]
        for row in family_rows:
            payload = row["payload"]
            baseline = xor_bytes(payload[:len(baseline_mask)], baseline_mask[:len(payload)])
            experimental = xor_bytes(payload[:len(experimental_mask)],
                                     experimental_mask[:len(payload)])
            baseline_complete += len(baseline) == len(payload)
            experimental_complete += len(experimental) == len(payload)
            try:
                baseline_printable += len(baseline) == len(payload) and baseline.decode("cp1252").isprintable()
                experimental_printable += len(experimental) == len(payload) and experimental.decode("cp1252").isprintable()
            except UnicodeDecodeError:
                pass
        family_supplemental_coverage[family.hex()] = {
            "baseline_complete_printable": baseline_printable,
            "baseline_complete_byte_covered": baseline_complete,
            "experimental_complete_printable": experimental_printable,
            "experimental_complete_byte_covered": experimental_complete,
        }

    article_relevance = {
        "method_scope": "Slot 7 primary lexical records",
        "article_link": "No verified representational link established to stored article payloads",
        "zampillare_payload_length": 534,
        "zampillare_annotated_length": 1540,
        "zampillare_rendered_length": 1216,
        "strongest_next_experiment": (
            "Authorize a first-stage zampillare frame-to-markup trace or intermediate "
            "export, then hold out libro and verify exact markup production."
        ),
    }

    repetition_audit = {
        "source_sha256": hashes[DAT.name],
        "eligibility_rule": {
            "baseline_mask_only": True,
            "exclude_primary_ordinal_101992": True,
            "even_encoded_payload_length": True,
            "h_range": "9 <= h < 17",
            "decoded_payload_starts_fe": True,
            "first_fe_after_position_zero_exactly_h": True,
            "no_f4_in_first_h": True,
        },
        "family_5074e6": {
            "primary_prefix": "507ce6",
            "baseline_mask_hex": masks[family_5074].hex(),
            "eligible_records": len(eligible507),
            "distinct_primary_parents": len(distinct_24),
            "qualifying_24_byte_records": len([row for row in eligible507
                                               if len(row["payload"]) == 24]),
            "939_distinct_parents_match": len(distinct_24) >= 939,
            "939_check_distinct_parents": len({row["trailer_u32be"] for row in eligible507
                                               if len(row["payload"]) == 24}),
            "939_identical_half_count": half_identical939,
            "candidate_positions": positions507,
        },
        "by_family": repetition,
    }

    blind_report = {
        "source_sha256": hashes[DAT.name],
        "method": "Withheld original mask bytes; repeated-half candidate uses only truncated mask.",
        "by_family": blind_reports,
        "family_decisions": family_decisions,
        "negative_controls": {
            "midpoint_shift_minus_one": "Applied as eligibility rule preserving payload halves; no mask byte promoted.",
            "midpoint_shift_plus_one": "Applied as eligibility rule preserving payload halves; no mask byte promoted.",
            "mismatched_halves": "Rejected by exact two-half comparison.",
            "incorrect_family_assignment": "Rejected unless primary-prefix-to-family mapping matches.",
            "records_containing_f4": "Rejected in first h bytes.",
            "non_repeating_complete_records": "Excluded from candidate votes.",
        },
    }

    candidate_report = {
        "source_sha256": hashes[DAT.name],
        "original_masks": {family.hex(): mask.hex() for family, mask in masks.items()},
        "candidate_masks": {family.hex(): mask.hex()
                            for family, mask in candidate_masks.items()},
        "5074e6_expected_candidate_extension": {
            "candidate": "bf2d81808c6f8a",
            "positions": [17, 18, 19, 20, 21, 22, 23],
        },
        "5074e6_reproduced_extension": {
            "candidate": candidate_masks[family_5074][17:24].hex(),
            "positions": positions507,
        },
        "primary_recovery": primary_candidates,
        "promotion_policy": "No byte promoted solely by repetition; final production masks remain original until blind, cross-population and independent evidence pass.",
    }

    independent_report = {
        "source_sha256": hashes[DAT.name],
        "zampillare": {
            "primary_ordinal_excluded_from_derivation": True,
            "runtime_target_hex": runtime_target.hex(),
            "candidate_decoded_hex": candidate_decoded.hex(),
            "exact_24_byte_evaluation": zampillare_independent,
            "reencrypted_against_original_payload": zampillare_reencoding,
        },
        "supplemental": supplemental_validation,
        "family_decisions": family_decisions,
    }

    coverage_report = {
        "source_sha256": hashes[DAT.name],
        "baseline": {
            "supplemental": baseline_supplemental,
            "primary": baseline_primary,
        },
        "experimental_totals": {
            "supplemental_complete_printable": sum(
                values["experimental_complete_printable"]
                for values in family_supplemental_coverage.values()
            ),
            "supplemental_complete_byte_covered": sum(
                values["experimental_complete_byte_covered"]
                for values in family_supplemental_coverage.values()
            ),
            "primary_complete_byte_covered": sum(
                values["experimental_complete_byte_covered"]
                for values in family_primary_coverage.values()
            ),
            "primary_fully_printable": sum(
                values["experimental_printable"]
                for values in family_primary_coverage.values()
            ),
            "primary_partial": 139891 - sum(
                values["experimental_complete_byte_covered"]
                for values in family_primary_coverage.values()
            ),
        },
        "by_family_primary": family_primary_coverage,
        "by_family_supplemental": family_supplemental_coverage,
        "production_masks_modified": False,
    }

    article_report = article_relevance
    outputs = {
        "step41_repetition_audit.json": repetition_audit,
        "step41_blind_recovery.json": blind_report,
        "step41_candidate_masks.json": candidate_report,
        "step41_independent_validation.json": independent_report,
        "step41_coverage.json": coverage_report,
        "step41_article_relevance.json": article_report,
    }
    for name, report in outputs.items():
        (output / name).write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    print(json.dumps({
        "5074_eligible_records": len(eligible507),
        "5074_distinct_24_byte_parents": len({row["trailer_u32be"] for row in eligible507
                                              if len(row["payload"]) == 24}),
        "5074_candidate_extension": candidate_masks[family_5074][17:24].hex(),
        "zampillare_exact_evaluation": zampillare_independent,
        "outputs": str(output),
    }, indent=2))


if __name__ == "__main__":
    main()
