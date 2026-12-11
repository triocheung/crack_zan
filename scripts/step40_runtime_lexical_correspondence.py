"""Step 40 runtime lexical correspondence and mask-extension audit."""

import argparse
import hashlib
import json
import mmap
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

from slot7_lexical import primary_prefix_map, xor_bytes
from step09a_inspect_regions import ROOT
from step20_second_index import frame_metadata
from step39_primary_lexical_format import MARKERS, extract_first_field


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


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def load_gzip_rows(path):
    import gzip
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        text = stream.read()
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        while position < len(text) and text[position] in " \t\r\n,[":
            position += 1
        if position >= len(text):
            return
        if text[position] == "]":
            return
        value, position = decoder.raw_decode(text, position)
        yield value


def cp1252_span(markup, start, end):
    raw = markup.encode("cp1252")
    return raw[start:end]


def command_inventory():
    records = []
    names = ("zampillare_runtime_rendering.json", "libro_runtime_rendering.json",
             "casa_runtime_rendering.json", "zampillare_annotated_parsed.json",
             "zampillare_rendering_parsed.json", "libro_rendering_parsed.json")
    for name in names:
        path = ROOT / "exports" / name
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        artifact_sha = sha256(path)
        marked_up = data.get("annotated_runtime_spans", [{}])[0].get("markup")
        if marked_up is None:
            marked_up = data.get("markup")
        if marked_up is None:
            fragments = data.get("fragments", [])
            for fragment in fragments:
                marked_up = fragment.get("markup")
                if marked_up:
                    records.extend(parse_markup_commands(
                        marked_up, str(path), artifact_sha,
                        fragment.get("field"), data.get("headword"),
                    ))
            continue
        records.extend(parse_markup_commands(
            marked_up, str(path), artifact_sha,
            "runtime_span", data.get("headword"),
        ))
    return deduplicate_commands(records)


def parse_markup_commands(markup, source, sha, field, article):
    raw = markup.encode("cp1252")
    records = []
    for match in re.finditer(r"\{([^{}]*)\}", markup):
        start_raw = len(markup[:match.start()].encode("cp1252"))
        end_raw = len(markup[:match.end()].encode("cp1252"))
        pieces = match.group(1).split("|")
        name = pieces[0]
        args = pieces[1:]
        if name not in ("lt", "lh", "RA_", "RI_", "FE", "F4"):
            continue
        argument = "|".join(args)
        records.append({
            "source_artifact": str(Path(source).relative_to(ROOT)).replace("\\", "/"),
            "source_sha256": sha,
            "article_headword": article,
            "article_field": field,
            "command_type": name,
            "source_byte_span": [start_raw, end_raw],
            "raw_cp1252_hex": cp1252_span(markup, start_raw, end_raw).hex(),
            "argument_text": argument,
            "argument_length": len(argument.encode("cp1252")),
            "raw_arguments": args,
            "complete_or_partial": "complete" if len(args) <= 1 or args[0] else "partial",
        })
    return records


def deduplicate_commands(records):
    seen = set()
    result = []
    for row in records:
        key = (row["source_artifact"], row["source_byte_span"][0],
               row["source_byte_span"][1], row["command_type"], row["argument_text"])
        if key not in seen:
            seen.add(key)
            result.append(row)
    return result


def decode_primary(body, masks):
    prefix = body[:3]
    family = primary_prefix_map(masks).get(prefix)
    if family is None:
        return None
    payload = body[3:]
    mask = masks[family]
    known_length = min(len(payload), len(mask))
    known = xor_bytes(payload[:known_length], mask[:known_length])
    unknown = payload[known_length:]
    return family, mask, known, unknown


def field_stats(primary_rows):
    counts = Counter()
    examples = {"multiple_fe": [], "complete_second": [], "partial_second": [],
                "f4_digits": [], "fe_marker_fe": [], "53_5f_fe": [],
                "15_exception": []}
    fe_positions_all = Counter()
    exact_first_second = 0
    alternatives = 0
    for row in primary_rows:
        data = bytes.fromhex(row["decoded_prefix_hex"])
        marker = row["first_marker"]
        if marker == "53_5F_FE":
            counts["records_beginning_53_5F_FE"] += 1
            examples["53_5f_fe"].append({
                "record_ordinal": row["record_ordinal"],
                "source_offset": row["source_offset"],
                "primary_ordinal": row["trailer_u32be"],
            }) if len(examples["53_5f_fe"]) < 20 else None
        if marker == "15":
            counts["records_beginning_15"] += 1
            examples["15_exception"].append({
                "record_ordinal": row["record_ordinal"],
                "source_offset": row["source_offset"],
                "primary_ordinal": row["trailer_u32be"],
                "decoded_prefix_hex": row["decoded_prefix_hex"],
            }) if len(examples["15_exception"]) < 20 else None

        fe_positions = [i for i, byte in enumerate(data) if byte == 0xFE]
        fe_positions_all.update(fe_positions)
        if len(fe_positions) > 1:
            counts["records_with_multiple_FE_boundaries"] += 1
            if len(examples["multiple_fe"]) < 20:
                examples["multiple_fe"].append({
                    "record_ordinal": row["record_ordinal"],
                    "source_offset": row["source_offset"],
                    "primary_ordinal": row["trailer_u32be"],
                    "fe_positions": fe_positions,
                    "decoded_prefix_hex": data.hex(),
                })
            first = fe_positions[0]
            second = fe_positions[1]
            first_end = next((i for i in range(first + 1, len(data))
                              if data[i] in (0xFE, 0xF4)), len(data))
            second_end = next((i for i in range(second + 1, len(data))
                               if data[i] in (0xFE, 0xF4)), len(data))
            first_field = data[first + 1:first_end]
            second_field = data[second + 1:second_end]
            if second_end < len(data) or second_field:
                counts["records_with_second_FE_field"] += 1
                if first_field and second_field and first_field == second_field:
                    counts["exact_first_second_field_repetition"] += 1
                    exact_first_second += 1
            if second_end < len(data) and any(
                    data[i] in (0xFE, 0xF4) for i in range(second + 1, len(data))
            ):
                counts["complete_second_fields"] += 1
                if len(examples["complete_second"]) < 20:
                    examples["complete_second"].append({
                        "record_ordinal": row["record_ordinal"],
                        "first_field_hex": first_field.hex(),
                        "second_field_hex": second_field.hex(),
                        "second_field_exact_equal": first_field == second_field,
                    })
            else:
                counts["partial_covered_second_fields"] += 1
                if len(examples["partial_second"]) < 20:
                    examples["partial_second"].append({
                        "record_ordinal": row["record_ordinal"],
                        "first_field_hex": first_field.hex(),
                        "second_field_hex": second_field.hex(),
                        "second_field_exact_equal": first_field == second_field,
                    })

        for i in range(len(data) - 1):
            if data[i] == 0xF4:
                tail = data[i + 1:]
                digit_prefix = bytes(byte for byte in tail if 48 <= byte <= 57)
                if digit_prefix:
                    counts["records_F4_followed_by_digits"] += 1
                    if len(examples["f4_digits"]) < 20:
                        examples["f4_digits"].append({
                            "record_ordinal": row["record_ordinal"],
                            "source_offset": row["source_offset"],
                            "position": i,
                            "following_hex": tail[:16].hex(),
                        })
                    break

        if data.startswith(b"\x53\x5f\xfe"):
            counts["raw_decoded_marker_53_5F_FE"] += 1
        if len(data) > 1 and data[1] == 0xFE:
            alternatives += 1

    return {
        "primary_record_count": len(primary_rows),
        "counts": dict(counts),
        "multiple_FE_position_frequency": dict(sorted(
            (str(position), count) for position, count in fe_positions_all.items()
        )),
        "examples": examples,
        "exact_first_second_field_repetition_count": exact_first_second,
        "interpretation_limit": "Control-byte roles remain unresolved; counts do not infer accent, stress or phonetic meaning.",
    }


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

    zamp_path = ROOT / "exports/zampillare_runtime_rendering.json"
    zamp = json.loads(zamp_path.read_text(encoding="utf-8"))
    annotated = zamp["annotated_runtime_spans"][0]["markup"]
    annotated_bytes = annotated.encode("cp1252")
    annotated_sha = sha256(zamp_path)
    lt_start = annotated_bytes.find(b"{lt|RA_")
    lt_end = annotated_bytes.find(b"}", lt_start) + 1
    suffix = annotated_bytes[lt_start + 7:lt_end - 1]
    if lt_start < 0 or suffix.hex() != "fe7a616d70696c6c61aa7265fe7a616d70696c6c61aa7265":
        raise ValueError("Zampillare RA lt command did not match the verified suffix")

    primary_rows = []
    supplemental_rows = []
    family_prefix_pairs = []
    same_family_candidates = []
    with DAT.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        offsets, classes = frame_metadata(db)
        slot7_path = ROOT / "exports/slot7_records.json.gz"
        for row in load_gzip_rows(slot7_path):
            ordinal = row["record_ordinal"]
            if ordinal > SUPPLEMENTAL_LAST:
                break
            body = bytes.fromhex(row["body_hex"])
            if SUPPLEMENTAL_FIRST <= ordinal <= SUPPLEMENTAL_LAST:
                prefix = body[:3]
                if prefix in masks:
                    payload = body[3:]
                    known = xor_bytes(payload[:len(masks[prefix])], masks[prefix][:len(payload)])
                    supplemental_rows.append({
                        **row, "family_prefix": prefix.hex(), "payload_length": len(payload),
                        "decoded_known_hex": known.hex(),
                    })
            if PRIMARY_FIRST <= ordinal <= PRIMARY_LAST:
                decoded = decode_primary(body, masks)
                if decoded:
                    family, mask, known, unknown = decoded
                    marker, span, terminator, candidate = extract_first_field(known)
                    primary_rows.append({
                        **row,
                        "family_prefix": family.hex(),
                        "primary_prefix": body[:3].hex(),
                        "decoded_prefix_hex": known.hex(),
                        "unknown_bytes_hex": unknown.hex(),
                        "first_marker": marker,
                        "first_field_payload_span": span,
                        "first_field_terminator": terminator,
                        "first_field_ascii": candidate,
                    })

        if len(primary_rows) != PRIMARY_LAST - PRIMARY_FIRST + 1:
            raise ValueError("Primary block incomplete")
        if len(supplemental_rows) != SUPPLEMENTAL_LAST - SUPPLEMENTAL_FIRST + 1:
            raise ValueError("Supplemental block incomplete")

        zamp_primary = next(row for row in primary_rows if row["trailer_u32be"] == 101992)
        zamp_payload = bytes.fromhex(zamp_primary["body_hex"])[3:]
        known_target = suffix[:17]
        known_record = bytes.fromhex(zamp_primary["decoded_prefix_hex"])
        if known_record != known_target:
            raise ValueError("Zampillare runtime target and record known bytes differ")
        target_tail = suffix[17:]
        candidate_mask_tail = xor_bytes(zamp_payload[17:24], target_tail)
        candidate_mask_full = bytearray(masks[bytes.fromhex("5074e6")])
        candidate_mask_full.extend(candidate_mask_tail)

        candidates = []
        for row in primary_rows:
            if row["family_prefix"] != "5074e6":
                continue
            known = bytes.fromhex(row["decoded_prefix_hex"])
            payload_length = len(bytes.fromhex(row["body_hex"])[3:])
            if len(suffix) != payload_length:
                continue
            target_agreement = sum(a == b for a, b in zip(known, suffix))
            contradiction = sum(a != b for a, b in zip(known, suffix)
                                if a is not None and b is not None)
            if target_agreement == len(known) and contradiction == 0:
                candidates.append({
                    "record_ordinal": row["record_ordinal"],
                    "primary_ordinal": row["trailer_u32be"],
                    "source_offset": row["source_offset"],
                    "payload_length": payload_length,
                    "known_matching_bytes": target_agreement,
                    "contradictory_bytes": contradiction,
                    "unknown_bytes": len(suffix) - len(known),
                    "same_payload_length": len(suffix) == payload_length,
                })
        same_family_candidates = candidates

    for family in sorted(masks):
        primary = bytes((family[0], family[1] ^ 0x08, family[2]))
        family_prefix_pairs.append({
            "supplemental_family": family.hex(),
            "primary_family": primary.hex(),
            "xor_difference_hex": "0008",
            "three_byte_relationship": "Second byte toggled by 0x08",
        })

    runtime_commands = command_inventory()
    lt_ra = next((row for row in runtime_commands
                  if row["command_type"] == "lt"
                  and row["source_artifact"] == "exports/zampillare_runtime_rendering.json"
                  and row["argument_text"].startswith("RA_")), None)
    if lt_ra:
        lt_ra.update({
            "associated_article_ordinal": 101992,
            "slot7_record_ordinal": 518205,
            "known_matching_byte_count": 17,
            "contradictory_byte_count": 0,
            "unknown_byte_count": 7,
            "candidate_slot7_matches": same_family_candidates,
        })

    correspondence = {
        "step": "40",
        "source_hashes": hashes,
        "zampillare_runtime": {
            "source_artifact": "exports/zampillare_runtime_rendering.json",
            "source_sha256": sha256(zamp_path),
            "annotated_span_sha256": zamp["annotated_runtime_spans"][0]["sha256"],
            "annotated_span_byte_length": len(annotated_bytes),
            "lt_command_half_open_span": [lt_start, lt_end],
            "argument_prefix_span": [lt_start + 7, lt_end - 1],
            "argument_exact_source_interval": [81, 105],
            "cp1252_argument_hex": suffix.hex(),
            "argument_length": len(suffix),
            "record": {
                "slot7_record_ordinal": zamp_primary["record_ordinal"],
                "primary_article_ordinal": zamp_primary["trailer_u32be"],
                "source_offset": zamp_primary["source_offset"],
                "body_length": zamp_primary["body_length"],
                "family_prefix": zamp_primary["family_prefix"],
                "primary_prefix": zamp_primary["primary_prefix"],
                "existing_known_prefix_hex": zamp_primary["decoded_prefix_hex"],
                "unknown_suffix_hex": zamp_primary["unknown_bytes_hex"],
                "payload_length": len(bytes.fromhex(zamp_primary["body_hex"])[3:]),
                "known_matching_bytes": 17,
                "contradictory_bytes": 0,
                "unknown_bytes": 7,
            },
            "other_equally_strong_candidates": same_family_candidates,
        },
        "runtime_argument_inventory": runtime_commands,
    }

    prefix_report = {
        "step": "40",
        "source_sha256": hashes[DAT.name],
        "ra_hypothesis": {
            "ascii_hex": "52415f",
            "status": "direct runtime evidence in zampillare",
            "independent_format_evidence": 1,
        },
        "ri_hypothesis": {
            "ascii_hex": "52495f",
            "status": "not established; no independent RI_ runtime argument found",
            "independent_format_evidence": 0,
        },
        "xor_difference": "000800",
        "paired_families": family_prefix_pairs,
        "classification": "All observed 0x08 relationships are prefix-family evidence only; plaintext semantics are not established.",
        "negative_controls": "Matching XOR differences are insufficient to identify either plaintext prefix.",
    }

    field_report = field_stats(primary_rows)
    field_report["control_byte_inventory"] = {
        "AA": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xAA) for row in primary_rows),
        "AB": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xAB) for row in primary_rows),
        "BC": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xBC) for row in primary_rows),
        "BD": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xBD) for row in primary_rows),
        "BF": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xBF) for row in primary_rows),
        "DC": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xDC) for row in primary_rows),
        "D8": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xD8) for row in primary_rows),
        "FE": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xFE) for row in primary_rows),
        "F4": sum(bytes.fromhex(row["decoded_prefix_hex"]).count(0xF4) for row in primary_rows),
    }
    field_report["zampillare_observation"] = {
        "displayed_spelling": zamp["displayed_spelling"],
        "record_decoded_known_hex": zamp_primary["decoded_prefix_hex"],
        "AA_position": 10,
        "AA_in_record_hex": "aa",
        "accent_semantics": "Not assigned; AA is an encoded byte whose relation to a printed accent is unresolved.",
    }

    family = bytes.fromhex("5074e6")
    baseline_mask = masks[family]
    candidate_extension = candidate_mask_full
    mask_report = {
        "step": "40",
        "baseline_family": "5074e6",
        "baseline_mask_hex": baseline_mask.hex(),
        "candidate_positions": [17, 18, 19, 20, 21, 22, 23],
        "candidate_mask_bytes_hex": candidate_mask_full[17:].hex(),
        "candidate_full_mask_hex": candidate_mask_full.hex(),
        "candidate_payload_xor_target_hex": xor_bytes(zamp_payload[:24], suffix).hex(),
        "evidence_level": "Candidate bytes supported by one plaintext source",
        "independent_confirmation_count": 0,
        "existing_validated_mask_bytes": "preserved without modification",
        "production_decoder_modified": False,
        "classifications": [],
        "partition_method": "Normalized spelling and primary parent; not used for promotion because there is no second plaintext source.",
    }

    for block_name, rows, prefix in (
        ("supplemental", supplemental_rows, family),
        ("primary", primary_rows, bytes.fromhex("507ce6")),
    ):
        baseline_complete = 0
        candidate_complete = 0
        candidate_printable = 0
        for row in rows:
            if block_name == "supplemental":
                payload = bytes.fromhex(row["body_hex"])[3:]
                if row["family_prefix"] != family.hex():
                    continue
            else:
                payload = bytes.fromhex(row["body_hex"])[3:]
                if row["primary_prefix"] != "507ce6":
                    continue
            baseline = xor_bytes(payload[:len(baseline_mask)], baseline_mask[:len(payload)])
            baseline_complete += len(baseline) == len(payload) and len(payload) <= len(baseline_mask)
            if len(payload) <= len(candidate_extension):
                candidate_known = xor_bytes(payload, candidate_extension[:len(payload)])
                candidate_complete += len(candidate_known) == len(payload)
                try:
                    candidate_printable += candidate_known.decode("cp1252").isprintable()
                except UnicodeDecodeError:
                    pass
        mask_report["classifications"].append({
            "block": block_name,
            "family": prefix.hex(),
            "baseline_completely_masked": baseline_complete,
            "candidate_completely_masked": candidate_complete,
            "candidate_printable_outputs": candidate_printable,
            "hypothetical_coverage_improvement": candidate_complete - baseline_complete,
        })

    article = {
        "step": "40",
        "zampillare": {
            "stored_primary_slot7_record": zamp_primary["record_ordinal"],
            "stored_primary_article_ordinal": zamp_primary["trailer_u32be"],
            "stored_primary_frame_offset": 470247094,
            "stored_article_payload_length": 534,
            "annotated_runtime_length": 1540,
            "rendered_runtime_length": 1216,
            "stored_payload_to_markup_relationship": "unverified",
        },
        "representation_classes": {
            "stored_navigation_keys": "Slot 7 prefix/payload and trailer evidence",
            "stored_lexical_record_bodies": "Verified under 16 Slot 7 mask families",
            "annotated_markup_arguments": "Independent runtime CP1252 markup commands",
            "article_payload_bytes": "534-byte frame payload remains unidentified",
            "rendered_article_content": "1216-byte stripped runtime rendering",
        },
        "strongest_evidence_supported_next_experiment": (
            "Obtain an authorized intermediate zampillare frame-to-markup trace or "
            "first-stage sample; identify the exact producer of the 1540-byte annotated "
            "buffer and hold out libro as an unrelated second article."
        ),
        "negative": "Matching the RA_ navigation argument does not establish a shared article-payload XOR mask.",
    }

    outputs = {
        "step40_runtime_correspondence.json": correspondence,
        "step40_prefix_hypotheses.json": prefix_report,
        "step40_field_structure.json": field_report,
        "step40_mask_validation.json": mask_report,
        "step40_article_relevance.json": article,
    }
    for name, report in outputs.items():
        (output / name).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")

    print(json.dumps({
        "primary_records": len(primary_rows),
        "supplemental_records": len(supplemental_rows),
        "runtime_commands": len(runtime_commands),
        "zampillare_candidates": len(same_family_candidates),
        "candidate_mask_tail_hex": candidate_mask_full[17:].hex(),
        "output_directory": str(output),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
