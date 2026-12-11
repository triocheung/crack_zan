"""Test Slot 7 lexical-key candidates without modifying the DAT.

The input anchors come from independently decoded bucket-A sparse keys.  A
length match is evidence for a candidate association, not proof that a Slot 7
body contains that key.  Raw bodies and derived XOR pads are preserved so the
negative encoding tests can be audited.
"""

import argparse
import gzip
import hashlib
import json
import mmap
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT
from step12_trace_lexical_postings import learn_masks, load_buckets

EXPECTED_DAT_SHA256 = "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962"
SLOT7_ORDINALS = 728892


def xor_bytes(first, second):
    return bytes(a ^ b for a, b in zip(first, second))


def pad_for(body, key, offset=0, reverse=False, chaining="none"):
    """Return a candidate pad for exactly one projected plaintext key."""
    if offset < 0 or offset + len(key) > len(body):
        raise ValueError("Projected key lies outside the body")
    plain = key[::-1] if reverse else key
    result = bytearray()
    for index, value in enumerate(plain):
        at = offset + index
        pad = body[at] ^ value
        if chaining == "previous_plaintext":
            pad ^= plain[index - 1] if index else 0
        elif chaining == "next_plaintext":
            pad ^= plain[index + 1] if index + 1 < len(plain) else 0
        elif chaining == "previous_ciphertext":
            pad ^= body[at - 1] if at else 0
        elif chaining == "next_ciphertext":
            pad ^= body[at + 1] if at + 1 < len(body) else 0
        elif chaining != "none":
            raise ValueError(f"Unknown chaining mode: {chaining}")
        result.append(pad)
    return bytes(result)


def reuse_summary(values):
    counts = Counter(values)
    return {
        "values": len(values),
        "unique": len(counts),
        "reuse_excess": sum(count - 1 for count in counts.values()),
        "multiplicity_histogram": dict(sorted(Counter(counts.values()).items())),
    }


def crc16(data, polynomial, initial, reflected, final_xor):
    value = initial
    if reflected:
        for byte in data:
            value ^= byte
            for _ in range(8):
                value = (value >> 1) ^ polynomial if value & 1 else value >> 1
    else:
        for byte in data:
            value ^= byte << 8
            for _ in range(8):
                value = ((value << 1) ^ polynomial) & 0xFFFF if value & 0x8000 else (value << 1) & 0xFFFF
    return value ^ final_xor


CRC16_MODELS = {
    "ccitt_false": (0x1021, 0xFFFF, False, 0),
    "xmodem": (0x1021, 0, False, 0),
    "x25": (0x8408, 0xFFFF, True, 0xFFFF),
    "kermit": (0x8408, 0, True, 0),
    "modbus": (0xA001, 0xFFFF, True, 0),
    "arc": (0xA001, 0, True, 0),
}


def load_anchors(path):
    anchors = json.loads(path.read_text(encoding="utf-8"))
    watched = defaultdict(dict)
    seen = set()
    for anchor in anchors:
        key = bytes.fromhex(anchor["lemma_key_hex"])
        for posting in anchor["postings"]:
            identity = (anchor["lexical_offset"], posting["content_ordinal"])
            if identity in seen:
                continue
            seen.add(identity)
            watched[posting["content_ordinal"]][key] = {
                "lemma_key": anchor["lemma_key"],
                "lemma_key_hex": anchor["lemma_key_hex"],
                "lexical_offset": anchor["lexical_offset"],
            }
    return anchors, watched


def candidate_row(record, key, anchor):
    body = bytes.fromhex(record["body_hex"])
    if len(body) != len(key) + 2:
        raise ValueError("Candidate requires the key-length-plus-two envelope")
    return {
        **anchor,
        "record_ordinal": record["record_ordinal"],
        "source_offset": record["source_offset"],
        "content_ordinal": record["content_ordinal"],
        "content_offset": record["content_offset"],
        "body_length": len(body),
        "body_hex": record["body_hex"],
        "prefix_two_bytes_hex": body[:2].hex(),
        "suffix_two_bytes_hex": body[-2:].hex(),
        "pad_key_at_0_hex": pad_for(body, key).hex(),
        "pad_key_at_2_hex": pad_for(body, key, offset=2).hex(),
    }


def collect_candidates(records, watched, holdout_target=None, holdout_key=None):
    candidates = []
    holdout = []
    seen = set()
    holdout_seen = set()
    for record in records:
        target = record["content_ordinal"]
        body = bytes.fromhex(record["body_hex"])
        if target in watched:
            for key, anchor in watched[target].items():
                if len(body) != len(key) + 2:
                    continue
                identity = (anchor["lexical_offset"], record["record_ordinal"], target)
                if identity not in seen:
                    candidates.append(candidate_row(record, key, anchor))
                    seen.add(identity)
        if (target == holdout_target and holdout_key is not None and len(body) == len(holdout_key) + 2
                and record["record_ordinal"] not in holdout_seen):
            holdout.append(candidate_row(record, holdout_key, {
                "lemma_key": holdout_key.decode("cp1252"),
                "lemma_key_hex": holdout_key.hex(),
                "lexical_offset": None,
            }))
            holdout_seen.add(record["record_ordinal"])
    return candidates, holdout


def encoding_summary(candidates, masks):
    summary = {}
    for offset in (0, 2):
        for reverse in (False, True):
            values = []
            known_mask_matches = 0
            for row in candidates:
                body = bytes.fromhex(row["body_hex"])
                key = bytes.fromhex(row["lemma_key_hex"])
                plain = key[::-1] if reverse else key
                values.append(pad_for(body, key, offset=offset, reverse=reverse))
                encrypted = body[offset:offset + len(key)]
                known_mask_matches += any(
                    len(mask) >= len(key) and xor_bytes(plain, mask) == encrypted
                    for mask in masks.values()
                )
            summary[f"offset_{offset}_{'reversed' if reverse else 'identity'}"] = {
                **reuse_summary(values),
                "exact_slot2_mask_matches": known_mask_matches,
            }
    for mode in ("previous_plaintext", "next_plaintext", "previous_ciphertext", "next_ciphertext"):
        values = [
            pad_for(bytes.fromhex(row["body_hex"]), bytes.fromhex(row["lemma_key_hex"]), chaining=mode)
            for row in candidates
        ]
        summary[f"adjusted_{mode}"] = reuse_summary(values)
    pads = [bytes.fromhex(row["pad_key_at_0_hex"]) for row in candidates]
    for width in (2, 3, 4, 6, 8):
        summary[f"identity_prefix_{width}"] = reuse_summary([pad[:width] for pad in pads if len(pad) >= width])
        summary[f"identity_suffix_{width}"] = reuse_summary([pad[-width:] for pad in pads if len(pad) >= width])
    return summary


def checksum_summary(candidates):
    result = {}
    for name, parameters in CRC16_MODELS.items():
        matches = Counter()
        for row in candidates:
            key = bytes.fromhex(row["lemma_key_hex"])
            value = crc16(key, *parameters)
            prefix = int(row["prefix_two_bytes_hex"], 16)
            suffix = int(row["suffix_two_bytes_hex"], 16)
            swapped = int.from_bytes(value.to_bytes(2, "big"), "little")
            matches["prefix"] += value == prefix
            matches["suffix"] += value == suffix
            matches["prefix_byte_swapped"] += swapped == prefix
            matches["suffix_byte_swapped"] += swapped == suffix
        result[name] = dict(matches)
    return result


def slot6_pair_summary(path):
    rows = json.loads(path.read_text(encoding="utf-8"))
    differences = [bytes.fromhex(row["pairwise_xor_hex"]) for row in rows]
    by_first_byte = defaultdict(set)
    for difference in differences:
        by_first_byte[difference[0]].add(difference)
    return {
        "pairs": len(rows),
        "identical_bodies": sum(row["equal_body"] for row in rows),
        "unique_full_pairwise_xor": len(set(differences)),
        "unique_first_xor_byte": len(by_first_byte),
        "first_bytes_with_multiple_full_streams": {
            f"{value:02x}": len(streams) for value, streams in sorted(by_first_byte.items()) if len(streams) > 1
        },
        "interpretation_limit": (
            "The linked sparse and dense bodies have equal lengths but are not independently verified "
            "to represent the same plaintext; pairwise XOR is not a proven pad difference."
        ),
    }


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def analyse(args):
    anchors, watched = load_anchors(args.lemma_anchors)
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        masks = learn_masks(db, load_buckets(db))
    holdout_key = b"zampillare"
    with gzip.open(args.slot7, "rt", encoding="utf-8") as stream:
        records = (json.loads(line.rstrip().rstrip(",")) for line in stream if line.startswith("{"))
        candidates, holdout = collect_candidates(records, watched, 101992, holdout_key)
    by_key = defaultdict(set)
    for row in candidates:
        by_key[row["lemma_key_hex"]].add((row["record_ordinal"], row["content_ordinal"], row["body_hex"]))
    return {
        "step": 38,
        "scope": "Slot 7 lexical encoding candidates and bounded negative controls",
        "source": {"path": str(args.source), "sha256": sha256(args.source)},
        "inputs": {
            "lemma_anchors": len(anchors),
            "watched_content_targets": len(watched),
            "slot7_record_total": SLOT7_ORDINALS,
            "slot2_mask_count": len(masks),
        },
        "candidate_summary": {
            "length_rule": "slot7_body_bytes == cp1252_lemma_key_bytes + 2",
            "distinct_candidate_pairs": len(candidates),
            "distinct_slot7_records": len({row["record_ordinal"] for row in candidates}),
            "keys_with_multiple_candidate_records": sum(len(rows) > 1 for rows in by_key.values()),
            "association_warning": "Length and target agreement do not independently verify the body plaintext.",
        },
        "encoding_tests": encoding_summary(candidates, masks),
        "crc16_tests": checksum_summary(candidates),
        "slot6_pairs": slot6_pair_summary(args.slot6),
        "zampillare_holdout": {
            "content_ordinal": 101992,
            "key": holdout_key.decode("ascii"),
            "candidate_records": holdout,
            "exact_slot2_mask_matches": sum(
                any(len(mask) >= len(holdout_key) and xor_bytes(holdout_key, mask) ==
                    bytes.fromhex(row["body_hex"])[:len(holdout_key)] for mask in masks.values())
                for row in holdout
            ),
        },
        "conclusion": (
            "The candidate associations and two-byte length surplus are reproducible, but no Slot 7 "
            "plaintext decoder is validated. Reuse of the 16 Slot 2 masks and the tested static/chained "
            "pad projections are rejected for this candidate set."
        ),
        "candidates": candidates,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--slot7", type=Path, default=ROOT / "exports/slot7_records.json.gz")
    parser.add_argument("--slot6", type=Path, default=ROOT / "exports/slot6_records.json")
    parser.add_argument("--lemma-anchors", type=Path, default=ROOT / "exports/lemma_field_anchors.json")
    parser.add_argument("--output", type=Path, default=ROOT / "results/step38_two_byte_controls.json")
    args = parser.parse_args()
    if sha256(args.source) != EXPECTED_DAT_SHA256:
        parser.error("Source DAT SHA-256 does not match the verified input")
    report = analyse(args)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "candidates"}, indent=2))


if __name__ == "__main__":
    main()
