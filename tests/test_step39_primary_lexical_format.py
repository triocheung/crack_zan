"""Targeted tests for Step 39 primary Slot 7 lexical correspondence."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
SCRIPT = PROJECT / "scripts" / "step39_primary_lexical_format.py"
sys.path.insert(0, str(PROJECT / "scripts"))

from slot7_lexical import annotate_primary_body, primary_prefix_map
from step39_primary_lexical_format import (
    compare, comparison_status, decode_body, extract_first_field, mask_extension,
    reconstruct_envelope,
)


def comparison_row(ordinal, parent, data):
    marker, span, terminator, field = extract_first_field(data)
    return {
        "record_ordinal": ordinal, "trailer_u32be": parent, "source_offset": 100,
        "family_prefix": "010203", "first_marker": marker, "first_field_ascii": field,
        "first_field_payload_span": span, "first_field_terminator": terminator,
    }


class Step39BCorrection(unittest.TestCase):
    def test_single_byte_marker(self):
        self.assertEqual(extract_first_field(b"\xfeAbcde\xfe"), ("FE", (1, 6), 0xFE, "abcde"))

    def test_three_byte_marker_and_first_letter(self):
        field = b"\x53\x5f\xfeLibr\xaaare\xf4"
        expected = ("53_5F_FE", (3, 11), 0xF4, "librare")
        for require_marker in (True, False):
            with self.subTest(require_marker=require_marker):
                self.assertEqual(extract_first_field(field, require_marker=require_marker), expected)

    def test_both_terminators_and_unterminated_field(self):
        for terminator in (b"\xfe", b"\xf4"):
            field = extract_first_field(b"\xfeCasa" + terminator + b"ignored")
            self.assertEqual(field, ("FE", (1, 5), terminator[0], "casa"))
        self.assertEqual(extract_first_field(b"\xfeCasa"), ("FE", None, None, None))

    def test_missing_and_empty_targets_are_not_mismatches(self):
        row = comparison_row(1, 17, b"\xfeCasa\xfe")
        for targets in ({}, {17: set()}):
            report, _, mismatches = compare([row], targets, set(), keep_rows=True)
            self.assertEqual(report["classifications"]["missing_comparison_target"], 1)
            self.assertEqual(report["comparable_record_count"], 0)
            self.assertEqual(mismatches, [])

    def test_shifted_control_uses_identical_classification(self):
        rows = [
            comparison_row(1, 17, b"\xfeCasa\xfe"),
            comparison_row(2, 18, b"\xfeLibr\xf4"),
            comparison_row(3, 19, b"\xfeCasa"),
            comparison_row(4, 20, b"\xfeCas\xfe"),
            comparison_row(5, 21, b"Casa\xfe"),
            comparison_row(6, 22, b"\xfeCasa\xfe"),
            comparison_row(7, 23, b"\xfeCasa\xfe"),
        ]
        targets = {17: {"casa"}, 18: {"casa"}, 24: {"casa"}}
        direct, _, _ = compare(rows, targets, {22, 24})
        shifted, _, _ = compare(rows, {k + 100: v for k, v in targets.items()},
                                {22, 24, 124}, 100)
        self.assertEqual(direct["classifications"], shifted["classifications"])
        self.assertEqual(direct["classifications"], {
            "match": 1, "mismatch": 1, "missing_comparison_target": 1,
            "incomplete_or_unterminated": 1, "unsupported_initial_marker": 1,
            "ineligible_primary_spelling": 1, "excluded_validation": 1,
        })
        self.assertEqual(comparison_status(rows[-1], targets, {24}, 1),
                         "excluded_validation")

    def test_matched_selection_requires_successful_eligible_comparison(self):
        rows = [comparison_row(num, parent, b"\xfeCasa\xfe")
                for num, parent in enumerate((17, 18, 19, 20))]
        targets = {17: {"casa"}, 18: {"pare"}, 20: {"casa"}}
        _, matched, mismatches = compare(rows, targets, {20}, keep_rows=True)
        self.assertEqual(matched, [rows[0]])
        self.assertEqual([row["record_ordinal"] for row in mismatches], [1])

    def test_matched_spelling_cannot_extend_a_mask(self):
        masks = {b"\x01\x02\x03": b"\x99\x00"}
        row = comparison_row(1, 17, b"\xfeLib\xaa rare\xf4")
        row["body_hex"] = "0102031234567890abcdef"
        _, matched, _ = compare([row], {17: {"librare"}}, set(), keep_rows=True)
        family = mask_extension(masks, matched)["families"]["010203"]
        self.assertEqual(family["lexically_matched_rows"], 1)
        self.assertEqual(family["retained_mask_hex"], "9900")
        self.assertEqual(family["independent_position_verified_rows"], 0)
        self.assertEqual(family["added_positions"], [])

    def test_unknown_bytes_survive_complete_envelope_reconstruction(self):
        masks = {b"\x01\x02\x03": b"\xa7\xca"}
        prefix = b"\x01\x0a\x03"
        suffix = b"\x00\xff\xfe\xf4"
        body = prefix + b"\x59\x8b" + suffix
        row = decode_body(body, masks, primary_prefix_map(masks))
        self.assertIsNone(row["decoded_text"])
        self.assertEqual(row["unknown_bytes_hex"], suffix.hex())
        row.update(pad_hex="00", trailer_u32be=507)
        self.assertEqual(reconstruct_envelope(row, masks),
                         struct.pack("<H", len(body)) + body + b"\0" + struct.pack(">I", 507))


class PrimaryLexicalHelpers(unittest.TestCase):
    def test_primary_prefix_toggle_map(self):
        masks = {bytes.fromhex("0fffe8"): b"x" * 3,
                 bytes.fromhex("5074e6"): b"y" * 3}
        mapped = primary_prefix_map(masks)
        self.assertEqual(mapped[bytes.fromhex("0ff7e8")], bytes.fromhex("0fffe8"))
        self.assertEqual(mapped[bytes.fromhex("507ce6")], bytes.fromhex("5074e6"))

    def test_primary_round_trip_and_unknown_suffix(self):
        masks = {bytes.fromhex("18411a"): bytes.fromhex("302466eb")}
        body = bytes.fromhex("18491acef8058a")
        row = annotate_primary_body(body, masks)
        self.assertTrue(row["byte_round_trip"])
        self.assertEqual(row["family_prefix"], "18411a")
        self.assertEqual(row["prefix_hex"], "18491a")


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class PrimaryLexicalIntegration(unittest.TestCase):
    def test_reproduce_primary_counts_and_representatives(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory)
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--output-directory", str(output)],
                check=True, capture_output=True, text=True, encoding="utf-8",
            )
            report = json.loads((output / "step39b_primary_encoding.json").read_text(encoding="utf-8"))
            cross = json.loads((output / "step39b_cross_validation.json").read_text(encoding="utf-8"))
            self.assertEqual(report["primary_record_count"], 139891)
            self.assertEqual(report["decoded_initial_prefix_counts"]["FE"], 136068)
            self.assertEqual(report["decoded_initial_prefix_counts"]["53_5F_FE"], 3822)
            self.assertEqual(report["decoded_initial_prefix_counts"]["15"], 1)
            self.assertEqual(report["representatives"]["casa"]["decoded_prefix_hex"],
                             "fedc6361aa73bf61fedc63")
            self.assertEqual(report["representatives"]["libro"]["decoded_prefix_hex"],
                             "fedc6c69aa62726ffedc6c69aa6272")
            self.assertEqual(report["representatives"]["zampillare"]["decoded_prefix_hex"],
                             "fe7a616d70696c6c61aa7265fe7a616d70")
            self.assertGreater(cross["matched_record_count"], 60000)
            self.assertEqual(len(report["negative_cyclic_control"]["shifts"]), 15)
            self.check_exclusion_discrepancy(cross)
            self.assertEqual(report["source_envelope_round_trips"]["primary"],
                             report["primary_record_count"])
            for policy in (cross, cross["direct_target_policy"]):
                self.assertEqual(len(policy["mismatches"]), policy["mismatched_record_count"])

    def check_exclusion_discrepancy(self, cross):
        self.assertEqual(cross["additional_excluded_parents"], [50650])
        rows = cross["policy_differences"]
        self.assertEqual([row["record_ordinal"] for row in rows], [463889, 463890])
        for row in rows:
            self.assertEqual(row["candidate"], "librare")
            self.assertEqual(row["direct_target_status"], "match")
            self.assertEqual(row["preferred_status"], "excluded_validation")
            self.assertIn((1157922, "librare"),
                          {(item["supplemental_ordinal"], item["supplemental_spelling"])
                           for item in row["eligible_supplemental_rows"]})
        references = {
            row["query"] for row in cross["verified_positive_supplemental_postings"]
            if (row["supplemental_ordinal"], row["primary_ordinal"]) == (734204, 50650)
        }
        self.assertEqual(references, {"libro", "librino"})
        direct = cross["direct_target_policy"]
        for key in ("comparable_record_count", "matched_record_count"):
            self.assertEqual(direct[key] - cross[key], len(rows))
        self.assertEqual(direct["distinct_primary_parents_with_matches"]
                         - cross["distinct_primary_parents_with_matches"], 1)

    def test_cli_primary_record_round_trip_and_exception(self):
        casa = subprocess.run(
            [sys.executable, "-B", str(PROJECT / "scripts" / "zing_dat.py"),
             "slot7-primary", "--first", "532412", "--count", "1"],
            check=True, capture_output=True, text=True, encoding="utf-8",
        )
        row = json.loads(casa.stdout)
        self.assertEqual(row["primary_frame"]["ordinal"], 15690)
        self.assertEqual(row["decoded_prefix_hex"], "fedc6361aa73bf61fedc63")


if __name__ == "__main__":
    unittest.main()
