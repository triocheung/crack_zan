"""Targeted tests for Step 40 runtime and Slot 7 correspondence."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
SCRIPT = PROJECT / "scripts" / "step40_runtime_lexical_correspondence.py"


class Step40RuntimeHelpers(unittest.TestCase):
    def test_ra_suffix_and_record_lengths(self):
        export = json.loads(
            (PROJECT / "exports/zampillare_runtime_rendering.json").read_text(encoding="utf-8")
        )
        markup = export["annotated_runtime_spans"][0]["markup"]
        raw = markup.encode("cp1252")
        span = raw[81:105]
        self.assertEqual(
            span.hex(),
            "fe7a616d70696c6c61aa7265fe7a616d70696c6c61aa7265",
        )
        self.assertEqual(len(span), 24)
        self.assertEqual(
            export["annotated_runtime_spans"][0]["sha256"],
            "75ac45cd646962c2b153d427e21e590db18476227b8b6559baba0ee9a6429b06",
        )

    def test_record_and_payload_lengths_match(self):
        report = json.loads(
            (PROJECT / "results/step39b_primary_encoding.json").read_text(encoding="utf-8")
        )
        row = report["representatives"]["zampillare"]
        self.assertEqual(row["slot7_record_ordinal"], 518205)
        self.assertEqual(row["primary_ordinal"], 101992)
        self.assertEqual(row["source_offset"], 420460817)
        self.assertEqual(row["body_length"], 27)
        self.assertEqual(row["family_prefix"], "5074e6")
        self.assertEqual(row["primary_prefix"], "507ce6")
        self.assertEqual(len(bytes.fromhex(row["decoded_prefix_hex"])), 17)
        self.assertEqual(len(bytes.fromhex(row["unknown_bytes_hex"])), 7)

    def test_prefix_toggle_and_ra_ri_status(self):
        report = json.loads(
            (PROJECT / "results/step40_prefix_hypotheses.json").read_text(encoding="utf-8")
        )
        pair = next(row for row in report["paired_families"]
                    if row["supplemental_family"] == "5074e6")
        self.assertEqual(pair["primary_family"], "507ce6")
        self.assertEqual(pair["xor_difference_hex"], "0008")
        self.assertEqual(report["ra_hypothesis"]["independent_format_evidence"], 1)
        self.assertEqual(report["ri_hypothesis"]["independent_format_evidence"], 0)


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class Step40Integration(unittest.TestCase):
    def test_regenerate_all_step40_reports(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory)
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--output-directory", str(output)],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            names = (
                "step40_runtime_correspondence.json",
                "step40_prefix_hypotheses.json",
                "step40_field_structure.json",
                "step40_mask_validation.json",
                "step40_article_relevance.json",
            )
            reports = {
                name: json.loads((output / name).read_text(encoding="utf-8"))
                for name in names
            }
            runtime = reports["step40_runtime_correspondence.json"]["zampillare_runtime"]
            self.assertEqual(runtime["annotated_span_sha256"],
                             "75ac45cd646962c2b153d427e21e590db18476227b8b6559baba0ee9a6429b06")
            self.assertEqual(runtime["lt_command_half_open_span"], [74, 106])
            self.assertEqual(runtime["argument_exact_source_interval"], [81, 105])
            self.assertEqual(runtime["record"]["known_matching_bytes"], 17)
            self.assertEqual(runtime["record"]["contradictory_bytes"], 0)
            self.assertEqual(runtime["record"]["unknown_bytes"], 7)
            self.assertEqual(len(runtime["other_equally_strong_candidates"]), 1)
            mask = reports["step40_mask_validation.json"]
            self.assertEqual(mask["candidate_mask_bytes_hex"], "bf2d81808c6f8a")
            self.assertEqual(mask["independent_confirmation_count"], 0)
            self.assertFalse(mask["production_decoder_modified"])


if __name__ == "__main__":
    unittest.main()
