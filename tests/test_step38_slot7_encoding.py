"""Unit and read-only integration tests for the Step 38 Slot 7 probe."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
SCRIPT = PROJECT / "scripts/step38_slot7_encoding.py"
sys.path.insert(0, str(PROJECT / "scripts"))

from step38_slot7_encoding import candidate_row, collect_candidates, pad_for, reuse_summary


class Slot7EncodingHelpers(unittest.TestCase):
    def test_projected_pads_and_candidate_envelope(self):
        key = b"abc"
        body = b"XY" + bytes(value ^ 0x55 for value in key)
        self.assertEqual(pad_for(body, key, offset=2), b"\x55" * 3)
        self.assertEqual(pad_for(body, key[::-1], offset=2, reverse=True), b"\x55" * 3)
        record = {
            "record_ordinal": 7,
            "source_offset": 100,
            "content_ordinal": 20,
            "content_offset": 200,
            "body_hex": body.hex(),
        }
        anchor = {"lemma_key": "abc", "lemma_key_hex": key.hex(), "lexical_offset": 300}
        row = candidate_row(record, key, anchor)
        self.assertEqual(row["pad_key_at_2_hex"], "555555")
        with self.assertRaises(ValueError):
            candidate_row({**record, "body_hex": b"x".hex()}, key, anchor)

    def test_candidate_collection_deduplicates_and_keeps_holdout(self):
        key = b"abc"
        body = b"xxabc"
        record = {
            "record_ordinal": 7,
            "source_offset": 100,
            "content_ordinal": 20,
            "content_offset": 200,
            "body_hex": body.hex(),
        }
        anchor = {"lemma_key": "abc", "lemma_key_hex": key.hex(), "lexical_offset": 300}
        candidates, holdout = collect_candidates([record, record], {20: {key: anchor}}, 20, key)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(len(holdout), 1)
        self.assertEqual(reuse_summary([b"aa", b"aa", b"bb"])["reuse_excess"], 1)


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT and Step 20 exports")
class Slot7EncodingIntegration(unittest.TestCase):
    def test_saved_candidate_set_and_negative_controls(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory) / "step38.json"
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--source", str(SOURCE), "--output", str(output)],
                check=True, capture_output=True, text=True, encoding="utf-8",
            )
            report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["candidate_summary"]["distinct_candidate_pairs"], 173)
        self.assertEqual(report["candidate_summary"]["distinct_slot7_records"], 173)
        self.assertEqual(len(report["candidates"]), 173)
        self.assertTrue(all(
            test["exact_slot2_mask_matches"] == 0
            for key, test in report["encoding_tests"].items() if key.startswith("offset_")
        ))
        holdout = report["zampillare_holdout"]
        self.assertEqual(holdout["exact_slot2_mask_matches"], 0)
        self.assertEqual(len(holdout["candidate_records"]), 1)
        self.assertEqual(holdout["candidate_records"][0]["record_ordinal"], 87431)
        self.assertEqual(holdout["candidate_records"][0]["body_hex"], "854cf7da9ee73952a9260b4e")
        self.assertTrue(all(
            count == 0 for model in report["crc16_tests"].values() for count in model.values()
        ))


if __name__ == "__main__":
    unittest.main()
