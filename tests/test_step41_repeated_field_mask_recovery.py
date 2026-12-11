"""Targeted tests for Step 41 repeated-field mask recovery."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
SCRIPT = PROJECT / "scripts" / "step41_repeated_field_mask_recovery.py"


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class Step41Integration(unittest.TestCase):
    def test_reproduce_family_5074_extension_and_blind_recovery(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory)
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--output-directory", str(output)],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            repetition = json.loads(
                (output / "step41_repetition_audit.json").read_text(encoding="utf-8")
            )
            blind = json.loads(
                (output / "step41_blind_recovery.json").read_text(encoding="utf-8")
            )
            candidates = json.loads(
                (output / "step41_candidate_masks.json").read_text(encoding="utf-8")
            )
            independent = json.loads(
                (output / "step41_independent_validation.json").read_text(encoding="utf-8")
            )

            family = repetition["family_5074e6"]
            self.assertEqual(family["eligible_records"], 5507)
            self.assertEqual(family["qualifying_24_byte_records"], 939)
            self.assertEqual(family["939_check_distinct_parents"], 939)
            self.assertEqual(family["939_identical_half_count"], 939)
            expected = {
                17: ("bf", 5507),
                18: ("2d", 4930),
                19: ("81", 4930),
                20: ("80", 4165),
                21: ("8c", 4165),
                22: ("6f", 3214),
                23: ("8a", 3214),
            }
            for position in family["candidate_positions"]:
                j = position["position"]
                self.assertEqual(position["winner"], expected[j][0])
                self.assertEqual(position["supporting_records"], expected[j][1])
                self.assertEqual(position["contradictory_votes"], 0)

            family507 = blind["by_family"]["5074e6"]
            self.assertEqual(family507["baseline_mask_length"], 17)
            self.assertEqual(blind["family_decisions"]["5074e6"]["decision"], "A")
            self.assertEqual(blind["family_decisions"]["5074e6"]["incorrect_hidden_predictions"], 0)
            self.assertIn(
                "bf2d81808c6f8a",
                candidates["5074e6_reproduced_extension"]["candidate"],
            )
            self.assertTrue(independent["zampillare"]["exact_24_byte_evaluation"])
            self.assertTrue(independent["zampillare"]["reencrypted_against_original_payload"])


class Step41HelperTests(unittest.TestCase):
    def test_candidate_extension_hex_and_length(self):
        baseline = bytes.fromhex("8e7250792f22e235deadbaae8e8bb5be5d")
        extension = bytes.fromhex("bf2d81808c6f8a")
        self.assertEqual(len(baseline), 17)
        self.assertEqual(len(extension), 7)
        self.assertEqual((baseline + extension).hex(),
                         "8e7250792f22e235deadbaae8e8bb5be5dbf2d81808c6f8a")

    def test_zampillare_target_is_two_identical_halves(self):
        target = bytes.fromhex(
            "fe7a616d70696c6c61aa7265fe7a616d70696c6c61aa7265"
        )
        self.assertEqual(len(target), 24)
        self.assertEqual(target[:12], target[12:])


if __name__ == "__main__":
    unittest.main()
