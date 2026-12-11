"""Unit and full-export tests for Step 38 supplemental identification."""

import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
SCRIPT = PROJECT / "scripts/step38_supplemental_records.py"
sys.path.insert(0, str(PROJECT / "scripts"))

from step38_supplemental_records import enrich_record, lexical_matches, marker_boundary_match


class SupplementalHelpers(unittest.TestCase):
    def test_parent_anchor_match_and_marker_boundaries(self):
        key = b"abc"
        anchor = {"lemma_key": "abc", "lemma_key_hex": key.hex(), "lexical_offset": 300}
        self.assertEqual(lexical_matches(b"xxabc", 20, {20: {key: anchor}}), [anchor])
        self.assertEqual(lexical_matches(b"x", 20, {20: {key: anchor}}), [])
        self.assertTrue(marker_boundary_match(b"\x11\x00rest", 17, "prefix", "little"))
        record = {
            "record_ordinal": 7, "source_offset": 100, "record_length": 11,
            "body_length": 5, "body_hex": b"xxabc".hex(), "trailer_u32be": 30,
        }
        frame = {
            "supplemental_ordinal": 30, "supplemental_offset": 400,
            "supplemental_frame_size": 40, "supplemental_marker_i16be": -17,
            "parent_ordinal": 20, "parent_offset": 200, "parent_frame_size": 300,
            "parent_marker_i16be": 17, "marker_relation": "opposite",
        }
        row = enrich_record(record, frame, {20: {key: anchor}})
        self.assertEqual(row["parent_resolved_lexical_candidates"], [anchor])
        self.assertEqual(row["marker_relation"], "opposite")


@unittest.skipUnless(SOURCE.is_file(), "Requires the original DAT and Step 20 export")
class SupplementalIntegration(unittest.TestCase):
    def test_complete_export_and_parent_resolution(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory) / "summary.json"
            export = Path(directory) / "supplemental.json.gz"
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--source", str(SOURCE),
                 "--output", str(output), "--export", str(export)],
                check=True, capture_output=True, text=True, encoding="utf-8",
            )
            report = json.loads(output.read_text(encoding="utf-8"))
            count = 0
            opposite = 0
            previous_record = 543287
            previous_target = 0
            first = None
            last = None
            with gzip.open(export, "rt", encoding="utf-8") as stream:
                for line in stream:
                    if not line.startswith("{"):
                        continue
                    row = json.loads(line.rstrip().rstrip(","))
                    first = first or row
                    last = row
                    count += 1
                    self.assertEqual(row["record_ordinal"], previous_record + 1)
                    self.assertGreater(row["supplemental_ordinal"], previous_target)
                    self.assertEqual(row["supplemental_ordinal"] % 2, 0)
                    self.assertLess(row["parent_ordinal"], row["supplemental_ordinal"])
                    opposite += row["marker_relation"] == "opposite"
                    previous_record = row["record_ordinal"]
                    previous_target = row["supplemental_ordinal"]
        self.assertEqual(count, 122567)
        self.assertEqual(opposite, 92595)
        self.assertEqual(first["record_ordinal"], 543288)
        self.assertEqual(first["supplemental_ordinal"], 1018668)
        self.assertEqual(last["record_ordinal"], 665854)
        self.assertEqual(last["supplemental_ordinal"], 1298458)
        self.assertEqual(report["supplemental_slot7_records"]["distinct_primary_parents"], 96794)
        self.assertEqual(report["parent_resolved_lexical_candidates"]["record_count"], 22)
        self.assertEqual(report["parent_resolved_lexical_candidates"]["distinct_primary_parents"], 20)
        self.assertEqual(report["included_versus_omitted_supplemental_frames"]["omitted"]["even_content_ordinals"], 80078)


if __name__ == "__main__":
    unittest.main()
