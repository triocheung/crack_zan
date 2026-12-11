"""Read-only integration tests for the standalone DAT command-line interface."""

import gzip
import json
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
CLI = PROJECT / "scripts" / "zing_dat.py"


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class StructuralCLI(unittest.TestCase):
    def run_cli(self, *args, check=True):
        return subprocess.run(
            [sys.executable, "-B", str(CLI), "--source", str(SOURCE), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", check=check,
        )

    def rows(self, *args):
        return [json.loads(line) for line in self.run_cli(*args).stdout.splitlines()]

    def test_inspection_and_resource(self):
        info, = self.rows("inspect")
        self.assertEqual(info["file_bytes"], 625448038)
        self.assertEqual(info["content_index_entries"], 1421240)
        descriptors = self.rows("sections")
        self.assertEqual(len(descriptors), 51)
        bitmap, = self.rows("bitmap", 1300, "--payload")
        self.assertEqual((bitmap["bank"], bitmap["slot"]), (1, 300))
        with SOURCE.open("rb") as source:
            source.seek(bitmap["start"])
            self.assertEqual(bytes.fromhex(bitmap["payload_hex"]), source.read(bitmap["bytes"]))
        self.assertNotEqual(self.run_cli("bitmap", 999, check=False).returncode, 0)

    def test_frames_resolve_and_reject_invalid_ordinals(self):
        rows = self.rows("frames", "--first", 50662, "--count", 3, "--payload")
        expected = [(50662, 447437121, 3233), (50663, 447440360, 1540), (50664, 447441906, 458)]
        self.assertEqual([(r["ordinal"], r["offset"], r["unidentified_payload_bytes"]) for r in rows], expected)
        with SOURCE.open("rb") as source:
            for row in rows:
                source.seek(row["offset"] + row["header_bytes"])
                self.assertEqual(bytes.fromhex(row["unidentified_payload_hex"]),
                                 source.read(row["unidentified_payload_bytes"]))
        resolved, = self.rows("resolve", 101992)
        self.assertEqual((resolved["offset"], resolved["unidentified_payload_bytes"]), (470247094, 534))
        self.assertNotEqual(self.run_cli("resolve", -1, check=False).returncode, 0)

    def test_positive_postings_are_machine_readable(self):
        hits = self.rows("postings", "zampillare")
        self.assertTrue(any(row["bucket"] == 65 and any(
            post["content_ordinal"] == 101992 for post in (row["postings"] or ())
        ) for row in hits))

    def test_display_spelling_lemma_and_inflection_targets(self):
        reference = json.loads((PROJECT / "exports/zampillare_runtime_rendering.json")
                               .read_text(encoding="utf-8"))
        displayed = reference["displayed_spelling"]
        self.assertEqual(displayed, "zampillàre")
        key = "".join(c for c in unicodedata.normalize("NFD", displayed.lower())
                      if not unicodedata.combining(c))
        self.assertEqual(key, "zampillare")
        hits = self.rows("postings", key, "zampillino")
        lemma, = [r for r in hits if r["bucket"] == 65 and r["query"] == key]
        self.assertEqual([p["content_ordinal"] for p in lemma["postings"]], [101992])
        form, = [r for r in hits if r["bucket"] == 76 and r["query"] == "zampillino"]
        self.assertEqual([(p["content_ordinal"], p["referenced_ordinal"])
                          for p in form["postings"]], [(853055, 101992)] * 2)

    def test_second_index_export(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            output = Path(directory)
            summary, = self.rows("second-index", output)
            self.assertEqual(summary, {"sparse_records": 201, "dense_records": 728892})
            sparse = json.loads((output / "slot6_records.json").read_text(encoding="utf-8"))
            self.assertEqual([row["dense_ordinal"] for row in sparse], list(range(0, 728801, 3644)))
            with gzip.open(output / "slot7_records.json.gz", "rt", encoding="utf-8") as stream:
                self.assertEqual(next(stream).strip(), "[")
                self.assertEqual(json.loads(next(stream).rstrip().rstrip(","))["content_ordinal"], 58902)
                self.assertEqual(sum(line.startswith("{") for line in stream), 728891)

    def test_source_output_rejected(self):
        result = self.run_cli("sections", "--output", SOURCE, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot overwrite", result.stderr)


if __name__ == "__main__":
    unittest.main()
