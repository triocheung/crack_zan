"""Regressions for independent Slot 7 validation and the lossless parser."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
sys.path.insert(0, str(PROJECT / "scripts"))

from slot7_lexical import annotate_body, xor_bytes
from step38_lexical_audit import first_read_relation, fit_family


class LexicalEvidence(unittest.TestCase):
    def test_held_out_bytes_gate_mask_without_fitting_to_holdout(self):
        examples = [
            {"partition": group, "lemma_key": lemma, "proposed_mask_hex": pad}
            for group, lemma, pad in (
                ("training", "one", "112233"), ("training", "two", "112244"),
                ("validation", "three", "112244"), ("validation", "four", "991244"),
            )
        ]
        family = fit_family(examples, 3)
        self.assertEqual(family["mask_hex"], "1122")
        self.assertEqual(family["positions"][0]["validation_dissenting_lemmas"], 1)
        self.assertIsNone(family["positions"][2]["training_winner"])

    def test_unknown_bytes_and_half_open_reads(self):
        body = b"ABC" + bytes.fromhex("112233")
        decoded = annotate_body(body, {b"ABC": b"\x70"}, True)
        self.assertEqual(decoded["decoded_prefix_hex"], "61")
        self.assertEqual(decoded["unknown_bytes_hex"], "2233")
        self.assertIsNone(decoded["decoded_text"])
        self.assertIsNone(annotate_body(body, {b"ABC": b"\x70"}, False)["byte_round_trip"])
        read = {"offset": 2, "end_exclusive": 10}
        for start, end, expected in ((2, 10, "contained"), (8, 12, "partial_overlap"), (10, 11, "outside")):
            self.assertEqual(first_read_relation({"source_offset": start, "end_exclusive": end}, read), expected)


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class LexicalAuditIntegration(unittest.TestCase):
    def run_script(self, script, *args, check=True):
        return subprocess.run([sys.executable, "-B", str(PROJECT / "scripts" / script), *map(str, args)],
                              capture_output=True, text=True, encoding="utf-8", check=check)

    def test_reproduce_reports_and_verify_mask_support(self):
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            self.run_script("step38_lexical_audit.py", "--output-directory", directory)
            for name in ("slot7_encoding", "mask_validation", "candidate_resolution"):
                path = Path(directory) / f"step38_{name}.json"
                self.assertEqual(path.read_bytes(), (PROJECT / "results" / path.name).read_bytes())
            report = json.loads((Path(directory) / "step38_mask_validation.json").read_text(encoding="utf-8"))
            resolution = json.loads((Path(directory) / "step38_candidate_resolution.json").read_text(encoding="utf-8"))
        self.assertEqual(report["record_byte_round_trips"], 122567)
        self.assertEqual(len(report["families"]), 16)
        for family in report["families"].values():
            self.assertGreater(family["validation_examples"], 0)
            for byte, position in zip(bytes.fromhex(family["mask_hex"]), family["positions"]):
                self.assertGreater(position["training_votes"][str(byte)], 0)
                self.assertGreater(position["validation_votes"][str(byte)], 0)
        for word, target, parent, unresolved in (
            ("casa", 1060772, 15690, [1060770, 1060774]),
            ("libro", 1157986, 50662, []),
            ("zampillare", 1297006, 101992, [1296998]),
        ):
            query = resolution["queries"][word]
            self.assertEqual(query["exact_indexed_matches"], [target])
            self.assertEqual(query["unresolved_candidates"], unresolved)
            self.assertFalse(query["runtime_selection_proven"])
            match, = [row for row in query["candidates"] if row["supplemental_frame"]["ordinal"] == target]
            self.assertEqual(match["primary_frame"]["ordinal"], parent)
            self.assertEqual(match["slot7_references"][0]["first_read_relation"], "contained")

    def test_cli_annotates_and_reencodes_and_rejects_overwrite(self):
        args = ("slot7-lexical", "--first", 561636)
        row = json.loads(self.run_script("zing_dat.py", *args).stdout)
        self.assertEqual((row["decoded_text"], row["trailer_u32be"]), ("casa", 1060772))
        self.assertEqual(row["primary_frame"]["ordinal"], 15690)
        rebuilt = (struct.pack("<H", row["body_length"]) + bytes.fromhex(row["prefix_hex"])
                   + xor_bytes(row["decoded_text"].encode("cp1252"), bytes.fromhex("b0b9b1c3"))
                   + bytes.fromhex(row["unknown_bytes_hex"] + row["pad_hex"])
                   + struct.pack(">I", row["trailer_u32be"]))
        with SOURCE.open("rb") as source:
            source.seek(row["source_offset"])
            self.assertEqual(rebuilt, source.read(row["end_exclusive"] - row["source_offset"]))
        with tempfile.TemporaryDirectory(dir=PROJECT / "results") as directory:
            path = Path(directory) / "lexical.json"
            self.run_script("zing_dat.py", *args, "--output", path)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), [row])
            rejected = self.run_script("zing_dat.py", *args, "--output", path, check=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("already exists", rejected.stderr)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), [row])
