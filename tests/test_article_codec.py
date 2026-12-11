"""Regression tests for the verified article codec and exact rendering holdouts."""

import hashlib
import json
import sys
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT.parent / "ZING2008.DAT"
sys.path.insert(0, str(PROJECT / "scripts"))

from article_codec import Articles, PRESET_SHA256


@unittest.skipUnless(SOURCE.is_file(), "Requires the original local DAT")
class ArticleCodecRegression(unittest.TestCase):
    def setUp(self):
        self.handle = SOURCE.open("rb")
        self.articles = Articles(self.handle)

    def tearDown(self):
        self.handle.close()

    def test_preset_reconstruction_directly_from_dat(self):
        self.assertEqual(len(self.articles.preset), 32000)
        self.assertEqual(hashlib.sha256(self.articles.preset).hexdigest(),
                         PRESET_SHA256)

    def test_zampillare_full_and_annotated_span_are_exact(self):
        _, raw, (marker, parent, decoded) = self.articles.get(101992)
        self.assertEqual(len(raw), 540)
        annotated = json.loads(
            (PROJECT / "exports/zampillare_runtime_rendering.json").read_text(encoding="utf-8")
        )["annotated_runtime_spans"][0]
        self.assertEqual(len(decoded), 1559)
        self.assertEqual(marker, 18)
        self.assertIsNone(parent)
        span = decoded[19:]
        span_bytes = annotated["markup"].encode("cp1252", "surrogateescape")
        self.assertEqual(len(span), 1540)
        self.assertEqual(span, span_bytes)
        self.assertEqual(hashlib.sha256(span).hexdigest(), annotated["sha256"])

    def test_casa_fragments_and_paired_alternatives_are_exact(self):
        casa = json.loads(
            (PROJECT / "exports/casa_runtime_rendering.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(casa["fragments"]), 4)
        expected = {
            ("definition", False): (127, "94efa7fae0412aa748118ec8259880d70c8bdb02ebd9c50f4451abc03bc8a2fe"),
            ("etymology", False): (198, "1598e32f49f8afad0979a4a9d9952f9d5f1f09510634516b4aa5ab783a8d5401"),
            ("etymology", True): (211, "bf150d2d17339913d9975555279a13f3f8e42122a7f235854cbaaeec497a12a6"),
            ("grammar", False): (17, "49c061a82f1f3c8a911f72330fa93e44e371159cc07729c2bbd458aab46cd829"),
        }
        for fragment in casa["fragments"]:
            raw = fragment["markup"].encode("cp1252", "surrogateescape")
            length, sha = expected[(fragment["field"], fragment["annotated"])]
            self.assertEqual(len(raw), fragment["byte_length"])
            self.assertEqual(len(raw), length)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha)

        _, _, (_, _, main) = self.articles.get(15690)
        _, _, (_, _, companion) = self.articles.get(15691)
        self.assertIn(b"{#hg+", main)
        self.assertIn(b"Nomenclatura", companion)

    def test_libro_full_9818_byte_holdout_is_exact(self):
        libro = json.loads(
            (PROJECT / "exports/libro_runtime_rendering.json").read_text(encoding="utf-8")
        )
        raw = libro["markup"].encode("cp1252", "surrogateescape")
        self.assertEqual(len(raw), 9818)
        self.assertEqual(libro["byte_length"], 9818)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "29a4c3ae0c60f1be6c65970bae31865a06f925fbfba47331294d698a248db48e")

    def test_paired_text_graphic_alternative_abachista(self):
        _, _, (marker, parent, decoded) = self.articles.get(161)
        self.assertIsNone(parent)
        self.assertGreater(marker, 0)
        markup = decoded.decode("cp1252", "surrogateescape")
        self.assertIn("{#hg+", markup)
        self.assertIn("{#hk+", markup)
        self.assertIn("{#ht+", markup)
        self.assertIn("abbachista", markup)

    def test_zero_and_supplemental_frames(self):
        _, raw, decoded = self.articles.get(15)
        self.assertEqual(raw, bytes(4))
        self.assertEqual(decoded, (None, None, b""))

        _, _, (marker, parent, decoded) = self.articles.get(1018802)
        self.assertLess(marker, 0)
        self.assertEqual(parent, 161)
        self.assertIn("abachista", decoded.decode("cp1252", "surrogateescape"))


if __name__ == "__main__":
    unittest.main()
