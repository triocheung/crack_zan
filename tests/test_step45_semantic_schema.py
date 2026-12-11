"""Step 45 semantic schema and unified article grouping tests."""

import json
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
EXPORT = PROJECT / "exports" / "articles"


def shard_rows():
    for path in sorted(EXPORT.glob("frames_*.json")):
        yield from json.loads(path.read_text(encoding="utf-8"))


class SemanticSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((EXPORT / "manifest.json").read_text(encoding="utf-8"))

    def test_zone_codes_have_explicit_semantics_and_no_fallbacks(self):
        zones = set(self.manifest["zone_interpretations"])
        self.assertEqual(zones, set("0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 17 19 20".split()))
        self.assertEqual(self.manifest["zone_interpretations"]["0"], "general_content")
        self.assertEqual(self.manifest["zone_interpretations"]["14"], "anagram_index")
        self.assertEqual(self.manifest["zone_interpretations"]["17"], "graphic_lemma_variant")
        self.assertEqual(self.manifest["zone_interpretations"]["20"], "sfumature")
        for row in shard_rows():
            if row["kind"] in ("document", "supplement"):
                for name in row.get("fields", {}):
                    self.assertFalse(name.startswith("zone_"))

    def test_zone_14_is_anagram_appendix(self):
        hits = [row for row in shard_rows()
                if row["kind"] == "document" and "{#z|14}" in row.get("markup", "")]
        self.assertGreater(len(hits), 500000)
        self.assertEqual(hits[0]["record_type"], "appendix")

    def test_zone_17_is_graphic_lemma_variant(self):
        row = next(row for row in shard_rows()
                   if row["ordinal"] == 161)
        self.assertEqual(row["record_type"], "entry")
        self.assertIn("graphic_lemma_variant", row["fields"])

    def test_zone_20_is_sfumature_entry(self):
        row = next(row for row in shard_rows()
                   if row["ordinal"] == 309)
        self.assertEqual(row["record_type"], "entry")
        self.assertIn("sfumature", row["fields"])

    def test_casa_and_libro_article_groups(self):
        file = EXPORT / "article_groups.json"
        self.assertTrue(file.is_file())
        with file.open("rb") as stream:
            for needle, ordinals in (
                (b'"article_id": "article-casa"', (15690, 15691)),
                (b'"article_id": "article-libro"', (50662, 50663, 50664)),
            ):
                found = False
                while True:
                    chunk = stream.read(1 << 20)
                    if not chunk:
                        break
                    position = chunk.find(needle)
                    if position >= 0:
                        stream.seek(-len(chunk) + position, 1)
                        sample = stream.read(65536)
                        found = True
                        break
                self.assertTrue(found)
                if needle == b'"article_id": "article-casa"':
                    text = sample
                    for ordinal in ordinals:
                        self.assertIn(str(ordinal).encode("ascii"), text)
                else:
                    text = sample
                    for ordinal in ordinals:
                        self.assertIn(str(ordinal).encode("ascii"), text)

    def test_markup_and_control_metadata_are_separate_from_plain_text(self):
        row = next(row for row in shard_rows()
                   if row["ordinal"] == 101992)
        self.assertIn("{f|", row["annotated_markup"])
        self.assertNotIn("{f|", row["plain_text"])
        self.assertIn("commands", row["control_metadata"])
        self.assertIn("controls", row["control_metadata"])


if __name__ == "__main__":
    unittest.main()
