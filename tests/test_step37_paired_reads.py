"""Focused arithmetic tests for Step 37's bounded read-pair analysis."""
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

from step37_paired_reads import candidate_ordinals, first_ordinal_for_read, round_down


class Step37AlignmentTests(unittest.TestCase):
    def test_rounds_down_and_preserves_displacement(self):
        self.assertEqual(round_down(470247094), 470246912)
        self.assertEqual(470247094 - round_down(470247094), 182)
        self.assertEqual(round_down(447437121), 447436800)
        self.assertEqual(447437121 - round_down(447437121), 321)

    def test_candidate_sectors_use_zero_based_four_byte_entries(self):
        self.assertEqual(
            first_ordinal_for_read(298812416, 298749824),
            15648,
        )
        self.assertEqual(
            list(candidate_ordinals(302992896, 298749824)),
            list(range(1060768, 1060896)),
        )

    def test_invalid_alignment_and_entry_boundaries_are_rejected(self):
        with self.assertRaises(ValueError):
            round_down(100, 0)
        with self.assertRaises(ValueError):
            round_down(100, 3)
        with self.assertRaises(ValueError):
            first_ordinal_for_read(298749825, 298749824)

    def test_candidate_count_must_be_positive(self):
        with self.assertRaises(ValueError):
            candidate_ordinals(298749824, 298749824, count=0)


if __name__ == "__main__":
    unittest.main()
