"""Independent and bounded slot 8 probes. Run from the project workspace."""

import hashlib
import json
import math
import struct
from pathlib import Path

import numpy as np

from step23_slot8_statistics import chart

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 524_287  # Odd number of words, independent of Step 23's partitions.
ALPHABET = 32768
SAMPLE = 262144
LAGS = (1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256, 512, 1024,
        2048, 4096, 8192, 16384, 32767, 32768, 32769, 65536)
REPEAT_BINS = (1, 2, 4, 16, 256, 1024, 8192, 32768, 65536, 131072, SAMPLE)
BASELINES = {
    "ZING2008.DAT": "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962",
    "zan.exe": "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d",
}
READS = {
    "casa search": [(298812416, 524288), (302992896, 524288), (431893504, 32768),
                    (545105920, 2048), (545107968, 2048)],
    "libro search": [(298952192, 524288), (303381504, 524288), (422459904, 524288),
                     (447436800, 32768), (547838464, 2048), (547840512, 2048)],
}


def entropy(histogram):
    positive = histogram[histogram > 0]
    probabilities = positive / positive.sum()
    return float(-np.sum(probabilities * np.log2(probabilities)))


def full_scan(source, start, end):
    """Compare raw byte lanes before constructing numerical symbols."""
    blocks = []
    xor_counts = np.zeros(ALPHABET, dtype=np.int64)
    transitions = np.zeros((128, 128), dtype=np.int64)
    histogram = np.zeros(ALPHABET, dtype=np.int64)
    previous = None
    source.seek(start)
    for offset in range(start, end, 2 * CHUNK):
        size = min(2 * CHUNK, end - offset)
        raw = source.read(size)
        if len(raw) != size:
            raise EOFError(offset)
        lanes = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 2)
        high, low = lanes.T
        matches = (high[1:] == high[:-1]) & (low[1:] == low[:-1])
        edge_match = previous == raw[:2] if previous is not None else False
        words = high.astype(np.uint16) * 256 + low
        if int(high.max()) >= 128:
            raise ValueError(f"high bit set at chunk starting at {offset}")
        counts = np.bincount(words, minlength=ALPHABET)
        histogram += counts
        # Prepend the previous symbol once to include exactly one pair across each boundary.
        joined = words if previous is None else np.r_[int.from_bytes(previous, "big"), words]
        xor_counts += np.bincount(joined[:-1] ^ joined[1:], minlength=ALPHABET)
        pair_ids = (joined[:-1] >> 8) * 128 + (joined[1:] >> 8)
        transitions += np.bincount(pair_ids, minlength=128**2).reshape(128, 128)
        blocks.append({"file_offset": offset, "words": len(words),
                       "internal_pairs": len(words) - 1, "internal_matches": int(matches.sum()),
                       "aligned_cross_chunk_match": None if previous is None else edge_match,
                       "entropy_bits": entropy(counts)})
        previous = raw[-2:]
    return blocks, histogram, xor_counts, transitions


def local_stats(words):
    lag_repeats = [int(np.count_nonzero(words[:-lag] == words[lag:])) for lag in LAGS]
    # Stable sorting retains the original positions for each symbol.
    order = np.argsort(words, kind="stable")
    sorted_words = words[order]
    gaps = np.diff(order)[sorted_words[1:] == sorted_words[:-1]]
    pairs = (words[:-1].astype(np.uint32) << 15) | words[1:]
    triples = (pairs[:-1].astype(np.uint64) << 15) | words[2:]
    blocks = words.reshape(-1, ALPHABET)
    return {"lag_repeats": lag_repeats, "repeat_distance_histogram": np.histogram(gaps, REPEAT_BINS)[0].tolist(),
            "repeat_distance_median": float(np.median(gaps)),
            "duplicate_pair_occurrences": len(pairs) - len(np.unique(pairs)),
            "duplicate_triple_occurrences": len(triples) - len(np.unique(triples)),
            "distinct_per_alphabet_sized_block": [len(np.unique(block)) for block in blocks]}


def samples(source, start, end):
    rng = np.random.default_rng(240024)
    offsets = [start + 2 * ((end - start - 2 * SAMPLE) // 2) * i // 8 for i in range(9)]
    results = []
    for offset in offsets:
        offset -= (offset - start) % 2
        source.seek(offset)
        raw = source.read(2 * SAMPLE + int(offset + 2 * SAMPLE < end))
        aligned = raw[:2 * SAMPLE]
        shifted_raw = raw[1:1 + 2 * SAMPLE]
        shifted = np.frombuffer(shifted_raw[:len(shifted_raw) // 2 * 2], dtype=">u2")
        words = np.frombuffer(aligned, dtype=">u2")
        swapped = np.frombuffer(aligned, dtype="<u2")
        steps = np.diff(words) & (ALPHABET - 1)
        lag_step_matches = [int(np.count_nonzero(steps[lag - 1:] == words[:-lag])) for lag in range(1, 65)]
        results.append({"file_offset": offset, **local_stats(words),
                        "step_matches_against_word_at_lags_1_to_64": lag_step_matches,
                        "lag_two_match_phases_mod_32768": (
                            (np.flatnonzero(words[:-2] == words[2:]) + (offset - start) // 2)
                            % ALPHABET).tolist(),
                        "shifted_words": len(shifted),
                        "shifted_words_with_high_bit": int(np.count_nonzero(shifted & 32768)),
                        "shifted_adjacent_repeats": int(np.count_nonzero(shifted[1:] == shifted[:-1])),
                        "swapped_words_with_high_bit": int(np.count_nonzero(swapped & 32768)),
                        "swapped_adjacent_repeats": int(np.count_nonzero(swapped[1:] == swapped[:-1]))})
    controls = {"iid_uniform": [], "uniform_except_previous": [], "permutation_blocks": []}
    for _ in range(9):
        iid = rng.integers(0, ALPHABET, SAMPLE, dtype=np.uint16)
        steps = rng.integers(1, ALPHABET, SAMPLE, dtype=np.uint16)
        steps[0] = rng.integers(ALPHABET)
        conditioned = (np.cumsum(steps) % ALPHABET).astype(np.uint16)
        permutations = np.concatenate([rng.permutation(ALPHABET).astype(np.uint16)
                                       for _ in range(SAMPLE // ALPHABET)])
        for name, words in zip(controls, (iid, conditioned, permutations)):
            controls[name].append(local_stats(words))
    return results, controls


def recurrence(source, start, end):
    """Validate the candidate on every position after the first 18 words."""
    lag = 18
    mask = ALPHABET - 1
    source.seek(start)
    history = np.frombuffer(source.read(2 * lag), dtype=">u2")
    seed = history.tolist()
    rows = []
    examples = []
    for offset in range(start + 2 * lag, end, 2 * CHUNK):
        words = np.frombuffer(source.read(min(2 * CHUNK, end - offset)), dtype=">u2")
        context = np.concatenate((history, words))
        recent = context[lag - 1:-1]
        distant = context[:-lag]
        base = (recent + distant) & mask
        predicted = (np.where(recent == 0, 43, recent) + np.where(distant == 0, 43, distant)) & mask
        missed = np.flatnonzero(predicted != words)
        for i in missed[:max(0, 16 - len(examples))]:
            examples.append({"file_offset": offset + 2 * int(i), "recent": int(recent[i]),
                             "distant": int(distant[i]), "predicted": int(predicted[i]), "actual": int(words[i])})
        rows.append({"file_offset": offset, "predictions": len(words),
                     "uncorrected_mismatches": int(np.count_nonzero(base != words)),
                     "corrected_mismatches": len(missed),
                     "recent_zero": int(np.count_nonzero(recent == 0)),
                     "distant_zero": int(np.count_nonzero(distant == 0)),
                     "both_zero": int(np.count_nonzero((recent == 0) & (distant == 0)))})
        history = context[-lag:]
    totals = {field: sum(row[field] for row in rows) for field in rows[0] if field != "file_offset"}
    assert totals["predictions"] == (end - start) // 2 - lag
    return {"rule": "word[i] = (f(word[i-1]) + f(word[i-18])) % 32768; f(0)=43, otherwise f(x)=x",
            "seed": seed, **totals, "mismatch_examples": examples, "blocks": rows}


def references(start, end, descriptors):
    def overlap(left, right):
        return max(0, min(right, end) - max(left, start))

    return {
        "other_descriptor_overlaps": [
            {"bank": row["bank"], "slot": row["slot"], "overlap": overlap(row["start"], row["end"])}
            for row in descriptors if (row["bank"], row["slot"]) != (0, 8)
            and overlap(row["start"], row["end"])],
        "procmon_readfile_windows": {
            phase: [{"offset": offset, "length": size, "overlap_bytes": overlap(offset, offset + size),
                     "sections": [row["slot"] for row in descriptors if row["bank"] == 0
                                  and row["start"] < offset + size and row["end"] > offset]}
                    for offset, size in events] for phase, events in READS.items()},
        "verified_counts": {"content_frames": 1421239, "lexical_records": 3151692,
                            "slot_6_records": 201, "slot_7_records": 728892},
        "other_runtime_phases_with_available_readfile_windows": [],
        "scope": "Existing supplied search windows only. A missing window is not a dependency test.",
    }


def verify_hashes():
    checked = {}
    for name, expected in BASELINES.items():
        with (ROOT.parent / name).open("rb") as source:
            digest = hashlib.sha256()
            for block in iter(lambda: source.read(2**20), b""):
                digest.update(block)
        actual = digest.hexdigest()
        if actual != expected:
            raise ValueError(f"{name} SHA-256 does not match the checkpoint")
        checked[name] = actual
    return checked


def main():
    output = ROOT / "results"
    descriptors = json.loads((output / "step19_sections.json").read_text(encoding="utf-8"))["descriptors"]
    entry = next(row for row in descriptors if (row["bank"], row["slot"]) == (0, 8))
    start, end = entry["start"], entry["end"]
    with (ROOT.parent / "ZING2008.DAT").open("rb") as source:
        source.seek(entry["descriptor_offset"])
        if struct.unpack(">II", source.read(8)) != (start, end) or (end - start) % 2:
            raise ValueError("slot 8 bounds do not match the verified descriptor")
        boundaries = []
        for boundary in (start, end):
            source.seek(boundary - 2)
            left, right = struct.unpack(">HH", source.read(4))
            boundaries.append({"offset": boundary, "word_before": left, "word_after": right})
        blocks, histogram, xor, transition = full_scan(source, start, end)
        measured, controls = samples(source, start, end)
        rule = recurrence(source, start, end)
    count = (end - start) // 2
    assert count == sum(row["words"] for row in blocks) == int(histogram.sum())
    assert int(xor.sum()) == int(transition.sum()) == count - 1
    observed = sum(row["internal_matches"] + bool(row["aligned_cross_chunk_match"]) for row in blocks)
    assert observed == int(xor[0])
    values = np.arange(ALPHABET)
    log_probability = (count - 1) * math.log1p(-1 / ALPHABET)
    # High-byte coarsening keeps every transition bin well populated. This MI is for
    # the seven high bits only. It is not an estimate of the full 15-bit MI.
    mi = entropy(transition.sum(axis=0)) + entropy(transition.sum(axis=1)) - entropy(transition)
    expected_transition = np.full(transition.shape, 256.0 / (ALPHABET - 1) / 128)
    np.fill_diagonal(expected_transition, 255.0 / (ALPHABET - 1) / 128)
    expected_transition *= count - 1
    positive_xor = xor[1:]
    report = {"section": entry, "symbols": count, "adjacent_repeats": observed,
              "pairs_at_chunk_boundaries": len(blocks) - 1, "boundary_words": boundaries,
              "iid_expected_repeats": (count - 1) / ALPHABET,
              "iid_zero_repeats_log10_probability": log_probability / math.log(10),
              "blocks": blocks, "bit_one_counts": [int(histogram[(values >> bit) & 1 != 0].sum())
                                                  for bit in range(15)],
              "bit_flip_counts": [int(xor[(values >> bit) & 1 != 0].sum()) for bit in range(15)],
              "xor_histogram": xor.tolist(),
              "nonzero_xor_uniform_chi2_per_df": float(np.sum(
                  (positive_xor - positive_xor.mean()) ** 2 / positive_xor.mean()) / (ALPHABET - 2)),
              "high_seven_bit_transitions": transition.tolist(),
              "high_seven_bit_plugin_mi_bits": mi,
              "high_seven_bit_plugin_conditional_entropy_bits": entropy(transition) - entropy(transition.sum(axis=1)),
              "high_seven_bit_expected_null_plugin_bias_bits": (127**2) / (2 * (count - 1) * math.log(2)),
              "high_seven_bit_no_self_repeat_model_chi2_per_df": float(
                  np.sum((transition - expected_transition) ** 2 / expected_transition) / (128**2 - 1)),
              "conditional_uniform_except_previous_model_entropy_bits": math.log2(ALPHABET - 1),
              "lags_in_words": LAGS, "previous_occurrence_bin_edges_in_words": REPEAT_BINS,
              "control_seed": 240024, "words_per_sample": SAMPLE,
              "samples": measured, "synthetic_controls": controls,
              "recurrence": rule,
              "dependencies": references(start, end, descriptors), "sha256_after": verify_hashes()}
    (output / "step24_slot8_structure.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lag_repeats = np.sum([row["lag_repeats"] for row in measured], axis=0)
    expected = [len(measured) * (SAMPLE - lag) / ALPHABET for lag in LAGS]
    ratios = lag_repeats / expected
    local_entropy = [row["entropy_bits"] for row in blocks]
    corrections = [row["uncorrected_mismatches"] / row["predictions"] for row in rule["blocks"]]
    chart(output / "step24_slot8_charts.svg", [
        ("Sampled equal-symbol pairs relative to uniform expectation",
         "Lags in words: " + ", ".join(map(str, LAGS)), "ratio", ratios, 0, max(1.3, max(ratios)), 1),
        ("Modular recurrence mismatches before zero correction", "Validation chunks in file order", "fraction",
         corrections, 0, max(corrections) * 1.1, None),
        ("Local symbol entropy", "Complete 524,287-word chunks in file order", "bits",
         local_entropy[:-1], min(local_entropy[:-1]) - .0001, max(local_entropy[:-1]) + .0001, None),
    ])


if __name__ == "__main__":
    main()
