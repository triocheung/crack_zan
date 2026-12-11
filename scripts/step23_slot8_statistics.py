"""Full slot 8 histogram and bounded sequence diagnostics. Requires NumPy."""

import json
import mmap

import numpy as np

from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import read_interval

VALUES = 32768
WINDOWS = 32
CHUNK = 1_000_000
LAGS = (1, 2, 3, 4, 8, 16, 32, 64, 128, 256, 320, 512, 640, 1024, 2048, 4096)


def metrics(counts):
    total = int(counts.sum())
    frequencies = counts[counts > 0] / total
    return {"symbols": total, "distinct": int(np.count_nonzero(counts)),
            "entropy_bits": float(-np.sum(frequencies * np.log2(frequencies))),
            "zero_count": int(counts[0]),
            "chi2_per_df_uniform": float(np.sum((counts - total / VALUES) ** 2 / (total / VALUES)) / (VALUES - 1))}


def correlations(words):
    sample = np.asarray(words, dtype=np.float64)
    sample -= sample.mean()
    denom = np.dot(sample, sample)
    return {lag: float(np.dot(sample[:-lag], sample[lag:]) / denom) for lag in LAGS}


def sequence_stats(words):
    chunks = []
    maximum_run = run = increasing = decreasing = 0
    previous = None
    repeats = sorted(set(LAGS[:5]))
    repeated_spans = dict.fromkeys(repeats, 0)
    differences = np.zeros(VALUES, dtype=np.int64)
    windows = np.linspace(0, len(words), WINDOWS + 1, dtype=np.int64)
    total = np.zeros(VALUES, dtype=np.int64)
    for left, right in zip(windows, windows[1:]):
        local = np.zeros_like(total)
        for start in range(int(left), int(right), CHUNK):
            stop = min(start + CHUNK, right)
            chunk = words[start:stop].astype(np.int32)
            local += np.bincount(chunk, minlength=VALUES)
            boundaries = np.flatnonzero(chunk[1:] != chunk[:-1]) + 1
            run_sizes = np.diff(np.r_[0, boundaries, len(chunk)])
            first_run = int(run_sizes[0]) + (run if previous == chunk[0] else 0)
            maximum_run = max(maximum_run, first_run, int(run_sizes.max()))
            run = first_run if len(run_sizes) == 1 else int(run_sizes[-1])
            increasing += int(np.sum(chunk[1:] > chunk[:-1])) + int(previous is not None and chunk[0] > previous)
            decreasing += int(np.sum(chunk[1:] < chunk[:-1])) + int(previous is not None and chunk[0] < previous)
            differences += np.bincount(np.diff(chunk) & (VALUES - 1), minlength=VALUES)
            if previous is not None:
                differences[(int(chunk[0]) - previous) & (VALUES - 1)] += 1
            previous = int(chunk[-1])
            # Each tested lag uses the pairs ending in this chunk, including the preceding chunk.
            for lag in repeats:
                left_pair = max(start, lag)
                repeated_spans[lag] += int(np.count_nonzero(
                    words[left_pair:stop] == words[left_pair - lag:stop - lag]))
        total += local
        chunks.append({"start_word": int(left), "end_word": int(right), **metrics(local),
                       "histogram_32_bands": local.reshape(32, -1).sum(axis=1).tolist()})
    expected_nonzero = int(differences[1:].sum()) / (VALUES - 1)
    return total, chunks, {"max_equal_run": maximum_run, "increasing_neighbors": increasing,
                           "decreasing_neighbors": decreasing, "equal_pairs_by_lag": repeated_spans,
                           "modular_step_zero_count": int(differences[0]),
                           "modular_step_nonzero_chi2_per_df": float(
                               np.sum((differences[1:] - expected_nonzero) ** 2 / expected_nonzero) / (VALUES - 2)),
                           "modular_step_histogram": differences.tolist()}


def sampled_tests(words):
    samples = []
    for offset in np.linspace(0, len(words) - 131072, 9, dtype=np.int64):
        raw = words[offset:offset + 131072]
        rgb = [(raw >> shift) & 31 for shift in (10, 5, 0)]
        plane = np.corrcoef(rgb)
        spectrum = np.fft.rfft(raw.astype(float) - raw.mean())
        ac = np.fft.irfft(spectrum.conj() * spectrum)
        peak = int(np.argmax(np.abs(ac[1:8193])) + 1)
        samples.append({"start_word": int(offset), "measured_lag_correlations": correlations(raw),
                        "largest_abs_circular_correlation_lag_1_to_8192": peak,
                        "peak_circular_correlation": float(ac[peak] / ac[0]),
                        "rgb555_component_correlation_matrix": plane.tolist(),
                        "rgb555_spatial_correlations": [correlations(channel) for channel in rgb],
                        "distinct_overlapping_four_word_sequences": len(np.unique(
                            (raw[:-3].astype(np.uint64) << 45) | (raw[1:-2].astype(np.uint64) << 30)
                            | (raw[2:-1].astype(np.uint64) << 15) | raw[3:].astype(np.uint64)))})
    return samples


def chart(path, panels):
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="920" height="660" viewBox="0 0 920 660">',
           '<rect width="920" height="660" fill="white"/>']
    for index, (label, x_label, y_label, data, low, high, baseline) in enumerate(panels):
        top = 42 + index * 215
        x0, x1, height = 104, 888, 121
        svg.append(f'<text x="{x0}" y="{top-14}" font-family="sans-serif" font-size="16">{label}</text>')
        svg.append(f'<path d="M{x0},{top}v{height}h{x1-x0}" fill="none" stroke="#64748b"/>')
        for tick in (low, (low + high) / 2, high):
            y = top + height * (high - tick) / (high - low)
            svg.append(f'<text x="{x0-7}" y="{y+4:.2f}" text-anchor="end" font-family="sans-serif" font-size="11">{tick:.5g}</text>')
        if baseline is not None:
            y = top + height * (high - baseline) / (high - low)
            svg.append(f'<path d="M{x0},{y:.2f}H{x1}" stroke="#9b3412" stroke-dasharray="5 4"/>')
        points = " ".join(f"{x0+(x1-x0)*i/(len(data)-1):.2f},{top+height*(high-v)/(high-low):.2f}"
                          for i, v in enumerate(data))
        svg.append(f'<polyline points="{points}" fill="none" stroke="#0369a1" stroke-width="1.5"/>')
        svg.append(f'<text x="{x0}" y="{top+height+24}" font-family="sans-serif" font-size="12">{x_label}</text>')
        svg.append(f'<text x="13" y="{top+height/2}" font-family="sans-serif" font-size="11">{y_label}</text>')
    svg.append("</svg>")
    path.write_text("\n".join(svg), encoding="utf-8")


def main():
    source_path = ROOT.parent / "ZING2008.DAT"
    with source_path.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        start, end = read_interval(db, 0x5A)
    words = np.memmap(source_path, dtype=">u2", mode="r", offset=start, shape=((end - start) // 2,))
    counts, windows, sequence = sequence_stats(words)
    samples = sampled_tests(words)
    frequent = np.argsort(-counts, kind="stable")[:16]
    observed = np.flatnonzero(counts)
    summary = {**metrics(counts), "min": int(observed[0]), "max": int(observed[-1]),
               "most_frequent": [[int(i), int(counts[i])] for i in frequent]}
    report = {"start": start, "end": end, "global": summary, "all_value_counts": counts.tolist(),
              "windows": windows, "sequence": sequence, "sampled_correlations": samples}
    output = ROOT / "results"
    (output / "step23_slot8_statistics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    bands = counts.reshape(256, -1).sum(axis=1)
    expected = len(words) / 256
    entropy = [row["entropy_bits"] for row in windows]
    lag_means = [sum(row["measured_lag_correlations"][lag] for row in samples) / len(samples) for lag in LAGS]
    chart(output / "step23_slot8_charts.svg", [
        ("Full-slot frequencies by symbol band", "256 bands, from symbols 0–127 to 32640–32767", "count",
         bands, min(bands) - 300, max(bands) + 300, expected),
        ("Local symbol entropy", "32 consecutive windows, start to end of slot 8", "bits",
         entropy, min(entropy) - .0003, max(entropy) + .0003, None),
        ("Mean sampled serial correlation", "Lags in words: " + ", ".join(map(str, LAGS)), "Pearson r",
         lag_means, min(0, *lag_means) - .001, max(0, *lag_means) + .001, 0),
    ])
    print(summary)
    print({key: value for key, value in sequence.items() if key != "modular_step_histogram"})
    print("Local entropy range:", min(entropy), max(entropy))
    print("Mean sampled lag correlations:", dict(zip(LAGS, lag_means)))


if __name__ == "__main__":
    main()
