# Track A — Slot 8 statistics

The exhaustive scan used read-only NumPy memory mapping for the verified half-open interval [20,010, 250,000,000). It interpreted each aligned pair as an unsigned big-endian integer. The interval represents 39.97% of the DAT. The companion correlation run used nine evenly spaced 131,072-word samples. The local comparison divided the entire section into 32 contiguous windows.

| Measure | Result |
|---|---:|
| Words and distinct values | 124,989,995 and 32,768 |
| Range | 0–32,767 |
| Shannon entropy | 14.9998124 bits per symbol |
| Global uniform chi-square per degree of freedom | 0.9918753 |
| Zero count and frequency | 3,810 and 0.003048% |
| Highest value counts | 6629 at 4,065, 27485 at 4,061, 634 at 4,053 |
| Local entropy range | 14.9938500–14.9940440 bits per symbol |
| Strictly increasing and decreasing adjacent pairs | 62,500,227 and 62,489,767 |
| Equal pairs at lags 1, 2, 3, 4 and 8 | 0, 3,831, 3,865, 3,865, 3,906 |
| Maximum equal-word run | 1 |
| Nonzero modular-step uniform chi-square per degree of freedom | 1.105029 |

Independent uniform draws predict about 3,814.4 equal adjacent pairs. The complete absence of repeats rules out that model. The remaining lags have repeat counts near the uniform baseline. The modest dispersion in the nonzero modular steps is another measurable departure from a simple uniform-step description. All 131,069 overlapping four-word sequences in each sample were distinct within that sample. This check does not cover longer repeats across the whole section.

The strongest sampled circular autocorrelation peaks over lags 1–8,192 occurred at different lags in all nine windows and had magnitudes of roughly 0.010–0.012. This survey found no reproducible period. Separate RGB555 channel tests gave maximum absolute cross-channel and sampled spatial correlations of 0.0088 and 0.0096 respectively. The tested lags include several conventional raster widths. Other widths or encodings remain possible. [Microsoft RGB555 layout](https://learn.microsoft.com/en-gb/windows/win32/directshow/working-with-16-bit-rgb)

| Interpretation | Supports | Contradicts or limits | Falsification test |
|---|---|---|---|
| Generated or transformed sequence constrained against immediate repeats | Near-uniform symbols and exhaustive adjacent exclusion | Generator and purpose remain unknown, and simple scalar LCGs failed in Step 22 | Predict held-out windows from a candidate rule, including modular-step counts and aligned boundaries |
| Padding independent of articles | Bank size and lack of verified references | A constrained sequence does not imply padding | Verify an article consumer accessing concrete bank words required by a known first-stage output |
| Index, delimiter stream or sorted postings | Fixed-width symbols can hold identifiers | Balanced directions, uniform zeros, no common local sentinel or confirmed boundaries | Predict multiple record boundaries and show decoded references land at independently verified offsets |
| Plain linguistic or character-ID table | 15 bits allow up to 32,768 IDs | No frequency skew, repeated sampled four-word phrase or verified vocabulary link | Show a consistent ID-to-symbol mapping that yields Italian on independent windows |
| Ordinary uncompressed RGB555 | Correct bit width | Uniform colours, no adjacent equal pixels, very weak spatial and channel correlations | Recover resource descriptors with dimensions, then use them to predict matching row structures and visible images |

The [machine-readable report](results/step23_slot8_statistics.json) preserves both complete 32,768-bin histograms, local 32-band counts and the sampled results. The [three-panel SVG](results/step23_slot8_charts.svg) plots global frequencies, local entropy and lag correlations.

```powershell
python zing2008_analysis/scripts/step23_slot8_statistics.py
```

The script requires NumPy. The four previously rejected scalar PRNG models and broad codec scans were not rerun.
