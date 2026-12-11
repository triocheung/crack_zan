# Step 24 — Slot 8 is an additive recurrence

An exact rule predicts **all 124,989,977 words after the first 18** in slot 8. With zero-based indices and big-endian words, the rule is:

```text
f(0) = 43
f(x) = x for x != 0
word[i] = (f(word[i - 1]) + f(word[i - 18])) mod 32768
```

The first 18 words occupy 36 bytes and suffice to regenerate the full 249,979,990-byte section. This establishes the physical representation. Which application component, if any, consumes those bytes remains unresolved.

## Discovery and validation

The Step 23 modular difference histogram had 7,574 occurrences of step +43 and zero occurrences of step 0. Comparing the modular differences directly against earlier words over nine 262,144-word windows gave 2,358,976 matches at lag 18. Among the other 63 lags checked, the largest total was 89. The mismatch examples led to treating a zero operand as 43. Across the full section the plain sum had 7,620 mismatches. The preceding word and the word 18 positions back each contributed 3,810 zero occasions, with no overlap. Replacing each zero operand by 43 eliminated every mismatch, including those tested with history across scan boundaries.

This explains the adjacent-repeat constraint. When the preceding word is nonzero, the effective increment from the distant operand is always nonzero. When the preceding word is zero, a repeat would require the distant word to be 32,725. No such pair occurred in this sequence. The rule permits zeros as values and the file contains 3,810 of them.

## Independent anomaly check and controls

The buffered scan checked the original section descriptor at byte 90, explicitly compared the two lanes of consecutive raw words and counted all 238 cross-chunk transitions. Both neighboring words outside the section are zero. The first and last words inside are 18,146 and 5,429 respectively. All 124,989,994 internal transitions were counted. Equality is invariant under byte swap, so little-endian conversion preserves zero repeats while breaking the 15-bit range. Moving one byte off alignment breaks both the range restriction and the no-repeat property. The nine shifted control windows had 3–11 equal pairs each.

For independent uniform words on 32,768 states, the expected count is 3,814.392 and the exact probability of zero is `(1 - 1/32768) ** 124989994`, about `10 ** -1656.595`. The seeded iid simulation gave 98 adjacent matches across its nine windows. The uniform-except-previous simulation gave zero, but does not predict the exact lag-18 recurrence. The full-alphabet permutation control had two matches across lags one through eight in total. Slot 8 had dozens at each sampled lag from 2 through 8, and its 32,768-word blocks contained only 20,575–20,894 distinct values. The 76 lag-two matches occupy 76 distinct phases modulo 32,768. A partition into full-alphabet permutation blocks could produce such matches only at the two phases that cross a block boundary. This excludes that partition at any fixed alignment.

## Higher-order measurements

- Previous-occurrence distances within each window had medians between 19,681 and 19,882 words. The corresponding iid control ranged from 19,633 to 19,804. Gaps touching a sample edge are censored and excluded from these medians.
- Each sampled window had 25–39 duplicate adjacent-pair occurrences and no duplicate triples. Both observations were comparable to the seeded iid and no-repeat controls. The absence of duplicates applies to triples within individual samples.
- The exhaustive 15-bit XOR histogram has a nonzero-bin chi-square per degree of freedom of 1.0046 relative to a uniform nonzero XOR. The exhaustive joint histogram on the seven high bits gives a conditional entropy of 6.9999066 bits and raw plug-in mutual information of 0.00009274 bits, close to its iid finite-count bias of 0.00009308 bits. This measures a coarsened one-step relationship. Given the full relevant history the verified recurrence determines the next word exactly.
- All 15 bit frequencies and flip counts are in the JSON. Neither adjacent bit tests nor frequency or repeat-distance tests identify the recurrence by themselves. Complete 524,287-word chunk entropies range from 14.95328 to 14.95544 bits. These smaller chunks provide fewer observations per symbol than the Step 23 windows.
- The sampled equal-symbol lag scan extends through 65,536 words, including the lags immediately around 32,768. It found no exact repeat period at the tested lags. The full recurrence walk found no internal reset or seed discontinuity. A much longer period or higher-level grouping is outside that claim.

## Functional relationships and runtime access

Slot 8 begins immediately after the verified header and ends at the round absolute offset 250,000,000, followed by the ten-byte separator and slot 5. This is compatible with a size target. The section descriptor is its verified container relationship. No other verified descriptor overlaps it. Known content bounds and supplemental ordinals resolve in slot 1, lexical records and postings occupy slots 2–3, the sparse-to-dense links resolve into slot 7, and the confirmed article bitmap resolves in slot 9. The respective counts of 1,421,239 content frames, 266,542 supplemental frames, 3,151,692 lexical records, 201 sparse records and 728,892 dense records do not supply a verified mapping into the recurrence. The earlier public LCG failures remain valid. The applicable as-stored PE evidence still provides no identified slot 8 consumer. [Section inventory](results/step19_sections.json) · [Frame classes](results/step19_frames.json) · [Article dependencies](STEP22_CONTENT_DEPENDENCIES.md) · [PE evidence](STEP23_TRACK_B_PE.md)

| Phase | Available evidence |
|---|---|
| Lemma search and article display | The supplied casa and libro search sessions contain eleven reported ReadFile windows, all outside slot 8. They touch slots 1, 7 and 10. Later captures verify cached article bytes from slot 1 during display. The logs do not isolate display from search. |
| Startup | No startup ReadFile trace was found in the project evidence. |
| Inflected-form search, nomenclature and bitmap display | Stored resource and rendering evidence exists, but no separately attributable ReadFile capture was found for these actions. |

The absence of logged reads cannot exclude application caching, OS caching, earlier startup reads or file mapping. The existing app process was still present at PID 20440. No new collector was running, and none was started. A warm manual lookup alone would not resolve the dependency question.

## Ranked roles

| Rank | Interpretation and confidence | Evidence for | Evidence against or missing | Prediction and next test |
|---|---|---|---|---|
| 1 | Generated numerical sequence, **verified as representation** | Exact byte coverage from 18 initial words and the same recurrence throughout | Generator provenance and intended use are open | An authorised comparison DAT with the same scheme will predict held-out words from its own seed |
| 2 | Size-filling or otherwise content-independent section, **plausible** | Compact recurrence, exact round ending, no verified content links | No startup access evidence or publisher confirmation | Compare normal startup and first queries in an authorised fresh session and check whether a second edition has the same recurrence or endpoint |
| 3 | Deterministic lookup or unrelated application resource, **possible** | A repeatable bank can supply generated values to a consumer | The as-stored PE and captured reads identify no consumer | Capture positive slot 8 access with a repeatable operation, then test whether access offsets change with the operation |
| 4 | Article auxiliary data, **low** | An indirect dependency can coexist with deterministic content | No verified article references, and observed search read windows miss slot 8 | A supported first-stage decoder trace should name the section and reproduce an entry with a documented slice |
| 5 | Search index or ordinary compressed article representation, **very low** | A consumer could use a fixed bank as one component | The bytes beyond the seed store no independently variable per-record information and there is no verified cross-index link | A proposed format must identify reproducible references and explain how different records become distinguishable given independently verified inputs |
| 6 | Other purpose, **open** | Physical structure can be established separately from intent | No positive evidence for a specific additional role | Document a distinct consumer or compare release variants |

The most informative runtime follow-up is a file-access capture started before a **separate authorised normal startup**, without touching the currently running instance. Include file open, reads, mapping and paging events where available, preserve offsets, and time-tag an idle baseline followed by a known article lookup. Use one known nomenclature or bitmap action only if a candidate slot 8 access first appears. Positive overlap can establish access and timing. A warm negative trace is insufficient. For the standalone decoder, prioritize an independently matched article-frame first-stage sample, leaving slot 8 aside unless a reproducible dependency surfaces.

## Reproduction and checks

```powershell
python -B zing2008_analysis/scripts/step24_slot8_structure.py
python -B -m unittest discover -s zing2008_analysis/tests -v
```

The probe uses NumPy and bounded read-only buffers. [Script](scripts/step24_slot8_structure.py) · [Machine-readable report](results/step24_slot8_structure.json) · [Charts](results/step24_slot8_charts.svg)

All five structural CLI tests passed. The post-experiment SHA-256 values matched both originals and are recorded in the JSON. The publisher draft remains unsent.
