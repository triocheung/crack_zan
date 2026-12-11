# Step 39 - Related primary Slot 7 lexical format

## Decision

**B - Validated mask correspondence and meaningful lexical fragments, with unresolved field semantics.**

The 16 supplemental-prefix masks map to 16 primary prefixes by toggling `0x08`
in the second prefix byte. The primary block `[403396,543286]` contains exactly
139891 records. Applying the corresponding existing Step 38 masks reproduces:

- 136068 records beginning `FE`
- 3822 records beginning `53 5F FE`
- one record beginning `15`, at Slot 7 ordinal 403396, containing `000Fronte`

This reproduces the independent observations exactly. The three representative
records also match the expected prefixes, boundaries and primary ordinals.

## Reproduction

The reproducible probe is `scripts/step39_primary_lexical_format.py`. It
validates the three SHA-256 values, loads the existing Step 38 mask evidence,
maps each primary prefix as `supplemental_prefix[1] ^= 0x08`, and emits
lossless record annotations. No Ghidra, application launch, executable analysis
copy execution or generic codec test was used.

`zing_dat.py slot7-primary --first ORDINAL --count COUNT` provides the
standalone primary lexical mode. It preserves the raw length, body, padding,
trailer, source offset and primary frame, and reports known, unknown and
family bytes separately.

## Cross-population validation

The reproduced ASCII comparison gave 71374 comparable records, 60732 matches
and 10642 mismatches, with 46469 distinct primary parents. This is close to,
but not identical to, the independent reviewer's 65038 comparable records,
62017 matches and 47750 distinct parents. The discrepancy is consistent with
different exclusion and field-extraction boundaries: this reproduction
explicitly excludes Step 38 training/validation example parents, lemma-anchor
targets and saved positive-query populations, and uses an observed first
`FE`/`F4` terminator for the primary first field. The mismatch set and all
source bytes remain in `step39_cross_validation.json`.

The primary-trailer shift controls were strongly negative:

| Shift | Comparable | Matches | Mismatches |
|---:|---:|---:|---:|
| +1 | 59049 | 38 | 59011 |
| -1 | 59441 | 1415 | 58026 |
| +10 | 58419 | 0 | 58419 |
| -10 | 58628 | 60 | 58568 |
| +1000 | 56588 | 0 | 56588 |

The shift controls support article-ordinal relationship identity rather than
nearby or large-offset relationships.

## Representative records

| Query | Slot 7 | Primary | Decoded prefix |
|---|---:|---:|---|
| casa | 532412 | 15690 | `FE DC 63 61 AA 73 BF 61 FE DC 63` |
| libro | 536687 | 50662 | `FE DC 6C 69 AA 62 72 6F FE DC 6C 69 AA 62 72` |
| zampillare | 518205 | 101992 | `FE 7A 61 6D 70 69 6C 6C 61 AA 72 65 FE 7A 61 6D 70` |

The raw body, length, optional pad and trailer for all three are preserved in
`step39_primary_encoding.json`.

## Field characterisation

The field audit shows substantial:

- `FE`: 196102 occurrences
- `53 5F FE`: 3822 record starts
- `F4`: 20232 occurrences
- `AA`: 99699 occurrences
- `AB`: 25153 occurrences
- `BC`: 15256 occurrences
- `BD`: 3951 occurrences
- `BF`: 2955 occurrences
- `DC`: 15184 occurrences
- `D8`: 15100 occurrences

Repeated ASCII and field-adjacent fragments are retained in
`step39_field_analysis.json`. `FE` and `F4` are reliable observed field
terminators in the comparison, but byte appearance alone does not establish
their complete application meaning. `AA`, `AB`, `BC`, `BD`, `BF`, `DC` and
`D8` surround plaintext and numeric or accent-like contexts; their roles remain
unverified. `15` is a literal-start exception rather than a general
second-field rule.

Records sharing a primary article ordinal are also retained for homograph,
numeric-suffix and variant comparison. No capitalization, punctuation or
stress/syllabification semantics are assigned without independent plaintext
evidence.

## Mask extension

No new mask position passed independent held-out support in this pass.
The priority `abc0fa` and `b4d614` families remain at zero candidate extensions:
all cross-population proposals had no independently supported contiguous byte
after the existing Step 38 mask. Thus no previously validated mask byte was
changed and no guessed plaintext was promoted to verified.

## Integrity and regression

Verified source hashes:

| File | SHA-256 |
|---|---|
| ZING2008.DAT | `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962` |
| zan.exe | `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d` |
| zan-analysis.exe | `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7` |

The full suite ran 23 tests: the 19 existing tests and four targeted Step 39
tests. All passed. Reproducible scripts and raw/decoded representative data are
in the deliverable JSON files.

## Strongest next experiment

The next discriminating experiment is a held-out primary/supplementary
cross-population pass that first fixes identical exclusion and field-boundary
rules, then reserves additional longer spellings for independent confirmation.
This should especially target `abc0fa` and `b4d614`, and should identify exact
repeated field grammar rather than applying guessed letter bytes.
