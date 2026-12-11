# Step 39B — Correction and validation audit

The preferred policy yields **62,017 matches among 65,038 comparable primary Slot 7 records**, with 3,021 spelling disagreements and 47,750 distinct matching primary parents. It excludes primary parents reached through independently established training and validation relationships. The Step 39 prefix-family relationship and Decision B remain supported within the existing byte coverage. All 16 Step 38 masks retain their exact bytes and lengths.

## Documentation and extraction

Ran `git -c core.autocrlf=false apply --check Step39-docs.patch` from the analysis directory, then applied the patch with the same configuration. Verified the restored entries in `FINDINGS.md`, `HYPOTHESES.md` and `README.md`. Appended the audit to `PROGRESS.md` after preserving the original Step 39 entry.

A shared extractor now consumes the full initial marker, one byte for `FE` and three bytes for `53 5F FE`. The original four-byte slice consumed the first byte after the three-byte marker. The extractor returns the half-open field span in decoded payload coordinates and the first observed `FE` or `F4` terminator. The comparison projects the bytes within this span to lowercase ASCII letters. Internal control bytes remain in the decoded data and their positions remain intact.

Primary eligibility requires a recognized initial marker, a terminator within the known mask coverage, and at least four projected ASCII letters. The supplemental comparison requires a completely decoded, printable CP1252 body, at least four projected ASCII letters and a spelling outside the saved query and anchor exclusions. A fully covered printable supplemental body may supply a bare spelling. The original and corrected accounting were replayed with a separate read-only walk of the DAT Slot 7 section.

## Eligibility and count reconciliation

| Metric | Original extraction, direct-target policy | Corrected extraction, direct-target policy | Corrected extraction, projected-parent policy |
|---|---:|---:|---:|
| Primary fields passing the field screen before parent exclusions | 71,374 | 72,154 | 72,154 |
| Field-screen passes excluded by parent | 615 | 615 | 617 |
| Eligible primary fields after parent exclusions | 70,759 | 71,539 | 71,537 |
| Eligible fields without an eligible supplemental spelling | 6,483 | 6,499 | 6,499 |
| Genuine comparable records | 64,276 | 65,040 | 65,038 |
| Eligible matched records | 60,732 | 62,019 | 62,017 |
| Eligible mismatched records | 3,544 | 3,021 | 3,021 |
| Distinct matching primary parents | 46,469 | 47,751 | 47,750 |

The historical accounting treated 7,098 original field-screen passes as missing comparison targets. That comprised 6,483 genuinely missing targets and 615 excluded field-screen passes. Combining that bucket with the 3,544 genuine mismatches produced the original 10,642 reported mismatches. With the marker repaired and the direct-target policy, the same historical missing bucket is 7,114, comprising 6,499 genuinely missing targets and 615 excluded field-screen passes. The repaired marker adds 780 field-screen passes, 764 comparable records and 1,287 matches under the direct-target policy, while genuine mismatches fall by 523.

The corrected classification is mutually exclusive over 139,891 primary records. Under the preferred policy, 1,025 records are excluded first by validation parent, one has an unsupported initial marker, 63,479 lack a first-field terminator within the known bytes, and 3,849 have a terminated field with fewer than four ASCII letters. The remaining 71,537 records comprise 6,499 missing targets, 62,017 matches and 3,021 mismatches. Both policies include every genuine mismatch in the `mismatches` arrays of the cross-validation JSON, with Slot 7 ordinal, source offset, family, primary ordinal, candidate, field span and eligible supplemental spellings.

The shifted controls use the same classifier, with the shift applied to the supplemental lookup parent. A reserved source or lookup parent yields a validation exclusion. These controls measure how often a projected primary spelling matches an eligible spelling after the parent lookup moves.

| Lookup shift | Preferred comparable | Preferred matches | Direct-target comparable | Direct-target matches |
|---:|---:|---:|---:|---:|
| +1 | 57,121 | 38 | 57,124 | 38 |
| −1 | 57,538 | 1,401 | 57,541 | 1,401 |
| +10 | 55,998 | 0 | 56,001 | 0 |
| −10 | 56,210 | 60 | 56,212 | 60 |
| +1,000 | 54,435 | 0 | 54,437 | 0 |

## Primary ordinal 50650

The direct-target policy reserves the lemma-anchor and saved positive-posting target ordinals and Step 38 training and validation example parents. The preferred policy also resolves those saved supplemental targets to their primary parents through the DAT. The only additional excluded parent is 50650.

The audit independently re-read the saved positive posting lists from the DAT. The *librino* list at decimal offset 325481741 contains supplemental ordinal 734204 at positions 32 and 17. The *libro* list at offset 325481759 contains the same ordinal at positions 3 and 8. Its frame begins at offset 524582814, has signed marker −15 and stores big-endian primary ordinal 50650. The cross-validation JSON records the verified posting and frame offsets.

Primary Slot 7 records 463889 and 463890 resolve to parent 50650. Their first-field bytes project to `librare` and terminate with `F4` and `FE`, respectively. Supplemental ordinal 1157922 also resolves to 50650. Its Slot 7 record 604523 at offset 422520257 decodes to the fully covered printable spelling `librare`. Both primary records match under the direct-target policy. Excluding their shared parent removes two matches and one distinct matching parent.

## Mask and byte-preservation audit

The original mask loop accepted extracted ASCII fields without checking their supplemental match and XORed stripped, lowercased strings against raw payload bytes starting at position zero. The corrected probe selects matched rows directly from successful eligible comparisons. Their lexical agreement supports the parent comparison, while mask extension requires independently observed primary plaintext mapped to exact raw payload positions, with separate training and held-out evidence. Marker removal, ASCII filtering and case conversion alter that correspondence. The supplemental spellings also use the Step 38 masks. No independent position-verified plaintext beyond the masks was established. The two priority families, `abc0fa` and `b4d614`, and all other families retain the existing masks byte for byte. The audit proposes zero added positions.

The reconstructed envelopes matched the DAT for all 139,891 primary and 122,567 supplemental records in the audited blocks. Reconstruction includes the little-endian length, three-byte prefix, re-encoded known payload, every byte of the unknown suffix, optional pad, and big-endian trailer. The existing lossless exports were preserved. The primary encoding JSON distinguishes 5,364 fully mask-covered bodies from the 5,298 that are fully printable. The field report counts control sequences in bytes, which prevents matches across adjacent hexadecimal nibbles. For example, the corrected `F4` count is 19,816, compared with 20,232 hexadecimal substring hits in the original report. It separately records 136,068 leading `FE` markers, 3,822 leading `53 5F FE` markers and the single `15`/ `000Fronte` exception.

## Remaining uncertainties

The ASCII comparison omits capitalization, accents, punctuation, and intervening control bytes. Same-parent alternate spellings, homographs, and incomplete mask coverage limit interpretation of agreements and disagreements. The meaning of embedded controls and unknown tails, and how the application selects a primary Slot 7 record, remain open.

## Integrity and reproduction

| Source | Verified SHA-256 |
|---|---|
| `ZING2008.DAT` | `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962` |
| `zan.exe` | `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d` |
| `zan-analysis.exe` | `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7` |

The original Step 39 report, JSON files and regression log were preserved. The DAT was opened read-only and both executables were checked by hash. All 23 existing tests and eight new tests passed. The existing integration test also checks the DAT-derived exclusion discrepancy. Step 40 remains pending.

```powershell
python -B .\scripts\step39_primary_lexical_format.py --output-directory .\results\step39b_recheck
python -B -m unittest discover -s tests -v
```

[Primary encoding](results/step39b_primary_encoding.json) · [Cross-validation and complete mismatch lists](results/step39b_cross_validation.json) · [Field analysis](results/step39b_field_analysis.json) · [Mask audit](results/step39b_mask_extension.json) · [Regression log](results/step39b_regression.log)
