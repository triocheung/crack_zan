# Step 38 — Slot 7 lexical encoding and supplemental records

## Decision A — Validated within the supplemental cohort

All 16 prefixes in the 122,567 supplemental-target Slot 7 records identify reusable, position-dependent XOR masks. The decoder recovers complete printable CP1252 text in 101,674 records and a verified byte prefix in 20,893. It decodes 1,132,186 payload bytes and preserves 52,976 unknown payload bytes verbatim. It does not cycle any mask beyond the independently covered positions.

The saved lookup candidates contain one exact indexed spelling each for **casa**, **libro**, and **zampillare**. Each exact record lies in the corresponding first read and reaches the expected primary article through the supplemental frame. The **libro** candidate set is fully resolved by lexical evidence. Two **casa** candidates and one **zampillare** candidate lack a Slot 7 reference and remain lexically unresolved. The captures establish read containment and structural links. Selection inside the process remains unobserved.

## Full DAT survey

The Step 19/20 envelope walk covered 728,892 records in half-open interval `[0x185f46cf, 0x19564a4b)`: a little-endian uint16 length, body, optional zero byte, and big-endian uint32 trailer. There are **31,951 distinct complete three-byte prefixes** across the section. The classification and complete prefix counts are in the encoding JSON. The 44 two-byte bodies cannot supply a three-byte prefix, and the 100 exactly three-byte bodies have no suffix under this projection. All 144 target nonnegative frames and are listed with raw bodies and offsets.

The 122,567 supplemental-target records occupy the contiguous range 543,288–665,854 inclusive. Each targets a different frame, in ascending even supplemental ordinal order, with 96,794 distinct primary parents. The previously generated supplemental audit also records 80,078 even supplemental frames omitted by this index. All 168 references from the Step 37 relationships match their raw DAT envelopes and cover the same 16 prefixes. These 16 exact prefixes occur only in the supplemental block. Toggling `08` in their second byte produces another set of 16 prefixes found on 139,891 referenced-primary records. That correspondence alone does not establish the plaintext layout of the other block.

Within the supplemental block, prefix association with body length is weak (Cramér’s V 0.01358), as is association with record ordinal grouped into 10,000-record bins (0.01100). Every family has a broad span and overlapping lengths. The prefix itself is the observed mask selector. The earlier Slot 2 masks were recovered from sparse plaintext anchors and keyed by the first mask byte; those anchors do not establish the Slot 7 assignment rule. None of the 16 supported Slot 7 mask prefixes occurs as a complete slice anywhere in any known Slot 2 mask. No short cyclic period fits a Slot 7 mask with at least four observed comparison bytes. Reuse here means the same indexed XOR bytes across records in a family.

## Independent validation

The independently decoded lemma-field anchors link spellings via positive Slot 2 postings to primary content ordinals. The experimental association required a Slot 7 trailer pointing to a supplemental frame whose explicit parent is an anchor target, and a body exactly three bytes longer than the CP1252 anchor spelling. That join proposes a label and can include a different spelling linked to the same parent. The three target words and all other saved posting-query spellings were reserved. The remaining examples were split by SHA-256 of the casefolded, accent-stripped lemma, with first byte below 171 assigned to training. The same normalized spelling cannot appear in both sets.

At each position, a strict majority of distinct training lemmas proposes the byte. At least one distinct held-out lemma must independently reproduce it. The decoder stops at the first unsupported position. Validation dissent remains visible even when another held-out lemma confirms the trained byte. Across 189 training and 94 held-out record associations, the held-out results were **77 exact**, **7 partial**, and **10 disagreements** with the proposed anchor spelling. No record had more than one length-compatible anchor label under this join. Multiple Slot 7 spellings can share a parent.

| Prefix | Records | Body lengths | Training | Held out | Exact held out | Validated mask in hex | Unknown positions through maximum |
|---|---:|---:|---:|---:|---:|---|---:|
| `0fffe8` | 7,527 | 4–25 | 11 | 7 | 5 | `b0b9b1c3eed97bc92b154201d1` | 9 |
| `16d8d7` | 7,665 | 4–25 | 11 | 10 | 10 | `4ec5c7010589cbab4b1721` | 11 |
| `18411a` | 7,754 | 4–25 | 11 | 4 | 4 | `302466eb7cee0f4befa0df` | 11 |
| `2315ad` | 7,756 | 4–26 | 14 | 4 | 2 | `1cd5eb5860358357e13915df47` | 10 |
| `47ad81` | 7,688 | 5–26 | 14 | 7 | 6 | `5ef74b2996cf3cccc4f9f3e131b9e4` | 8 |
| `5074e6` | 7,862 | 4–29 | 13 | 9 | 9 | `8e7250792f22e235deadbaae8e8bb5be5d` | 9 |
| `57c451` | 7,611 | 4–26 | 14 | 5 | 5 | `85860f01bd50711a594d53d6b3` | 10 |
| `6855b7` | 7,525 | 4–26 | 6 | 7 | 4 | `b2c54381e32a0d90aa0610f1` | 11 |
| `7e3ebf` | 7,760 | 4–24 | 9 | 6 | 5 | `51543c07e7f6f701f74561` | 10 |
| `8ae10a` | 7,587 | 4–25 | 9 | 8 | 5 | `c8fbbf7647201b6489b5e5fd48` | 9 |
| `96ccd0` | 7,644 | 4–25 | 11 | 8 | 5 | `d68fde6d73058e5aa39d6f2c805d` | 8 |
| `abc0fa` | 7,601 | 4–25 | 7 | 2 | 1 | `bc691e91d70f0d87ac` | 13 |
| `b4d614` | 7,526 | 4–25 | 8 | 3 | 3 | `5f4cd1964ff44134ff` | 13 |
| `c57fc9` | 7,775 | 4–25 | 13 | 3 | 3 | `b7ee8e553ec88c792bdb1c` | 11 |
| `e1b405` | 7,597 | 4–27 | 16 | 4 | 4 | `6d1141072e1d54f6a787e28ef7` | 11 |
| `e85ba4` | 7,689 | 4–26 | 22 | 7 | 6 | `4b6463b940b109b984e478f472554e` | 8 |

The overall model has high confidence from independent spelling agreement, coverage across all families, and ordering. Confidence is lower for positions with a single held-out confirming lemma or dissent. For example, `abc0fa` has a full held-out match for `rimestato` and a first-byte disagreement for the parent-associated anchor `engannare`, whose Slot 7 text decodes to `ingannare`. Other disagreements include `fecundo` → `fecondo` and `klimax` → `climax`. These are different spellings associated with the same parent; the audit retains both and leaves the lexical classification of each variant open.

Every one of the 87,422 adjacent pairs with two complete decoded words is strictly ascending after case folding and accent stripping. The remaining 35,144 adjacent pairs have at least one incomplete word. The first decoded byte increases at 29 boundaries and is equal at 122,537, with zero decreases. In raw prefix order, there are 58,536 decreases. Prefix consistency also holds in the three supplied examples: `0fffe8` decodes the suffixes as `casa`, `libriccino`, and `zampeggiare` for supplemental ordinals 1,060,772, 1,157,972, and 1,296,990, respectively.

Saved positive postings independently support eight complete decoded spellings through their primary targets, including `stracciare` and the linked `libro` spellings `libriciattolo`, `librino`, `librone`, and `libruccio`. The independently established inflected targets for `stracciassero` (827,528 → 90,934) and `zampillino` (853,055 → 101,992) fall outside the indexed supplemental cohort. No complete decoded occurrence of either spelling was found in this pass. Those controls constrain the relationship between the navigation set and the wider posting index.

The earlier `key_length + 2` experiments remain in the encoding JSON. They obtained 173 length-and-target associations and a 12-byte primary-target `zampillare` candidate at Slot 7 ordinal 87,431. Their negative Slot 2, chaining and CRC controls describe that projection, including the limited interpretation of pairwise Slot 6/7 XOR. The verified supplemental `zampillare` is the separate 13-byte-body record at ordinal 665,212.

## Step 37 candidate resolution

All 20 DAT-backed Slot 7 envelopes in the 23 direct-candidate set lie fully inside the corresponding recorded first read. The other three supplemental frames have no Slot 7 record in the complete section walk. Each exact chain also agrees with saved positive postings and the read-4/read-5 primary controls. Frame spans are half-open.

| Query | Slot 7 ordinal / envelope start | Supplemental ordinal / frame span | Primary ordinal / frame span | Saved first read |
|---|---|---|---|---|
| casa | 561,636 / 421,690,509 | 1,060,772 / [545,106,154, 545,106,196) | 15,690 / [431,893,828, 431,897,493) | [421,681,664, 422,205,952) |
| libro | 604,552 / 422,520,825 | 1,157,986 / [547,838,952, 547,838,994) | 50,662 / [447,437,121, 447,440,360) | [422,459,904, 422,984,192) |
| zampillare | 665,212 / 423,680,123 | 1,297,006 / [551,715,805, 551,715,849) | 101,992 / [470,247,094, 470,247,634) | [423,643,136, 424,167,424) |

The other six indexed `libro` candidates decode to distinct spellings. `casa` still has unindexed candidates 1,060,770 and 1,060,774, and `zampillare` has unindexed candidate 1,296,998. The candidate JSON retains all 23 resolved frame chains and the first-read result for each available Slot 7 record.

## Reproduction and integrity

From `zing2008_analysis`:

```powershell
python -B .\scripts\step38_lexical_audit.py
python -B .\scripts\zing_dat.py slot7-lexical --first 561636 --count 1
python -B -m unittest discover -s .\tests -v
```

`slot7-lexical` defaults to JSON Lines and accepts `--output` for a **new** JSON or JSON.gz array. It preserves the raw body, optional pad, trailer, and offsets. Unknown bytes stay in the output, and the decoder only emits complete printable text when the entire supplemental suffix is covered. All 122,567 supplemental envelopes were reconstructed and compared with the original DAT bytes. The existing lossless exports were retained. The DAT was opened read-only. This step used saved captures and required no application launch or executable analysis.

| File | Verified SHA-256 |
|---|---|
| ZING2008.DAT | `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962` |
| zan.exe | `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d` |
| zan-analysis.exe | `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7` |

The 19-test suite includes deterministic report reproduction, byte-level independent support, first-read bounds, unknown-byte preservation, CLI re-encoding, and protection against overwriting existing output. [Regression log](results/step38_regression.log)

The remaining discriminating evidence is independently identified longer spellings for uncovered positions, especially in `abc0fa` and `b4d614`, and an authorized schema or already available evidence linking the unindexed frames to query keys. A separate study would be needed for the other Slot 7 body layouts.

[Prefix and structural audit](results/step38_slot7_encoding.json) · [Mask evidence](results/step38_mask_validation.json) · [Candidate resolution](results/step38_candidate_resolution.json) · [Earlier supplemental structural audit](results/step38_supplemental_records.json)

