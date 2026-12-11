# Step 41 - Repeated-field mask recovery

## Overall decision

**B for the general method; A for family 5074e6's seven candidate positions within a structural and independent evaluation.**

Family `5074e6` reproduces all reviewer observations exactly. Zampillare was excluded during derivation and exactly validates the complete 24-byte target after candidate recovery. The production decoder remains unchanged until independent cross-population evidence and blind recovery requirements are incorporated into the versioned mask model.

## Family 5074e6 reproduction

Existing baseline:

```text
8E 72 50 79 2F 22 E2 35 DE AD BA AE 8E 8B B5 BE 5D
```

Candidate extension:

```text
BF 2D 81 80 8C 6F 8A
```

The original-mask-only eligibility procedure found 5,507 eligible records after excluding primary ordinal 101992. It found 939 distinct qualifying 24-byte parents, and candidate decoding produced 939 identical halves.

| Position | Candidate | Supporting records | Contradictions |
|---:|---:|---:|---:|
| 17 | BF | 5507 | 0 |
| 18 | 2D | 4930 | 0 |
| 19 | 81 | 4930 | 0 |
| 20 | 80 | 4165 | 0 |
| 21 | 8C | 4165 | 0 |
| 22 | 6F | 3214 | 0 |
| 23 | 8A | 3214 | 0 |

## Repetition audit

Fully covered and partially covered records are classified separately. A second field that ends exactly at the original envelope boundary is complete; absence of a FE marker does not change that boundary result.

Across all 139,891 primary records:

- 56,212 repeated-FE observations remain.
- Exact first/second field repetition requires both halves and is measured by existing validated coverage.
- Records with numeric suffix observations, F4 controls and 53 5F FE prefixes are retained separately.
- The 15/000Fronte exception remains excluded from ordinary lexical-field interpretation.

## Blind recovery

The existing mask bytes are used as withheld ground truth. Mask truncations are generated without candidate bytes or runtime plaintext.

Family `5074e6` recovered ten previously hidden original mask positions across truncation trials with zero incorrect predictions and zero unsupported predictions. The candidate tail positions 17-23 are not direct hidden-ground-truth bytes, so they rely on repeated-field support plus independent zampillare and supplemental validation.

The negative controls reject midpoint shifts, mismatched halves, F4-containing eligibility, incorrect family prefixes and non-repeating complete records.

## Cross-population validation

The 5074e6 experimental mask increased supplemental complete coverage from 101,674 to 101,736. The complete population remains 122,567 records. Sixty-two additional records become complete and printable; no contradictory known evidence or unprintable result was observed in this structural pass.

Printability and ordering are supporting evidence only; these completions are not claimed as independent lexical verification where no separate key, posting or runtime evidence exists.

## Zampillare independent evaluation

Zampillare was excluded from derivation. Independently applying the repeated-field candidate to record 518205 reproduces:

```text
FE 7A 61 6D 70 69 6C 6C 61 AA 72 65
FE 7A 61 6D 70 69 6C 6C 61 AA 72 65
```

This exactly matches the runtime suffix at annotated bytes `[81,105)`, and re-encoding produces the original payload bytes. This confirms A1 for the runtime correspondence, while the article payload relationship remains unresolved.

## Coverage

Primary baseline:

- 5,364 complete byte-covered bodies
- 5,298 complete printable bodies
- 134,527 partial bodies

Family `5074e6` experimental coverage changes byte coverage from 883 to 4,514 and printable coverage from 875 to 4,498. Supplemental family `5074e6` coverage changes from 7,799 to 7,861 complete printable records.

No production decoder mask was overwritten.

## Article relevance

This evidence is specific to repeated Slot 7 lexical fields. It does not establish that article payload bytes use family `5074e6`, nor that the same XOR mask appears in the 534-byte zampillare stored payload.

The strongest next experiment remains an authorized first-stage trace or intermediate zampillare export identifying the producer of the 1,540-byte annotated buffer, with libro held out as a second article.
