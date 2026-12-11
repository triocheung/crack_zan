# Step 23 — Format identification and decoder feasibility

| Track | Result |
|---|---|
| [A — Slot 8](STEP23_TRACK_A_SLOT8.md) | Every 15-bit value occurs, and zero of 124,989,994 adjacent pairs match. This gives comparative work a strong structural fingerprint. |
| [B — PE inventory](STEP23_TRACK_B_PE.md) | The as-stored x86 executable exposes a loader-facing import table. The companion executable contains an exact zlib 1.1.3 inflate credit. No DAT codec binding was established. |
| [C — Comparisons](STEP23_TRACK_C_COMPARISONS.md) | Ragazzini 2008 is the strongest accessible comparison target based on contemporaneous documentation. Binary compatibility remains unverified. |
| [D — Publisher enquiry](STEP23_TRACK_D_ENQUIRY_IT.md) | Italian draft prepared and unsent. |

## Current decoder hypotheses

| Rank | Hypothesis | Supporting evidence | Contradictory or missing evidence | Decisive check |
|---|---|---|---|---|
| 1 | Stored data passes through article processing before rendering | Removing verified annotation commands from the full zampillare intermediate reproduces its rendering | The input to the annotation producer remains unidentified | Match one complete first-stage output to its exact frame input, then validate on libro |
| 2 | A custom serialization or token expansion stage precedes annotations | The annotated text and commands are structured, and the container has separate frame and resource references | No stored token has a verified expansion or vocabulary reference | Predict and verify the same expansion in two distinct known articles |
| 3 | A standard codec participates somewhere | The local companion includes a versioned inflate implementation credit | No confirmed DAT call path or validated direct frame decode | Establish the exact API, input offset and length, output bytes and any dictionary identifiers before rerunning a targeted codec test |
| 4 | Slot 8 contributes directly to article decoding | It is a large, separate bank with a measurable sequence constraint | No verified article reference into it, symbol frequencies show no semantic structure | Trace a documented, authorised slot 8 reference from the article producer and confirm it on a second frame |
| Unranked | An access-controlled transform is involved | As-stored executable packaging limits static visibility | No verified evidence connects protection to the DAT article payload | Seek published or publisher-supplied format evidence. End the branch if access-control circumvention would be required. |

## Next experiment

Compare an authorised, normally installed Ragazzini 2008 database against Zingarelli 2008 using the existing structural CLI. Validate its native section boundaries before calculating the adjacent-repeat statistic in any corresponding 15-bit bank. Compare bounded windows at the start, middle and end, then run an exhaustive scan if they agree. Check the same windows off by one byte and in a different section as controls. If both editions share the container and sequence rule, compare content envelopes and select one exact input for a first-stage format test. If the container matches but the bank is absent, test whether the shared article envelope can be studied without slot 8.

The independent publisher route can provide a paired zampillare first-stage sample and a reserved libro validation case. No UI lookup is required for either current path.

## Verification

All five existing CLI regression tests passed. The two slot 8 histograms sum to their expected symbol and pair counts, and the chart parses as SVG. The existing dictionary process was observed at PID 20440. Post-experiment SHA-256 matched both verified baselines.

- `ZING2008.DAT` — `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962`
- `zan.exe` — `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d`
