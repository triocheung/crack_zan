# Step 25 — Slot 8 and article-processing dependencies

The examined container structures do not identify a consumer for slot 8. Its physical representation is settled, so the standalone parser should preserve its descriptor and prioritise article-payload decoding. A fresh file-access capture is useful for classifying the section's runtime role if it can be collected during an authorised normal startup.

## A. Container evidence

Bank 0 slot 8 begins at byte 20,010, immediately after the two descriptor banks, and ends at byte 250,000,000 exclusive. The descriptor at byte 90 stores two big-endian 32-bit bounds followed by the big-endian 16-bit tag 1. That tag is shared by all 51 populated descriptors, including empty intervals and known resources. Neither bound is aligned to 2,048 or 4,096 bytes. The bounds are even. Ten zero separator bytes follow the section before slot 5, matching the container's separator convention.

Only the first 36 bytes and section extent are needed to reconstruct its contents under the verified recurrence. The round ending is consistent with a physical size target. No verified frame pointer, lexical posting, sparse anchor, numbered bitmap or rendering-derived bitmap reference points into slot 8. Known references resolve in the explicitly examined sections. This does not rule out an unobserved, dynamically computed dependency. Executable evidence still identifies no consumer. [Step 24 recurrence and runtime scope](STEP24_SLOT8_STRUCTURE.md) · [Verified article dependencies](STEP22_CONTENT_DEPENDENCIES.md) · [Static PE evidence](STEP23_TRACK_B_PE.md)

## B. Runtime trace protocol

The existing eleven ReadFile windows cover the recorded `casa` and `libro` search sessions, with no slot 8 overlap. Later cached byte comparisons corroborate the article data in slot 1. The old evidence has no explicit startup, first-load, idle, inflected-search, nomenclature or bitmap event windows. No fresh trace was collected, and the live dictionary remains open.

To capture the missing startup and load evidence without disturbing the current instance, use a separate authorised, normally working installation or another Windows session if the application runs normally there. If no separate session is possible, capture the next ordinary startup after you choose to close the application yourself. A second launch that merely focuses the existing window is a warm control.

1. Run Microsoft Sysinternals Process Monitor as administrator. Stop its initial capture with Ctrl+E if running, then clear events with Ctrl+X. Set a backing file if needed. Show File System and Process/Thread events. Keep **Drop Filtered Events** disabled and avoid a process-name-only capture filter, so paging I/O under other PIDs remains available. [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) · [Microsoft capture instructions](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/troubleshoot-apps-start-failure-use-process-monitor)
2. Record local times on the same clock as Procmon. Start capture with Ctrl+E before launching the dictionary as usual. Mark `startup` from launch to the first visible application window. Mark `initial_dictionary_load` from the next distinct product-open action through readiness. If the application auto-loads, use `startup_and_load` and record that the UI cannot separate the two. Leave it untouched for about ten seconds as `idle`.
3. Enter **libro** and select the lemma search mode if the UI offers it. Mark `lemma_search` from submitting the query through appearance of results. Mark `article_display` from selecting the main result to visible rendering. If the query immediately displays the article, use `lemma_search_and_display` for the combined phase.
4. Query **zampillano** using the inflected-form option if present, recording `inflected_form_search` and the actual result. Return to **libro** and mark `nomenclature_display` around opening its nomenclature link. If a separate bitmap action is offered, time it as `bitmap_display`. If images appear automatically, record this in the overlapping article or nomenclature phase. Leave gaps between actions and label any idle baseline separately.
5. Stop Procmon capture. Save a native PML locally for stacks and mapping evidence. For export, filter the existing events by the exact DAT path if desired, preserving all PIDs and operation types, then save CSV with **Time of Day, Process Name, PID, Operation, Path, Result, Detail**. Note the app PID and exact DAT path as displayed in the capture. Save phase times as a same-day JSON array whose rows have `phase`, `start` and `end` fields. Use local `HH:MM:SS.fffffff` or English 12-hour Procmon times. If a phase was inseparable, give the combined phase a single interval.
6. Run the command below. For positive overlaps, inspect the operation result, DAT path, PID, duration and available stack and paging flags in the PML. A read covering the end of the header and start of slot 8 should be distinguished from a read directed deep into slot 8. A mapping with no offsets establishes at most a mapping event. Other-PID rows remain unattributed by the script.

```powershell
python -B zing2008_analysis/scripts/analyse_dat_access.py captured.csv --app-pid 1234 --dat-path 'E:\path\ZING2008.DAT' --phases phases.json
```

A fresh process reduces application-cache carryover. It does not clear OS caches, and normal cached reads need not imply physical disk traffic. Mapped accesses can be served from resident pages and may leave only indirect evidence. Keep the test read-only and distinguish logged access from semantic use. The synthetic control verified two partial overlaps, phase assignment, a non-ranged mapping event, a read starting exactly at the section end and rejection of a same-named DAT on a different drive.

## C. Article processing

[Pipeline diagram](STEP25_ARTICLE_PIPELINE.md)

| Article | Linked frames and offsets | Payloads | Verified downstream evidence |
|---|---|---|---|
| zampillare | 101,992 at 470,247,094 | 534 bytes | A 1,540-byte Windows-1252 annotated span aligned at byte 34 produces the exact 1,216-byte rendering after removing the observed annotation classes. |
| libro | 50,662 at 447,437,121, 50,663 at 447,440,360, 50,664 at 447,441,906 | 3,233, 1,540, 458 bytes | Two buffers matched the 9,818-byte main rendering. Parsed headword, grammar, etymology and six numbered senses agree with the preserved reference. Frame-to-rendering cardinality remains unknown. |
| casa | 15,690 at 431,893,828, 15,691 at 431,897,493 | 3,659, 1,984 bytes | Removing observed commands from the 211-byte annotated etymology produces its exact 198-byte rendered fragment. Definition and grammar captures are also partial. |

The consolidated check revalidated the saved bytes for all three articles. The `libro` check is a downstream rendering round trip. The `zampillare` and `casa` checks validate the observed annotation-to-rendering rule at full-article and fragment widths respectively. No check traverses the missing stored-payload transformation. Supplemental and nomenclature links do not establish concatenation into an article. One `libro` bitmap resolves in slot 9 at the rendering stage.

The public follow-up found the official current dictionary consultation and database installation instructions, plus historical product documentation. It yielded no publicly documented legacy first-stage export, format specification or SDK applicable to this file. The existing technical enquiry remains unsent. A documented authorised diagnostic sample or export retains priority. [Current digital consultation](https://assistenza.zanichelli.it/support/solutions/articles/4000176446-come-faccio-a-consultare-i-dizionari-digitali-zanichelli-) · [Current app database installation](https://assistenza.zanichelli.it/support/solutions/articles/4000223721-come-faccio-a-installare-l-app-dizionari-zanichelli-) · [Earlier comparison research](STEP23_TRACK_C_COMPARISONS.md)

## D. Comparative utility

```powershell
python -B zing2008_analysis/scripts/compare_cdbook.py ZING2008.DAT 'E:\authorised\RAGAZZINI.DAT' --baseline-exe zan.exe --candidate-exe 'E:\authorised\rag.exe'
```

The tool examines the verified two-bank descriptor profile, absolute intervals, frame envelopes against their complete boundary table, sparse and dense index envelopes and trailer bounds, the sparse lexical directory, resource signatures and optional PE/version metadata. Three bounded windows test the established recurrence parameters. The tool reports the candidate seed only when the windows match. Use `--candidate-generated-slot` if independent structural evidence identifies an equivalent bank-0 slot elsewhere. It reports profile rejection for unsupported layouts. A sampled recurrence match does not establish general binary compatibility.

A self-comparison reproduced the known sections and six TrueType fonts, eighteen BMPs, two WAVE resources and twelve interface INF resources. It traversed 1,421,240 indexed positions, with 902,501 nonnegative frames, 266,542 supplemental frames and 252,197 four-byte zero records. This distinguishes the indexed count from the largest ordinal, 1,421,239, which was previously reported as the frame count in the Step 24 machine-readable dependency summary. All 201 sparse anchors matched dense record starts, and the sparse lexical directory yielded 3,555 keys. No independently licensed comparative DAT was available. [Self-comparison JSON](results/step25_comparison_self_control.json)

## E. Priorities

| Hypothesis | Confidence and support | Contrary or missing evidence | Falsifiable prediction and minimum experiment |
|---|---|---|---|
| Generated size filler | Plausible. Round endpoint and a 36-byte seed determine the run | A normal-operation consumer is unknown | A corroborating edition has a similar span or endpoint with title-independent recurrence parameters. Compare two legitimate copies, then check a fresh-start trace for attributable, interior reads. |
| Deterministic lookup or other auxiliary resource | Possible. A reader could address generated values | No link into the section or observed consumer | Show repeated progression of interior reads for a particular action, with a different pattern in an idle control. |
| Article first-stage dependency | Low. A static generated bank could theoretically serve multiple articles | Saved searches miss it, and known render-time bitmap lookup resolves elsewhere | Obtain one documented first-stage frame sample that names the consumed interval and reproduce output for a holdout. |
| Per-article payload stream or lexical index | Very low. Fixed-width words alone are compatible with many representations | Everything after the seed is recovered from the same fixed recurrence, and the verified indexes reside elsewhere | Demonstrate independently verified per-record references and explain how variable article data is supplied. |

Deprioritise slot 8 until a positive consumer observation appears. The parser's highest-value experiment is a documented first-stage transformation for **zampillare**, starting at its exact 534-byte payload or whatever input interval the specification names. Preserve the first-stage bytes and any pre-markup record. Validate against the existing exact annotated/rendered alignment, then run the same documented path on the independently captured **libro** holdout. This approach needs neither new UI captures nor another broad codec sweep.

All five CLI regression tests passed. Both original SHA-256 digests matched their baselines after the experiments. [Consolidated machine-readable results](results/step25_functional_classification.json)
