# Zingarelli 2008 binary analysis

The source is the 625,448,038-byte `ZING2008.DAT` in the repository root. All probes open it read-only. They use Python 3.8 or later and the standard library, and accept an optional source path except for the executable probe.

Run these from the repository root. Replace `python` with the full interpreter path if Windows resolves it to the Store alias.

```powershell
python -B zing2008_analysis/scripts/step09a_inspect_regions.py
python -B zing2008_analysis/scripts/step09b_analyse_indexes.py
python -B zing2008_analysis/scripts/step10_extract_lexical_data.py
python -B zing2008_analysis/scripts/step11_trace_content.py
python -B zing2008_analysis/scripts/step12_trace_lexical_postings.py
python -B zing2008_analysis/scripts/step13_probe_payloads.py
python -B zing2008_analysis/scripts/inspect_zan.py
```

The captured reports are in [results](results/). The JSON exports contain [sparse lexical keys](exports/sparse_lexical_keys.json), [content frame samples](exports/content_frame_samples.json) and [lexical posting samples](exports/lexical_posting_samples.json). The posting probe accepts repeated `--query` arguments. It uses the observed prefixes of 16 lexical masks, so queries beyond those lengths have partial or no mask coverage. Matches outside the lemma bucket can point to occurrences in other fields or supplemental records. The encoded content payloads still need a decoder.

The Windows startup probe `scripts/inspect_runtime_startup.py` takes the path to an isolated copy of `zan.exe`, `zan.bin` and `ZING2008.DAT`. It records loaded modules and stops its own child process at the end of observation.

For an already running instance, use `python -B zing2008_analysis/scripts/inspect_live_runtime.py PID --database ZING2008.DAT`. This reads process metadata and compares selected cache signatures without changing the process. To reproduce the lemma-field anchor export, add `--lemma-anchors zing2008_analysis/exports/lemma_field_anchors.json` to the lexical posting command.

With the main `libro` entry displayed, add `--libro-render-output zing2008_analysis/exports/libro_runtime_rendering.json` to save a rendering span only when two matching copies and the verified article signatures are present.

With the main `zampillare` entry displayed, use `--zampillare-render-output zing2008_analysis/exports/zampillare_runtime_rendering.json` instead. The probe also records an annotated span when removing the observed command classes reproduces the rendering exactly.

With the main `casa` noun entry displayed, use `--casa-render-output zing2008_analysis/exports/casa_runtime_rendering.json`. If a complete verified span is unavailable, this saves separately bounded fragments that should not be passed to the complete-reference validator.

```powershell
python -B zing2008_analysis/scripts/parse_rendering.py zing2008_analysis/exports/libro_runtime_rendering.json zing2008_analysis/exports/libro_rendering_parsed.json
python -B zing2008_analysis/scripts/step17_frame_context.py
python -B zing2008_analysis/scripts/validate_rendering.py --sample REFERENCE_JSON CANDIDATE_PATH --sample SECOND_REFERENCE_JSON SECOND_CANDIDATE_PATH
```

The validator accepts raw Windows-1252 markup or a JSON object with a `markup` string. Reference JSON must also provide a visually confirmed `headword`. The suite requires distinct references from at least two headwords. The non-exact structural comparison currently uses the observed `libro` layout, so another layout needs a verified parser rule before non-exact comparison.

Run `python -B zing2008_analysis/scripts/step18_annotated_markup.py` to regenerate the annotated command inventory and the lossless `zampillare_annotated_parsed.json` export. Use `--annotated-sample REFERENCE_JSON ANNOTATED_CANDIDATE_JSON` in the validator to apply the observed annotation-removal rule. The candidate may declare a `comparison_start` byte offset. The filter removes only `#z`, `#wi` and `lt`; other command bytes are preserved.

See [findings](FINDINGS.md), [hypotheses](HYPOTHESES.md), and [progress](PROGRESS.md) for the evidence and the open work.

Rebuild the complete file map and frame classification with:

```powershell
python -B zing2008_analysis/scripts/step19_section_map.py
python -B zing2008_analysis/scripts/step19_frame_architecture.py
```

Both commands read the DAT through a read-only mapping. Their JSON reports and the public source notes are linked from [Step 19 architecture](STEP19_ARCHITECTURE.md).

To regenerate the raw second-index exports, cross-index search report and frame probes, run:

```powershell
python -B zing2008_analysis/scripts/step20_second_index.py
python -B zing2008_analysis/scripts/step20_frame_probes.py
```

The first command writes slot 6 as JSON and slot 7 as a gzip-compressed JSON array. Each row includes the raw body and pad in hexadecimal and the explicit integer trailer. `--export-only` reads only the DAT and skips the lexical-anchor comparison. An existing output directory may be specified with `--output-directory`. The second command uses the first command's cross-index report for the nomenclature prefix comparison. Findings and artifact links are in the [Step 20 report](STEP20_SECOND_INDEX.md).

## Standalone DAT structural CLI

```powershell
python -B zing2008_analysis/scripts/zing_dat.py inspect
python -B zing2008_analysis/scripts/zing_dat.py sections
python -B zing2008_analysis/scripts/zing_dat.py frames --first 50662 --count 3 --payload
python -B zing2008_analysis/scripts/zing_dat.py resolve 15690 50662 101992
python -B zing2008_analysis/scripts/zing_dat.py postings casa libro
python -B zing2008_analysis/scripts/zing_dat.py second-index zing2008_analysis/exports
python -B zing2008_analysis/scripts/step21_resources.py
```

The CLI reads the DAT directly, uses no runtime captures or executable, and emits JSON Lines to stdout. `sections`, `frames`, and `postings` also accept `--output` for a JSON array or `.gz` for a compressed array. The second-index command streams its two files into an existing directory. `--payload` exports unidentified bytes losslessly as hex. Positive lexical posting lists are resolved; negative lists remain opaque. [Step 21 report](STEP21_CONTENT_REPRESENTATION.md)

```powershell
python -B zing2008_analysis/scripts/zing_dat.py bitmap 1300 --payload
python -B zing2008_analysis/scripts/step22_content_dependencies.py
python -B -m unittest discover -s zing2008_analysis/tests -v
```

The `bitmap` command resolves the numbered interface resource (bank 1 slot 300 for ID 1300). Its optional payload is the original BMP bytes. The Step 22 probe verifies slot 8 word lanes and writes `results/step22_content_dependencies.json`. The tests use the local DAT read-only and create temporary exports in the analysis directory. [Step 22 report](STEP22_CONTENT_DEPENDENCIES.md)

## Step 23 format identification

The probes below write the slot 8 frequency and transition data, a three-panel SVG and the as-stored PE inventory to `results/`. The slot 8 probe requires NumPy. [Step 23 report and four tracks](STEP23_FORMAT_IDENTIFICATION.md)

```powershell
python -B zing2008_analysis/scripts/step23_slot8_statistics.py
python -B zing2008_analysis/scripts/step23_pe_inventory.py
```

## Step 24 slot 8 recurrence

The NumPy probe verifies that 18 seed words and a fixed additive recurrence determine the entire slot 8 interval. It saves the rule, transition statistics, seeded controls, read-window comparisons, file hashes and a three-panel SVG in `results/`. [Step 24 report](STEP24_SLOT8_STRUCTURE.md)

```powershell
python -B zing2008_analysis/scripts/step24_slot8_structure.py
```

## Step 25 dependencies and comparison

Rebuild the consolidated evidence with `python -B zing2008_analysis/scripts/step25_functional_classification.py`. The `analyse_dat_access.py` utility maps Procmon CSV read ranges into verified sections. The `compare_cdbook.py` utility probes an authorised candidate against the verified baseline without executing either application's binary. [Capture protocol and comparison commands](STEP25_FUNCTIONAL_CLASSIFICATION.md) · [Article pipeline diagram](STEP25_ARTICLE_PIPELINE.md)

## Step 26 decoder feasibility

Run `python -B zing2008_analysis/scripts/step26_decoder_feasibility.py` to fingerprint the six verified frame inputs and inventory the visible PE interfaces and saved module observations. [Decoder feasibility and targeted trace instructions](STEP26_DECODER_FEASIBILITY.md)

## Step 27 controlled runtime capture

The capture protocol preserves native Procmon stacks and uses `analyse_article_reads.py` to correlate CSV reads with the six known frame ranges. The completed study used `step27_pml_findings.py` to analyse the native PML files offline. [Capture protocol, reproduction commands and results](STEP27_RUNTIME_STACKS.md)

## Step 28 function architecture

Run the offline address-mapping probe to reconcile the native module records, stack locations and original section headers. [Verified mappings, component classifications and next experiment](STEP28_FUNCTION_ARCHITECTURE.md)

Step 30B compared the publisher's field and normalization rules with the saved DAT and annotation evidence. Searchable zone numbers and positional units remain unresolved. [Documentation study and regression](STEP30B_PUBLISHER_DOCUMENTATION.md)

Step 30 identified the ordinary read-result check and an independent inflate call site. The article-to-inflate link is unresolved. Two article controls support local positional spacing. [Executable analysis](STEP30_EXECUTABLE_ANALYSIS.md)

Step 31 classified the ordinary zlib stream reader, optional preset dictionary and bitmap selectors. The data category remains unresolved. Seven functions were decompiled and all six CLI regressions passed. [Compression data flow](STEP31_COMPRESSION_DATAFLOW.md)

## Step 32 markup provenance

Run the focused Ghidra collection with:

```powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step32.java (Join-Path (Resolve-Path results).Path 'step32_ghidra.json')
python -B scripts/step32_evidence.py
```

## Step 33 text buffer ownership

Run the ordinary text lookup and indirect-dispatch collection with:

```powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step33.java (Join-Path (Resolve-Path results).Path 'step33_ghidra.json')
python -B scripts/step33_evidence.py
```

## Step 34 article object provenance

Run the focused Ghidra object-provenance collection with:

```powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step34.java (Join-Path (Resolve-Path results).Path 'step34_ghidra.json')
python -B scripts/step34_evidence.py
```

## Step 35 DAT cache provenance

Run the read-buffer and 32 KiB window collection with:

```powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step35.java (Join-Path (Resolve-Path results).Path 'step35_ghidra.json')
python -B scripts/step35_evidence.py
```

## Step 36 cache alignment

Run the bounded, read-only Ghidra scan of the existing ordinary `.text` listing
and targeted instruction signatures, then rebuild the arithmetic evidence and
six-test regression log:

```powershell
& 'C:\ghidra\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat' (Resolve-Path .\step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path .\scripts).Path -postScript Step36.java (Join-Path (Resolve-Path .\results).Path 'step36_ghidra.json') *> .\results\step36_ghidra.log
python -B .\scripts\step36_evidence.py
```

The evidence builder reads the DAT and saved Step 27 captures only; it checks
the three SHA-256 values and runs all six structural regressions. See the
[Step 36 report](STEP36_CACHE_ALIGNMENT.md), machine-readable
[alignment evidence](results/step36_cache_alignment.json), and
[regression log](results/step36_regression.log).

## Step 37 paired reads and sector buffer

Reproduce the saved read-pair analysis, focused Ghidra pass, sector evidence
export, and regression suite from this directory:

```powershell
python -B .\scripts\step37_paired_reads.py
& 'C:\ghidra\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat' `
  (Resolve-Path .\step30_project).Path Windows `
  -process zan-analysis.exe -readOnly -noanalysis `
  -scriptPath (Resolve-Path .\scripts).Path `
  -postScript Step37.java (Join-Path (Resolve-Path .\results).Path 'step37_ghidra.json') `
  *> .\results\step37_ghidra.log
python -B .\scripts\step37_sector_buffer.py
python -B -m unittest discover -s .\tests -v
```

See the [Step 37 report](STEP37_PAIRED_READS_AND_SECTOR_BUFFER.md), complete
[paired-read candidate evidence](results/step37_paired_reads.json), focused
[Ghidra export and log](results/step37_ghidra.json), the
[sector-buffer summary](results/step37_sector_buffer.json), and the
[regression log](results/step37_regression.log).

## Step 38 Slot 7 lexical encoding

Reproduce the supplemental audit and run the full suite from this directory.

```powershell
python -B .\scripts\step38_lexical_audit.py
python -B .\scripts\zing_dat.py slot7-lexical --first 561636 --count 1
python -B -m unittest discover -s .\tests -v
```

`slot7-lexical` prints JSON Lines by default. Use `--output` with a new `.json` or `.json.gz` path for a JSON array. Each result preserves the raw envelope and frame relationships, with complete text or validated prefix bytes where available. The older two-byte-surplus probe can still run separately as `step38_slot7_encoding.py`. [Step 38 report](STEP38_SLOT7_LEXICAL_ENCODING.md) · [Mask validation](results/step38_mask_validation.json) · [Candidate resolution](results/step38_candidate_resolution.json) · [Regression log](results/step38_regression.log)

## Step 39 primary Slot 7 records

From the analysis directory, inspect the primary record for *casa* with the following command.

```powershell
python -B .\scripts\zing_dat.py slot7-primary --first 532412 --count 1
```

[Step 39 report](STEP39_PRIMARY_LEXICAL_FORMAT.md) | [Primary encoding](results/step39_primary_encoding.json) | [Cross-validation](results/step39_cross_validation.json) | [Field analysis](results/step39_field_analysis.json) | [Mask extension](results/step39_mask_extension.json) | [Regression log](results/step39_regression.log)

## Step 39B correction and validation audit

The updated probe generates four corrected JSON reports in a fresh directory. The cross-validation JSON contains both exclusion policies and their complete genuine mismatch lists. The preferred result is 62,017 matches among 65,038 comparable records after projecting saved supplemental targets to their validation parents.

```powershell
python -B .\scripts\step39_primary_lexical_format.py --output-directory .\results\step39b_recheck
python -B -m unittest discover -s tests -v
```

[Step 39B audit](STEP39B_CORRECTION_AUDIT.md) | [Primary encoding](results/step39b_primary_encoding.json) | [Cross-validation](results/step39b_cross_validation.json) | [Field analysis](results/step39b_field_analysis.json) | [Mask audit](results/step39b_mask_extension.json) | [Regression log](results/step39b_regression.log)

## Step 40 runtime markup and Slot 7 correspondence

Run the existing-data audit and its regression suite from the analysis directory:

```powershell
python -B .\scripts\step40_runtime_lexical_correspondence.py --output-directory .\results
python -B -m unittest discover -s tests -v
```

See [Step 40 report](STEP40_RUNTIME_LEXICAL_CORRESPONDENCE.md) and [runtime correspondence](results/step40_runtime_correspondence.json).

## Step 41 repeated-field mask recovery

Run the Step 41 DAT-only repeated-field audit and tests:

```powershell
python -B .\scripts\step41_repeated_field_mask_recovery.py --output-directory .\results
python -B -m unittest discover -s tests -v
```

The probe preserves the original validated masks and writes only experimental candidate-mask reports. [Step 41 report](STEP41_REPEATED_FIELD_MASK_RECOVERY.md) · [Repetition audit](results/step41_repetition_audit.json) · [Blind recovery](results/step41_blind_recovery.json) · [Candidate masks](results/step41_candidate_masks.json) · [Independent validation](results/step41_independent_validation.json) · [Coverage](results/step41_coverage.json) · [Article relevance](results/step41_article_relevance.json) · [Regression log](results/step41_regression.log)

## Step 40 runtime markup and Slot 7 correspondence

Run the existing-data audit and its regression suite from the analysis directory:

```powershell
python -B .\scripts\step40_runtime_lexical_correspondence.py --output-directory .\results
python -B -m unittest discover -s tests -v
```

Step 40 verifies the zampillare `lt|RA_` 24-byte CP1252 argument against record 518205 without collecting runtime captures. It retains candidate mask bytes separately and changes no production decoder masks. [Report](STEP40_RUNTIME_LEXICAL_CORRESPONDENCE.md) · [Runtime correspondence](results/step40_runtime_correspondence.json) · [Prefix hypotheses](results/step40_prefix_hypotheses.json) · [Field structure](results/step40_field_structure.json) · [Mask validation](results/step40_mask_validation.json) · [Article relevance](results/step40_article_relevance.json) · [Regression log](results/step40_regression.log)
