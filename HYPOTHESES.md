# Hypothesis log

| Hypothesis | Status and evidence |
| --- | --- |
| H1 Absolute byte offsets | Rejected for these table values. The absolute control yielded zero matching lengths among the initial 4,095 gaps. |
| H2 Relative byte offsets | Confirmed. The header gives content base `0x19565bb9`; every mapped boundary agrees with the independent frame walk. |
| H3 Bit offsets | Rejected for these table values. Step 9A sampled both bit orders and Step 9B verified a byte-addressed interpretation throughout the section. |
| H4 Paired 303 MB boundaries | Confirmed locally. Four-byte zero words fill the corresponding gaps. Pairing is a local pattern within the common boundary table. |
| H5 Independent 299 MB and 303 MB indexes | Rejected. The anchors lie in the same header-bounded table. Earlier and later ranges represent differing frame layouts. |
| H6 Word-form index | Confirmed for the tested lexical queries. Sparse keys lead to dense records and disclose 16 lexical XOR mask prefixes. Positive-count posting lists map directly to content ordinals. Bucket `A` matches the lemma code and lookup reads. Negative-count lists and the full mask lengths remain open. |
| H7 Search-specific 2 KiB pages or posting lists | The reads overlap variable-sized frames, including 266,542 frames of a globally verified reference-bearing class. The test searches link these to earlier frames, including the 32 KiB windows. The payload semantics and page caching behavior remain open. |
| H8 Encoded or compressed content | Still open. Direct and transformed common codec probes failed. Relative XOR aligns the 16 prefix groups better than relative addition over the sampled columns. The inferred relative content masks do not match the recovered lexical masks. Embedded zlib code alone does not establish its role. |

Three small header-bounded sections were explored as candidate zlib preset dictionaries. XOR of the first group prefix against RFC 1950-style six-byte headers with those sections' Adler-32 values produced no exact key-prefix match in the DAT or expanded executable. This rules out the tested literal-key arrangement for those candidates only.

The verified rendering syntax is downstream of the encoded DAT cache. The compression test on the rendering bytes leaves open zlib or another codec before token or layout expansion. The current evidence does not distinguish a single primary content frame plus application-generated formatting from a rendering assembled using multiple stored records or resources.

The `zampillare` runtime comparison verifies one transformation downstream of the DAT representation. Removing `#z`, `#wi` and `lt` commands from the aligned annotated span reproduces the rendering byte for byte. The stage that constructs the annotated span remains unknown.

## Ranked Step 19 assessment

| Rank | Explanation | Evidence and limits |
|---:|---|---|
| 1 | Proprietary container and multiple representation stages | Confirmed for the outer container and runtime stages. Two descriptor banks account for the file, and the verified runtime annotation filter changes the representation. The preceding payload transform remains unidentified. |
| 2 | Shared records and resources | Confirmed at the container and reference layers. Supplemental targets, sparse-to-dense boundaries and numbered BMP resources resolve. These observations give no evidence of a shared compression dictionary. |
| 3 | Unidentified common payload transform or binary serialization | The same 16 six-byte prefix values appear across all nonempty frame classes, while sizes and headers differ. This indicates a common byte-level regularity. The field structure and whether the regularity is compression, tokenization or another transform remain open. |
| 4 | Compression or dictionary-based tokenization within a stage | Proprietary compression and tokenization remain possible. The framing, prefix classes and rendering expansion do not establish either. Prior direct standard-codec probes failed. Embedded zlib strings show a library was present and do not establish its use here. The envelope lengths do not settle the codec. |
| 5 | Access-protected DAT payload | Unestablished. Executable protection and high-entropy payloads do not connect a license or protection mechanism to these frames. The investigation used accessible container metadata and documented resources. |

The same filter reproduces the separately captured `casa` etymology. Shared date annotations and article-specific link IDs support a common runtime markup convention. The SFNT tail provides a legitimate source for glyph research, but the command-to-font mapping remains unverified. No public specification was located for the DAT payload or annotation grammar. Historical executable-analysis strings alone do not establish whether an access-control mechanism governs the DAT payload. The remaining DAT-to-annotated transform has no verified interpretation.

## Step 20 ranking update

1. **Second navigation index** is confirmed structurally by the uniform sparse checkpoints and slot 7 ordinal coverage. A canonical-only index is incompatible with the 122,567 supplemental targets and complete observed nomenclature coverage. The semantic distinction between aliases, inflected forms, and other keys remains open.
2. **A framed resource subsection in slot 9** is supported by the first 40 clean lengths and raster-like suffixes. No standard resource header or interface pointer verifies the candidate role. Slot 8 still lacks a verified structural subdivision.
3. **A common unidentified payload representation** remains the best description of the shared prefixes. Frame class, length, ordinal range, nomenclature membership, and supplemental parent associations offer little separation. Compression, tokenization, and any relationship to access control remain unverified.

## Step 21 tests that distinguish the remaining explanations

| Rank | Explanation | Supporting and contrary evidence | Missing evidence and validation |
|---:|---|---|---|
| 1 | Multiple stages with resource-aware rendering | The annotation filter is exact and a live article bitmap reference resolves to slot 9. The verified bitmap linkage does not establish a dependency in text decoding. | Obtain authorized output at the first decoding boundary and before markup generation; compare byte-for-byte with the existing annotated and rendered references. This separates record decoding from formatting and resource lookup. |
| 2 | Binary serialization or token expansion before annotations | Text and command bytes appear downstream, and a 534-byte stored payload is associated with a 1,540-byte annotated buffer. Size expansion alone cannot distinguish serialization, token expansion, or compression. | Obtain the intermediate records or token table with the sample payload. Reproduce commands and text from that intermediate data, then validate a second article. |
| 3 | Compression within an earlier stage | Frame-sized storage and expansion are compatible with compression. Direct standard-codec probes and recompression of the known markup did not account for the payload. | A supported first-stage decoder trace or format specification should identify the input boundaries and any preset dictionary. Require exact consumption and meaningful matched output on both reference articles. |
| 4 | Access-protected DAT payload | Executable protection remains separate evidence. The verified resource link and ordinary application output do not establish DAT-level protection. | Refer to publisher documentation for authorization and supported export. If a protected transformation is identified, stop that branch and use the authorized export. |

## Step 22 refinement

| Priority | Explanation | Supporting evidence | Contrary or missing evidence |
|---:|---|---|---|
| 1 | Slot 8 is a separate word-oriented region | Every aligned word obeys the same 15-bit range over the entire descriptor. Neighboring controls do not. | No higher-level delimiter, verified consumer, or article reference. The representation alone does not identify padding, a resource, or an index. |
| 2 | Slot 8 supplies an indirect shared article dependency | The region has stable structure and substantial size. | The sampled article bytes and resource references do not resolve to it. An authorized decoder trace would need to identify actual reads and the role of their outputs. |
| 3 | Slot 8 contains simple output of a tested public generator | Approximately uniform sampled 15-bit words are compatible with generated data. | None of four tested recurrence signatures matched any of three sample offsets. Do not treat untested generators, random padding, or encrypted content as established. |

Known article dependencies still place the bitmap evidence at rendering time. The immediate DAT-to-record transformation remains unidentified. A publisher-authorized sample that names each input section would distinguish indirect resource use from independent section storage.

## Step 23 refinement

Near-uniform slot 8 marginals together with zero adjacent repeats favour a constrained sequence over independent uniform words. Ordinary RGB555, plain linguistic tokens and sorted postings have weaker support. Purpose and article dependency remain open. A same-era database can test whether the constraint is shared across titles. A validated first-stage frame pair can test custom serialization, token expansion and a targeted standard codec independently. [Slot 8 falsification tests](STEP23_TRACK_A_SLOT8.md), [ranked decoder hypotheses](STEP23_FORMAT_IDENTIFICATION.md)

## Step 24 revision

An additive recurrence with two lags and zero substitution explains the entire slot 8 sequence after its 18-word seed. This rules out an independent per-record data stream in those words under the verified representation. Size filling is plausible given the round absolute endpoint, but lookup or indirect auxiliary use still needs a positive consumer observation. Prioritise the article decoder separately. [Ranked roles and falsification tests](STEP24_SLOT8_STRUCTURE.md)

## Step 25 priority

The descriptor adds no distinguishing role flag for slot 8. A fresh attributable interior read or a documented decoder dependency would justify further work on its role. The parser priority is a verified first-stage frame conversion for zampillare followed by a libro holdout. [Classification and validation plan](STEP25_FUNCTIONAL_CLASSIFICATION.md)

## Step 26 decoder feasibility

An in-process decoder is consistent with the saved module inventory. A briefly loaded module or an undocumented ordinary interface remains possible. The zlib credit in the companion does not resolve the stored representation in zan.exe. A normal Procmon stack can test component attribution, while a paired authorised diagnostic sample or a matched edition comparison can test the stored transformation. [Ranked paths](STEP26_DECODER_FEASIBILITY.md)

## Step 27 runtime attribution

The native stacks identify the shared in-process read path for article and index windows. They supply no evidence for the location or implementation of decoding after the read. The warm capture supplies the required events, so a fresh start has low value for attributing this read path. [Step 27 results](STEP27_RUNTIME_STACKS.md)

## Step 28 function attribution

A shared read wrapper remains plausible at the inner zan.exe frame. Its boundaries and any downstream codec remain unresolved. Testing the article representation now requires an authorized stage contract and paired bytes for zampillare, followed by the independent libro comparison. [Experiment and acceptance criteria](STEP28_FUNCTION_ARCHITECTURE.md)

Step 29 found the literal 2.03 immediately before the UPX signature, separated by a zero byte. Official UPX 5.3.1 recognized win32/pe and passed its integrity test. Separate protection remains undetermined. [Packing evidence](STEP29_EXECUTABLE_PACKING.md)


Step 30B compared the publisher's field and normalization rules with the saved DAT and annotation evidence. Searchable zone numbers and positional units remain unresolved. [Documentation study and regression](STEP30B_PUBLISHER_DOCUMENTATION.md)

Step 30 identified the ordinary read-result check and an independent inflate call site. The article-to-inflate link is unresolved. Two article controls support local positional spacing. [Executable analysis](STEP30_EXECUTABLE_ANALYSIS.md)

Step 31 supports streaming DEFLATE capability and distinguishes a BMPZ selector. Neither establishes use on articles or bitmaps. The next test traces the ordinary markup consumer's input back to its producer. [Evidence and criteria](STEP31_COMPRESSION_DATAFLOW.md)

## Step 36 alignment and buffer-owner revision

The 512-byte round-down model is independently consistent with all fifteen saved read starts, all three index-table read predictions, and the primary article-frame windows. This does not identify whether the application, a pre-aligned caller, or an I/O/cache layer produced the alignment. Ordinary snippets around `00446C90` compute a signed sector quotient and select an object-relative pointer, while nearby snippets store a value multiplied by 512. They are plausible buffered-position components, but function boundaries, object identity, call sites and DAT/article relevance remain unverified. The two `AND 0x1ff` sites are signed-division bias after `CDQ`; treating them as direct low-bit extraction is rejected. [Step 36 evidence](STEP36_CACHE_ALIGNMENT.md)

## Step 37 paired-read and buffer refinement

The read-2/read-3 relationship is confirmed for all three saved examples: the first 128 content-table entries in each 512-byte sector contain 7, 7, and 9 supplemental-frame offsets whose 512-byte-rounded frame starts equal the paired 2 KiB read-3 starts. Each candidate set produces zero matches against the other articles' read-3 offsets. Candidate multiplicity and provisional supplemental semantics remain; no requested record is uniquely identified.

The ordinary code hypothesis is refined: `00446C60` is a bounded sector/subrange accessor candidate with a recovered prologue, return paths, signed sector quotient, and object-relative pointer calculation. This supports a generic sector-buffer component, not a DAT cache or article decoder. Its ordinary caller, buffer owner, file handle, and link to `00470F5E` remain unresolved. Do not rely on the `004469F6` decompiler's apparent call to `00446C60`; its bounded instructions contain no such direct call. [Step 37 evidence](STEP37_PAIRED_READS_AND_SECTOR_BUFFER.md)

## Step 38 Slot 7 encoding revision

The supplemental bodies support a three-byte prefix followed by CP1252 text XORed with a family-specific pad. Held-out anchors independently confirm every exposed mask position, with greater uncertainty where only one held-out lemma confirms a byte. A same-parent join can yield alternate spellings, and ten held-out labels disagree with the decoded spelling. No observed Slot 2 mask contains a complete recovered Slot 7 mask. Mask cycling, the primary-target body layouts, and selection of the actual runtime record remain open. The earlier two-byte-surplus and Slot 6 pairwise-XOR experiments remain bounded controls. [Step 38 evidence](STEP38_SLOT7_LEXICAL_ENCODING.md)

## Step 39 primary lexical fields

The paired prefixes support reuse of the validated supplemental masks on the related primary block. The roles of `FE`, `F4` and the embedded non-ASCII bytes remain open. The original field analysis and mask experiment are preserved. [Field analysis](results/step39_field_analysis.json) · [Mask experiment](results/step39_mask_extension.json)

## Step 39B field boundaries and mask evidence

The corrected extraction confirms that both `FE` and `F4` delimit the first comparison field after either supported marker. The projected spelling supports lexical correspondence within the known bytes. Its normalization and reliance on Step 38 masks leave the role of embedded controls, exact plaintext positions beyond the masks, and runtime record selection open. Mask extension requires independently observed, position-verified plaintext. The audit preserves all validated mask bytes. [Field analysis](results/step39b_field_analysis.json) · [Mask audit](results/step39b_mask_extension.json)

## Step 40 prefix and mask hypotheses

`RA_ = 52 41 5F` is supported by one independent zampillare runtime argument. `RI_ = 52 49 5F` remains unobserved in saved markup. The exact same XOR difference appears across all 16 prefix pairs but does not establish either identifier. The zampillare candidate mask tail at family `5074e6` positions 17-23 is retained as level 2 evidence, not production coverage. [Prefix hypotheses](results/step40_prefix_hypotheses.json) · [Mask validation](results/step40_mask_validation.json)

## Step 41 repeated-half recovery

The repeated-field rule is confirmed for family `5074e6`: it recovers candidate bytes `BF 2D 81 80 8C 6F 8A` at positions 17-23 with 939 unrelated 24-byte parents, and zampillare independently validates the full repeated target. Blind recovery also validates existing hidden mask bytes with no contradictions. The method remains experimental for other families until independent positional and cross-population support is measured; no mask is promoted automatically. [Candidate masks](results/step41_candidate_masks.json) · [Blind recovery](results/step41_blind_recovery.json)
