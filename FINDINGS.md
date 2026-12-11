# Confirmed findings

The file measures 625,448,038 bytes. The SHA-256 before and after the probes was `D18018409DC78739071DB7965D313074120D938D60808D618321C4673039A962`.

## File layout

The header contains 13 ten-byte records at `0x14` through `0x8c`. Each decodes as a big-endian start, exclusive end and 16-bit tag equal to 1. The complete list is in [step09b.txt](results/step09b.txt).

| Component | Half-open byte interval |
| --- | --- |
| Content frames | `0x19565bb9..0x254065fa` |
| Content boundary table | `0x11ce8f80..0x12254e60` |
| Section containing sparse lexical keys | `0x148d2e4d..0x185f46c5` |
| Field names and one-character codes | `0x0ee6c390..0x0ee6c54e` |

The field-name table includes `lemma` → A, `categoriagramm` → B, `etimologia` → D, `definizioni` → F and `forme` → L. Its role in the encoded content is still open. A separate SFNT font directory begins at `0x25406604`; its table directory contains 17 in-bounds entries.

## Content record boundaries and links

All four 299/303 MB anchors are part of the same contiguous table of 1,421,240 increasing big-endian uint32 values. Each is a relative byte offset from `0x19565bb9`. Each nonzero frame starts with a big-endian uint32 giving its total size including those four bytes. A zero word occupies four bytes. An independent walk verified all boundaries, including the final zero word, and found 1,169,043 nonzero frames and 252,197 zero words. Absolute-offset and two unrelated section-base controls yielded zero length matches in the first 4,095 gaps.

The two 303 MB samples each had 2,047 four-byte gaps among the odd positions and zero among the even positions. In the mapped content, these gaps are zero words. The complete content section also has direct transitions between nonzero frames.

A signed big-endian 16-bit marker follows the length. Each of the 266,542 negative-marker frames has a big-endian uint32 reference immediately afterward. All references point to earlier nonzero frames with nonnegative markers, when interpreted as zero-based table ordinals. There are 106,148 distinct destinations in the range 152 through 106,304.

Both 32 KiB and both pairs of 2 KiB Process Monitor windows overlap mapped content boundaries. For `libro`, twelve supplemental frames in the observed reads point to ordinal 50,662 at file offset 447,437,121, the first boundary in the 32 KiB read. For `casa`, offsets in the observed 2 KiB windows point to ordinals 15,688–15,691 and 103,152–103,153. These are lookup-linked records. The exact headword of each frame awaits decoding.

## Sparse lexical keys

The lexical section begins with big-endian constants 1234567890, 123456789 and 256, followed by 256 big-endian uint32 slots. All 20 nonzero slots lead to counted lists of keys when added to the section base. Within a list, each key starts with a big-endian uint32 relative reference, a byte length, a zero byte, the key bytes and a zero padding byte for odd lengths. Even-length keys require no terminator. The constant zero byte could also be the high byte of a little-endian length. The parser exports the original key bytes alongside a provisional Windows-1252 rendering.

| Key | Bucket | Text offset | Referenced offset |
| --- | ---: | ---: | ---: |
| `casa` | 73 | 355,814,287 | 355,805,555 |
| `stracciassero` | 79 | 406,456,323 | 405,132,789 |
| `zampillino` | 79 | 406,456,713 | 406,404,354 |

All 3,555 sparse keys parsed with valid framing. Exact keys `libro`, `stracciare` and `zampillare` were absent from those lists. Bucket 79 contains inflected spellings in alphabetical sequence in the region previously sampled. Available evidence establishes key framing and relative references. The complete word-form representation and its relationship to canonical headwords remain open.

## Payload evidence

Standard zlib, raw DEFLATE, gzip, bzip2 and XZ probes produced zero complete streams across 68 selected frames, testing starts at byte offsets 4–19 within each frame. The candidate payload start has exactly 16 distinct six-byte prefixes across the first 106,305 ordinals. The same groups dominate the rest of the content, including negative-marker frames. This is consistent with a shared transform, whose identity remains unknown.

The packed executable expands to 62,396,725 bytes and matches the expected Adler-32. It contains zlib identification strings as well as both lexical header constants near offset `0x99c231` in the expanded image. The strings and constants provide static-analysis landmarks. They do not establish the content codec.

## Dense lexical frames and postings

All 3,555 sparse references land on dense lexical frames. The frame starts with its size and the preceding frame's size (one byte each), a big-endian uint32 relative posting offset, a big-endian signed int32 count field, and the encoded key. Following frame lengths to a zero terminator worked across all 20 buckets, covering 3,151,692 dense lexical records. XORing the encoded keys with their known sparse spellings gives 16 consistent mask prefixes of 15–21 observed bytes. This allows exact query candidates to be found by applying each sufficiently long observed mask to the query.

For the positive count class, the relative offset is based at `0x12254e6a`, the start of header slot `0x28`. A posting list consists of count pairs of prefix-length unsigned integers. The first integer is a delta in the content table ordinal, accumulated from zero at the start of the list. The second integer varies with the occurrence and is exported as `position_value`. Of the 3,555 sparse keys, 3,491 had positive count fields and decoded successfully. The tested lists consumed the bytes up to the next posting boundary wherever the next lexical frame was available. The 64 negative-count sparse lists have a separate representation that remains opaque.

Bucket 65 corresponds to ASCII `A`, the header field code for `lemma`. Its 141,080 decoded postings address 106,310 distinct nonnegative-marker ordinals in the range 160–107,463. The position values 1–3 account for 111,390 of those postings. There are 332 opaque lists in this bucket. These results support the lemma-field interpretation.

| Query in bucket A | Lexical frame byte offset | Content ordinals |
| --- | ---: | --- |
| `casa` | 349,527,933 | 15,690, 15,691 |
| `libro` | 350,379,498 | 50,662, 50,663, 50,664 |
| `stracciare` | 351,316,887 | 90,934 |
| `zampillare` | 351,571,211 | 101,992 |

Both `casa` lemma frames and all three `libro` lemma frames start in their respective 32 KiB Process Monitor reads. The `stracciassero` and `zampillino` supplemental frames reference the `stracciare` and `zampillare` lemma ordinals, respectively. [Posting report](results/step12.txt)

## Content transform follow-up

Representative frames include the index-linked lookup targets, early controls and two supplemental records. Relative XOR alignment improves the byte-distribution fit between the 16 content prefix groups compared with bytewise addition. Its inferred prefix differences had no six-byte matches with the lexical mask differences. The four small table intervals at header slots `0x3c`, `0x46`, `0x78` and `0x8c` yielded no literal pair of six-byte windows with the tested content prefix differential. Their use as transformation inputs in another representation remains open.

No transformed sample passed exact-consumption checks for zlib, raw DEFLATE, gzip, bzip2, XZ or LZMA alone. Tested transforms were bit reversal, seven alignments per bit order, and repeating each observed lexical mask. These tests leave custom compression, a transformed compression dictionary, and token encoding open. [Payload report](results/step13.txt)

## Working Windows 10 runtime

The manually launched instance had PID 20440, with executable and working directory in the original workspace, and no reported command-line arguments. The visible window is titled `Le opere Zanichelli in Cd-Rom - [(1) lo Zingarelli 2008]`. UI Automation identified `libro` in the search edit control and a separate `DocTrovato` article pane. The article body was absent from the accessibility tree. The desktop screenshot showed the overlying terminal, so displayed article prose was not verified.

The running process held all three verified `libro` frame signatures at the expected relative positions. Aligning the first match to the earlier Process Monitor read at byte 447,436,800 gave a 32,768-byte byte-for-byte match with workspace `ZING2008.DAT`. The cache holds the encoded frame data as stored on disk. The physical database path remains unverified because disk-handle duplication was denied, Restart Manager could not create a resource session, and the DAT did not appear as a mapped file. A matching copy of the DAT would have the same cache bytes.

The loaded modules were Windows system libraries, including user32, GDI, common controls, and accessibility libraries. No separately loaded compression library appeared in the module snapshot. `apphelp.dll` appeared in the working instance and was absent from the earlier isolated module snapshot. The failed launches also used copied executables with a different working directory and an automated startup. These differences do not isolate the cause. [Live report](results/step14_live.txt)

The lemma-field export contains 254 sparse spellings whose positive posting lists were decoded. It preserves the original key bytes and all linked ordinals. Other search buckets can contain inflections or words occurring in the body of an article, so they are not canonical headword lists. The lemma-field export is a sparse subset and can include alternate search forms of canonical articles. [Lemma-field anchors](exports/lemma_field_anchors.json)

### Verified libro rendering

Once the dictionary was in the foreground, the selected `libro` article showed the flexion link, etymology, grammatical label and numbered definition. The adjacent results showed separate `sfumature` and `nomenclatura` entries. The read-only probe matched distinctive displayed text in memory, including Windows-1252 smart quotes in the etymology. Two matching 9,818-byte copies run from the formatting command before `FLESSIONE` through the closing command after `Vedi nomenclatura`. Their brace-delimited commands include font, color and hyperlink controls. The export preserves this verified span without including the uncertain bytes before its start marker. The original encoded cache window still matched the DAT byte for byte in the same run. [Runtime rendering](exports/libro_runtime_rendering.json)

### Rendering grammar and frame context

The selected `càsa` noun article displayed the feminine grammatical label, etymology and the opening definition under section I. The read-only probe saved four separately bounded Windows-1252 fragments. It did not find two identical copies of the complete rendering. The 211-byte annotated etymology becomes the 198-byte rendered etymology exactly after removing the `#z` commands. The definition fragment carries anchor `C_2353_A02010000`; the visible neighboring result is labeled `casa – nomenclatura`. Both lemma-linked frames (15,690 and 15,691) were found in the live cache, and the complete 32 KiB window matched the DAT. Bucket J (nomenclatura) returned eight `casa` postings to 15,691 and none to 15,690, supporting 15,690 as the main noun article and 15,691 as the nomenclature companion. Independent boundaries for the transformation of either frame are still unverified. [Fragments](exports/casa_runtime_rendering.json) · [Runtime report](results/step17_casa_live.txt)

The independently observed `zampillàre` entry has a 1,216-byte rendering span, identical in two runtime buffers. Its lettered sections A and B mark the intransitive and transitive uses. The process also held the 48-byte disk signature for lemma frame 101,992 at file offset 470,247,094. The frame is 540 bytes including its header. A separate 1,540-byte runtime span contains additional `#z`, `#wi` and `lt` commands. From its verified start marker at byte 34, removing only those three command types reproduces all 1,216 rendering bytes exactly. This establishes an observable annotation-removal stage. It does not establish that the annotated runtime span is the immediate decoded disk payload. Recompression of the full annotated span with zlib levels 1–9 yields 574–629 bytes, compared with the 534-byte stored payload. [Runtime sample](exports/zampillare_runtime_rendering.json) · [Parsed sample](exports/zampillare_rendering_parsed.json)

The Windows-1252 span round-trips byte for byte. It contains 549 proprietary brace commands of the form `{command|argument|...}`. Empty arguments have been preserved. The parser records byte spans, font (`f`), color (`cf`), layout commands, image arguments, and eight complete `lh` links closed by `{lh-}`. The span begins after its initial flexion link opened, which accounts for the additional closing token.

There are six numbered senses, with anchors such as `L_1649_A02000000`. The repeated empty `L_1649_V00000000` anchor precedes the derived forms. The final cross-reference targets `LIBRO` and is displayed as `Vedi nomenclatura`. The sample layout provides headword, etymology, and grammar ranges. Removing commands yields `lbro` and omits letters in other strings because some glyphs are represented through positioning commands. The displayed spelling `libro` is therefore preserved as separate reference metadata. The parser retains 25 example-style font runs; typography alone does not establish all example and idiom boundaries. [Parsed sample](exports/libro_rendering_parsed.json)

Three distinctive rendering signatures were absent as literal byte strings throughout the DAT. Neither image argument yielded a BMP signature at the corresponding absolute address or any tested header-base translation. The working process contains an encoded cache and a downstream rendering span. The source of each markup command, the immediate decompression output, and the number of frames needed to render the article remain unknown. The visible ancillary entries and link to nomenclature support distinguishing article rendering from neighboring cached records. They do not map each adjacent ordinal to a specific displayed label. [Frame context report](results/step17_frame_context.txt)

Of the 252,197 four-byte zero words, 252,182 occur directly between two negative-marker frames. Other contexts include eight between nonnegative-marker frames and the terminal zero word. This strongly associates the zero words with supplemental layout while leaving their application-level purpose open.

In lemma bucket A, the `libro` occurrence on frame 50,662 has position value 2. Four displayed derived forms also point to that frame: `libriciattolo` at value 1091, `librino` at 1096, `librone` at 1098, and `libruccio` at 1100. The rendered derived-form list and search results corroborate these links. Bucket A includes both the displayed headword and aliases into its article, so bucket membership alone cannot classify canonical headwords. [Family postings](exports/libro_family_postings.json)

## Step 18 intermediate markup comparison

The annotated `zampillare` span contains 26 `#z` commands, five `#wi` commands (all with argument `50`), and four `lt` commands. In both annotated samples, `{#z|15}` introduces the colored date and `{#z|4}` resumes the surrounding etymology. In `zampillare`, `#z|7` occurs before italic example text and `#z|8` before the two displayed author attributions. The context suggests span categories, with only the date pattern corroborated across articles. The meaning of `#wi|50` remains unverified.

The `lt` targets include the article-specific `RA_` argument and named anchors such as `Z_72_C00000002`. That target also occurs as an `lh` destination, supporting a target/link distinction. The identifiers `L_1649_…`, `Z_72_…` and `C_2353_…` do not encode their global content ordinal as the decimal component. Subtraction gives three distinct candidate bases, 49,013, 101,920 and 13,337, in the respective letter neighborhoods of sparse lemma postings. An internal letter-local or editorial ID remains possible and unverified. The parsed JSON preserves the matched command bytes, arguments, and offsets, including unknown commands. [Annotation report](results/step18_annotated_markup.txt)

Read-only inspection of the bounded DAT tail found six TrueType directories with in-bounds tables including `head`, `cmap`, `name`, `maxp`, `glyf` and `loca`. The font names are `ifon1_00`, `ifon2_00`, `iacc1_00`, `iacc2_00`, `isymb_01` and `IGreco_00`. The first font declares 98 glyphs, so arguments such as `pf|168` cannot all be literal glyph indices in that font. The relationship of individual commands to font selection and glyph encoding is open.

The executable version resource identifies cdBook version `213jZ - 2007-05-04`, by I.Co.Ge. Informatica for Zanichelli. The edition-specific accessibility report points to documented interface behavior; the preceding-edition report describes ordinary clipboard copying. The sources reviewed do not specify brace commands, a payload format, or a decompression algorithm. [2008 accessibility report](https://www.cavazza.it/drupal/it/node/214) · [2007 interface report](https://www.cavazza.it/drupal/it/node/210) · [Zanichelli interface specimen](https://staticmy.zanichelli.it/catalogo/assets/allegati/generici/2425_specimen.pdf#page=7)

The saved `casa` runtime report also identifies PID 20440 as a Restart Manager user of the original workspace `ZING2008.DAT`, complementing the earlier cache comparison. This is positive exact-path evidence and supersedes the earlier unsuccessful handle-list attempts. [Casa runtime report](results/step17_casa_live.txt)

## Step 19 complete container inventory

The header has two 1,000-slot descriptor banks. They contain 51 populated descriptors, including one empty interval. Their ranges, the header and 51 ten-byte zero gaps account for every byte. The six TrueType fonts are explicitly listed in the first bank. The second bank describes 12 cdBook interface forms, 18 BMPs and two RIFF/WAVEs. Every BMP slot maps to a bitmap reference in the forms by adding 1,000 to its slot number.

First-bank slots 5–7 have verified length-prefixed envelopes. The 201 slot 6 trailers address exact record boundaries in slot 7. All 728,892 slot 7 trailers resolve to nonempty content frames under the ordinal interpretation, with both marker classes represented. The four nonempty content classes share the same 16 prefix values and have distinct length distributions. [Architecture report and sources](STEP19_ARCHITECTURE.md)

## Step 21 article resource linkage

A `libro` rendering bitmap argument, `@BMP:@00094112`, resolves relative to slot 9 to the exact start of record 37. A second `libro` argument lands beyond the verified 40-record prefix at an address followed by two plausible length envelopes. This links at least one slot 9 record to an article-associated bitmap. The image encoding and section-wide envelope remain unresolved. The ordinary interface forms reference numbered second-bank resources instead. Slot 8 remains unidentified.

The single known lemma anchor with no slot 7 target is `valerio`, with a positive lexical posting to 106,630. Bounded negative-posting sampling found one byte-identical pair in separate ranges and buckets. Neither discovery identifies an article payload transform. [Resource and representation report](STEP21_CONTENT_REPRESENTATION.md)

## Step 20 second index and large-section probes

Slot 6 anchors occur every 3,644 dense records, with a 92-record final group. Slot 7 reaches 393,561 distinct frames, including every referenced primary and 122,567 supplemental frames. The positive-posting comparison covers 105,154 of 106,310 lemma-bucket targets, all 118 nomenclature-bucket targets, and 253 of 254 sparse lemma-field anchors. This verifies broad navigation coverage while leaving body semantics open.

The first 614,568 bytes of slot 9 admit a contiguous 40-record big-endian length walk, followed by a boundary that does not fit that interpretation. Repeated byte triplets suggest image-like data within the framed subsection. The rest of slot 9 and all of slot 8 remain unidentified. The frame-prefix association tests found no practically useful separator for the tested structural classes. [Step 20 analysis and raw exports](STEP20_SECOND_INDEX.md)

## Step 22 slot 8 word structure

All 124,989,995 aligned two-byte words in slot 8 have a clear high bit in the first byte. The second byte has its high bit set in 62,494,510 words. The full-section invariant is consistent with big-endian 15-bit values. It is absent in sampled slot 9 and content-frame controls. Tested public generator signatures did not match, and the targeted byte-reuse checks produced no links to article frames. Logical record structure, ownership and purpose remain unknown. [Slot 8 and dependencies](STEP22_CONTENT_DEPENDENCIES.md)

## Step 23 sequence and application evidence

Slot 8 contains every possible 15-bit value with entropy of 14.9998124 bits per word. None of the 124,989,994 adjacent pairs match. Lags 2, 3, 4 and 8 have between 3,831 and 3,906 matches each. The exhaustive frequencies and measured transitions provide independent checks for any proposed compatible bank. [Track A](STEP23_TRACK_A_SLOT8.md)

The as-stored zan.exe is x86 PE32 with UPX-named sections. The installed companion Rimuovi.exe contains a versioned zlib 1.1.3 inflate credit. No verified evidence binds this implementation to the DAT article payloads. [Track B](STEP23_TRACK_B_PE.md)

## Step 24 exact slot 8 recurrence

For every slot 8 word after the first 18, adding the preceding word and the word 18 places back modulo 32,768 gives the stored value if a zero operand is replaced by 43 before the sum. The complete validation found zero mismatches over 124,989,977 predictions, including cross-chunk checks. The eleven supplied casa and libro ReadFile windows all fall outside slot 8. No verified consumer has been identified. [Step 24 report](STEP24_SLOT8_STRUCTURE.md)

## Step 25 descriptor and pipeline validation

The slot 8 descriptor uses the same tag 1 as the other populated directory entries, and a standard ten-byte zero separator follows the section. Rewalking the indexed content yielded 1,421,240 positions, of which 252,197 are four-byte zero records. The largest indexed ordinal is 1,421,239. The consolidated checks reproduce the saved libro rendering bytes, the zampillare annotation-to-rendering transition and the casa etymology fragment. [Step 25 evidence](STEP25_FUNCTIONAL_CLASSIFICATION.md)

## Step 26 executable interfaces and article inputs

Neither as-stored executable has a populated export, delay-import or CLR directory. Four saved zan.exe observations enumerate the same 58 module basenames without an identified separate cdBook decoder. The zlib version credit and explicit Windows text-conversion imports were found in Rimuovi.exe. All six known article frames match both the stored headers and their adjacent slot 10 boundaries, and their payload SHA-256 values are preserved. [Step 26 evidence](STEP26_DECODER_FEASIBILITY.md)

## Step 27 native file-read stacks

Three captured lookups yielded fifteen successful reads against the exact DAT path, all from PID 20440, TID 13116, with identical 19-address stacks. The symbolized application offsets `zan.exe+0x70fef` and `zan.exe+0x3770074` recur in reads of both indexes and article data. Three 32 KiB windows fully cover the six verified frames. [Native trace evidence](STEP27_RUNTIME_STACKS.md)

## Step 28 address mapping

The PML load base is 0x400000. RVA 0x70FEF has no raw bytes in UPX0. RVA 0x3770074 maps to UPX1 file offset 0xFE474, with no verified ordinary function at that location. [Address and function evidence](STEP28_FUNCTION_ARCHITECTURE.md)

Step 29 found the literal 2.03 immediately before the UPX signature, separated by a zero byte. Official UPX 5.3.1 recognized win32/pe and passed its integrity test. Separate protection remains undetermined. [Packing evidence](STEP29_EXECUTABLE_PACKING.md)


Step 30B compared the publisher's field and normalization rules with the saved DAT and annotation evidence. Searchable zone numbers and positional units remain unresolved. [Documentation study and regression](STEP30B_PUBLISHER_DOCUMENTATION.md)

Step 30 identified the ordinary read-result check and an independent inflate call site. The article-to-inflate link is unresolved. Two article controls support local positional spacing. [Executable analysis](STEP30_EXECUTABLE_ANALYSIS.md)

Step 31 classified the ordinary zlib stream reader, optional preset dictionary and bitmap selectors. The data category remains unresolved. Seven functions were decompiled and all six CLI regressions passed. [Compression data flow](STEP31_COMPRESSION_DATAFLOW.md)

## Step 36 read alignment and code candidates

The saved Step 27 capture offsets all share a 512-byte divisor (greatest common divisor 512). Independently reading the content table at `0x11ce8f80` confirmed 1,421,240 big-endian four-byte entries and the zero-based ordinal convention. For casa 15,690, libro 50,662 and zampillare 101,992, rounding each table-entry position down to 512 bytes reproduces the fourth captured read. The primary article frame starts similarly reproduce their final 32 KiB read starts at displacements 324, 321 and 182. Zampillare's shortened second read ends exactly at the content-table section boundary. These are arithmetic correlations, not proof that the application performs the rounding.

Focused ordinary `.text` inspection found a sector-indexed buffer/subrange candidate around `00446C90`, plus object-field writes storing `EAX << 9` around `00446A49` and `00413FDE`. The visible `AND 0x1ff` instructions follow `CDQ` and implement signed-division correction, not low-bit extraction. The candidate function boundaries, callers, buffer ownership and relation to the DAT read path remain unresolved; the helper dispatch at `00447490` is indirect. Decision C. [Step 36 report](STEP36_CACHE_ALIGNMENT.md) · [machine-readable evidence](results/step36_cache_alignment.json)

## Step 37 paired reads and sector-buffer recovery

The first 128 four-byte entries in each saved read-2 table sector resolve to 7 casa, 7 libro, and 9 zampillare supplemental frames whose aligned starts are exactly the paired 2 KiB read-3 starts. Cross-article controls are zero; read-4/read-5 controls recover the known primary article frames. The multiplicity supports a paired index-to-content-window relationship but does not identify a unique requested record. Supplemental targets remain separate from the direct frame matches.

Focused, read-only Ghidra disassembly recovered the `00446A49` fragment inside transient entry candidate `004469F6` and the `00446C90` sector/subrange code inside candidate `00446C60`. The latter computes signed floor division by 512, calls the indirect thunk at `00447490`, and updates an object-relative subrange pointer. Its buffer ownership and relation to `00470F5E` or the DAT remain unverified. A decompiler-only apparent call from `004469F6` to `00446C60` is absent from the bounded instruction listing and is not accepted as a caller edge. Decision B2. [Step 37 report](STEP37_PAIRED_READS_AND_SECTOR_BUFFER.md) · [paired-read evidence](results/step37_paired_reads.json) · [sector evidence](results/step37_sector_buffer.json)

## Step 38 Slot 7 lexical encoding

The complete Slot 7 walk found 31,951 three-byte prefixes. Exactly 16 occur in the 122,567 supplemental-target records, a contiguous ordinal block. Independent anchor training and held-out spelling checks recovered reusable XOR bytes for all 16 families. The decoder yields 101,674 complete spellings and 20,893 partial records. The earlier two-byte-surplus controls remain valid for their candidate set. Each captured query has one exact indexed supplemental spelling and reaches the expected primary, with the full Slot 7 envelope inside its first read. Three direct supplemental candidates lack a Slot 7 reference. Decision A within the validated supplemental byte coverage. [Step 38 report](STEP38_SLOT7_LEXICAL_ENCODING.md)

## Step 39 primary Slot 7 records

The 16 Step 38 mask families account for 139,891 primary records at Slot 7 ordinals 403,396 through 543,286. Toggling bit `0x08` of the second prefix byte selects the corresponding family. The decoded prefixes start with `FE` in 136,068 records and `53 5F FE` in 3,822. The remaining record starts with `15` and contains `000Fronte`. The [Step 39 report](STEP39_PRIMARY_LEXICAL_FORMAT.md) assigns decision B. The [regression log](results/step39_regression.log) records 23 passing tests.

The [original comparison](results/step39_cross_validation.json) reports 60,732 matches among 71,374 field-screen passes. Its mismatch total included records without comparison targets, and its three-byte marker handling omitted the next byte. The Step 39B audit supersedes those comparison totals.

## Step 39B correction and validation audit

Removing exactly three bytes for `53 5F FE` preserves the first field byte. The preferred comparison excludes DAT-confirmed primary parents of saved supplemental validation targets and yields 62,017 matches among 65,038 comparable records, 3,021 genuine mismatches, and 47,750 distinct matching parents. Another 6,499 eligible fields lack a comparison target. The direct-target policy yields two additional matches under primary ordinal 50650, which the saved *libro* and *librino* postings reach through supplemental ordinal 734204. All 16 Step 38 masks retain their established byte coverage. [Audit](STEP39B_CORRECTION_AUDIT.md) · [Complete mismatch lists](results/step39b_cross_validation.json)

## Step 40 runtime correspondence

The zampillare `lt|RA_` suffix is a verified 24-byte CP1252 navigation argument. It agrees exactly with the 17 known bytes of primary Slot 7 record 518205; the payload and target are both 24 bytes and the remaining seven bytes remain unknown. No second equally strong family record was found. The 16 prefix families remain explained only by the validated second-byte toggle. Repeated `FE` fields occur in 56,212 primary records, with 5,289 exact first/second known-field repetitions. Family `5074e6` has one-source candidate tail bytes for positions 17-23, but no independent confirmation, so the production masks are unchanged. [Step 40 report](STEP40_RUNTIME_LEXICAL_CORRESPONDENCE.md) · [Runtime correspondence](results/step40_runtime_correspondence.json) · [Mask validation](results/step40_mask_validation.json)

## Step 41 repeated-field recovery

The original-mask-only family `5074e6` procedure found 5,507 eligible records and reproduced positions 17-23 with exact distributions and zero contradictions. It found 939 qualifying 24-byte records from 939 distinct primary parents, and the candidate extension produces 939 identical halves. Zampillare was excluded and independently validates the complete 24-byte target by byte. Blind withholding recovered ten existing `5074e6` mask positions without error. Production masks remain unchanged, and the supplemental population rose structurally from 101,674 to 101,736 complete printable records. [Step 41 report](STEP41_REPEATED_FIELD_MASK_RECOVERY.md) · [Repetition audit](results/step41_repetition_audit.json) · [Blind recovery](results/step41_blind_recovery.json) · [Candidate masks](results/step41_candidate_masks.json)
