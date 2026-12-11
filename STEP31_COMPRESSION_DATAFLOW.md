# Step 31 — What the ordinary inflate path consumes

**Outcome C.** The program has a streaming zlib reader with multiple callers. Its refill callback supplies bytes and its caller supplies the destination. We identified both ends of that interface, including one consumer that reads the output a byte at a time. We could not bind an instance of the reader to an article, a bitmap, an interface form or a font. The independently identified bitmap dispatch is a separate call path up to the point where its target becomes indirect.

## Compression interface

Addresses below are virtual addresses in the authorized analysis copy. Names in the interpretation column describe matches to published code or observed behavior. The Ghidra project retains its original function names. The [inventory](results/step31_ghidra.json) includes inferred signatures, pseudocode, incoming references, call instructions and bounded disassembly. In particular, Ghidra's stored function body for the inflate switch omits cases recovered by its decompiler. The exported instruction windows independently confirm the block-processing calls at 00457E8B and 00457ECF.

| Entry | Interpreted interface and identifying evidence |
|---|---|
| 00457C30 | Matches zlib 1.1.3's `int inflateInit2_(z_stream *, int windowBits, const char *version, int stream_size)`. Checks the major version byte against the literal 1.1.3 and the 32-bit stream size against 0x38. Installs default allocation/free callbacks if absent, allocates state, and accepts a window of 8–15 bits. Negative window bits select raw mode. |
| 00457D40 | Matches `int inflate(z_stream *, int flush)`. Checks the method nibble for 8, verifies the two-byte header modulo 31 and tests the preset-dictionary flag. The diagnostic pointers, state transitions, block processing, end and error returns match the published source. The decompiler displays some negative status constants as unsigned. |
| 00458170 | Matches `int inflateSetDictionary(z_stream *, const byte *, unsigned length)`. Requires dictionary-wait state 6, checks the supplied bytes against the stream checksum, installs the permitted suffix of a long dictionary and resumes block processing in state 7. Returns 0 on success, −2 for invalid state and −3 on checksum mismatch. |
| 0045B230 | Checksum helper taking seed, byte pointer and length. Called with seed 1 by the dictionary setter. Its two sums, 5,552-byte chunk bound and modulus 65,521 identify Adler-32. |
| 0044D0E0 | Application wrapper with the observed interface `int read(context *, byte *destination, int requested)`. Requests input, drives inflate and returns the number of output bytes produced. |
| 0044DA80 | Three-argument adapter. Loads the wrapper context from owner+0x1C and forwards the destination and size. The decompiler infers void. The machine code leaves the callee's EAX intact, so the consumer's use of the result is unknown here. |
| 0041D920 | Byte-string prefix comparator used by bitmap dispatch. Returns zero after consuming all bytes of its second argument. |

The combined ABI, state-machine behavior and full version credit support identification of the zlib 1.1.3 implementation family. This comparison does not establish an identical source build. DEFLATE is the compression method; zlib framing, raw mode and preset dictionaries are stream configuration choices. [Published 1.1.3 inflate implementation](https://github.com/madler/zlib/blob/v1.1.3/inflate.c) · [Stream layout and return codes](https://github.com/madler/zlib/blob/v1.1.3/zlib.h)

## Input, output and callers

The wrapper reads a stream pointer at context+0x1C. It places the caller's destination and capacity in the stream at offsets 0x0C and 0x10. When input runs out it calls the function pointer at context+0x20 with the context, input scratch buffer at +0x18 and capacity at +0x0C. A positive callback result becomes the available input count. A short refill selects Z_FINISH. Z_NEED_DICT selects the optional bytes at context+0x14 with length at +0x08. No verified object supplies particular dictionary bytes for an article.

At stream end the wrapper sets a completion flag and returns the produced count. A later read returns zero. An unsuccessful inflate call can return a partial count if it already emitted bytes, otherwise −1. A missing or rejected requested dictionary returns −1. This API can deliver part of a larger output across several calls, so a requested buffer size cannot establish an article length.

| Transfer to 0044D0E0 | Ordinary evidence at the call site |
|---|---|
| 0044DA92, CALL | Adapter described above. No ordinary direct call, relative jump or absolute pointer to its entry was found in the bounded scan. |
| 0040D597, JMP | Caller supplies capacity 10,000. At 0040D5A0 it uses the returned count to set the buffer end, advances a cursor and reads one signed byte. This verifies buffered sequential consumption. The byte has no demonstrated article or resource type. |
| 00449685, JMP | Takes context, destination and size from object offsets 0x40, 0x58 and 0x4C. The visible continuation returns after stack cleanup. No resource identifier occurs in the argument setup. |
| 0047D39D, JMP | Direct target confirmed. The bounded instruction does not identify the owner, input or downstream parser. |

The single direct call to the inflate entry in the ordinary-code scan is 0044D149. These are four references to the wrapper, not four identified resource types. Candidate scanning covers relative E8/E9 transfers in .text and literal 32-bit pointers in .text, .rdata and .data. Ghidra checked the instructions at the reported transfer sites. Computed, indirect or interior-entry references can escape this scan. The captured read-result check at 00470FEF has no demonstrated buffer handoff to the refill callback. [Reference candidates](results/step31_reference_candidates.json) · [Instruction and decompiler evidence](results/step31_ghidra.json)

## Independent resource controls

| Object | Data and code evidence | Interpretation |
|---|---|---|
| Article-associated bitmap | The existing saved bitmap reference addresses slot 9 record 37 at DAT byte 250611306. Its four-byte length is 210. The literal prefix @BMP:@ enters the ordinary selector at 0040E6EC and that branch calls 00449940. | Independent evidence for a tagged bitmap lookup. Its stored payload begins C0 8F. No verified edge to inflate. |
| Interface bitmaps and forms | All 18 mapped BMP descriptors begin BM. The 12 text forms contain six literal occurrences of @BMP:# and zero of @BMP:@ or @BMPZ:@, counted case-insensitively. The numbered selector at 0040E76B also reaches 00449940. | The extent layout and resource syntax identify these controls independently. The literal count does not measure all ways the forms can construct a reference. |
| Alternative bitmap selector | At 0040E810 the code supplies @BMPZ:@ to the prefix comparator, advances past seven characters on a match, and later calls 00449B40. That entry and 00449940 immediately dispatch indirectly. | The program distinguishes this spelling and route. The Z in the name is insufficient to identify a codec. No protected target was followed. |
| Embedded fonts and audio | Six first-bank fonts have SFNT headers. The two mapped sound resources have RIFF/WAVE descriptors. | No observed edge from either control group to the wrapper. |
| Dictionary article | Zampillare frame 101992 begins at 470247094. Its 534-byte payload starts at 470247100 with D1 81. The verified annotation and rendering samples are 1,540 and 1,216 bytes. | D1 cannot be the first method byte accepted by the observed zlib-header path for DEFLATE. Neither the offset of a differently framed stream nor an intermediate representation is identified. |

No new payload decompression was justified. Raw-mode and dictionary support describe capabilities of the executable, without selecting a mode, dictionary or input span for this frame. The prior saved bitmap reference was reused only as a resource control. Libro remains available for independent article-decoder validation. [Source offsets, prefixes, counts and hashes](results/step31_compression_dataflow.json)

## Step 32 — Trace the markup buffer from its consumer

Use the ordinary markup reference at **00404634** as the next anchor. It supplies the literal `{lh|` and the same path passes EBX to the call at 00404651. The data region also contains the separate tokens `#wi`, `#z` and `lt` at 004A1B9C, 004A1BA0 and 004A1BA4. Their presence agrees with the saved annotation. A search or navigation helper can recognize these tokens without creating them.

Trace the object in EBX back to the ordinary call that first populates its text buffer. First establish whether it contains annotated or already-rendered markup. For an article-format result, require an identifiable producing operation, its consumed ranges and any intermediate output for zampillare. A connection to this inflate reader requires an actual context and buffer handoff. Freeze that interpretation before testing libro. If the ordinary trace ends at display-only text or an inaccessible boundary, request a supported first-stage input/output vector. More generic codec trials do not address the missing handoff.

## Reproduction and integrity

From zing2008_analysis in PowerShell, using the existing Windows Ghidra project and analysis copy:

~~~powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step31.java (Join-Path (Resolve-Path results).Path 'step31_ghidra.json') *> results/step31_ghidra.log
python -B scripts/step31_evidence.py
python -B -m unittest discover -s tests -v
~~~

The extractor verified the project image hash and exported seven function decompilations plus fourteen instruction windows. Ghidra discarded its transient listing changes. All three file hashes matched and all six regression tests passed. The executables stayed closed. [Headless script](scripts/Step31.java) · [Headless log](results/step31_ghidra.log) · [Evidence builder](scripts/step31_evidence.py) · [Regression output](results/step31_regression.log)
