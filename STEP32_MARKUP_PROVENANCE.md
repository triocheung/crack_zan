# Step 32 - Ordinary markup provenance

## Status

**Partially completed; one exact-function boundary remains unresolved.**

The ordinary switch-dispatch code at `00404634` and `00404651` was analyzed in both a
read-only no-analysis pass and a bounded full-auto Ghidra pass. The stored evidence
separates ordinary text/markup dispatch from the streaming zlib implementation. It
does not establish an exact containing function or a DAT-to-buffer handoff.

## New commands executed

From `zing2008_analysis`:

~~~powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step32.java (Join-Path (Resolve-Path results).Path 'step32_ghidra.json') *> results/step32_ghidra.log
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -analysisTimeoutPerFile 300 -scriptPath (Resolve-Path scripts).Path -postScript Step32.java (Join-Path (Resolve-Path results).Path 'step32_ghidra_full.json') *> results/step32_ghidra_full.log
python -B scripts/step32_evidence.py
~~~

The scripts disassembled the ordinary `.text` region, recorded literals and references,
decompiled the candidate text-processing region and helpers, and reran the six structural
CLI regressions. No executable, including `zan.exe` or `zan-analysis.exe`, was run.

## Verified target behavior

At `00404634`, the executable pushes `004A1A0C`. The bytes at that address begin:

~~~text
7b 6c 68 7c 00 00 00 00
"{lh|"
~~~

The instruction at `00404651` calls `00419E50`, and the switch block dispatches indirectly
from a jump table at `004046B4` using a 37-byte case table at `004046C0`.

The ordinary caller relation is:

| Address | Evidence |
|---|---|
| `00404634` | `PUSH 0x4A1A0C` |
| `00404651` | `CALL 0x00419E50` |
| `004179F0` | Indirect thunk through `00D8FB9C`; called at `004053F`, `004462F`, `0044689` and related switch paths |
| `00419E50` | Indirect thunk through `00D8ED58`; direct ordinary call only from `00404651` in the bounded scan |
| `00421E90` | Wrapper calls `00421EB0`; called at `004043B2` and `0040449B` |
| `0041C2D0` | Resolves a named field through `0041C230`; if unresolved, returns its fourth argument; called at `00403FC7` and `00404437` |

The literal and indirect-call results support ordinary markup/command dispatch. They do
not establish which markup representation occupies EBX.

## EBX provenance

The disassembly establishes a local provenance chain:

1. `0040449B` calls `00421E90`.
2. `004044A0` moves the returned value to `EBX`.
3. `004044A5` tests `EBX`.
4. `00421E90` forwards to `00421EB0`.
5. `0041C2D0` resolves named fields through `0041C230` and returns their text or a fallback.

The relevant field lookups include `004A12F8` (`cbDoc`), `004A1300`
(`ElencoNomiFramesTesto`), and `004A1318` (`tbTesto`). This makes EBX a text/markup-buffer
candidate obtained by an ordinary application lookup, but it does not prove the buffer's
producer or an on-Disk/DAT handoff.

## Answers to the investigation questions

### 1. Containing function

No exact containing function could be recovered from the bounded or full Ghidra listings.
The target belongs to a large text-processing loop with an indirect jump table and
epilogue at `004046A6-004046B0`. The strongest decompiler candidate is `0040428C`, but
manual function creation produced an incomplete body and Ghidra reported:

~~~text
WARNING: Could not recover jumptable at 0x00404578
WARNING: Too many branches
~~~

The `0040428C` and `004042A8` decompilations describe the same text-processing region,
but neither candidate is accepted as a verified containing function for both target
addresses.

### 2. Function parameters and return values

They cannot be verified precisely for the target-containing block. Candidate entries
`004034E6`, `0040428C` and `004042A8` have incomplete or implementation-distorted bodies.
The helpers are:

- `004179F0`: indirect thunk, parameters and return status unresolved.
- `00419E50`: indirect thunk, parameters and return status unresolved.
- `00421E90`: two inferred arguments and no stable return interpretation beyond its call
  to `00421EB0`.
- `0041C2D0`: named-field resolver with four inferred arguments and a text/fallback
  result.

### 3. Text-buffer origin

Partially verified: EBX is established to receive the result of ordinary text lookup
around `0040449B/004044A0`. It is consistent with a string buffer selected from named
fields or an application object. There is no verified direct source to a DAT frame,
stored article buffer or producer function.

### 4. Annotated or rendered markup

Not verified by runtime state. The block is markup-compatible: it recognizes `"{lh|"`,
switches over character classes and uses other ordinary format-control text strings.
The existing saved annotation syntax is consistent with downstream processing, but this
static pass does not prove that EBX contains the saved annotated span or the already
rendered span.

### 5. Accessible callers and related components

The strongest related components are:

- `0041C2D0` for named text lookup.
- `00421E90/00421EB0` for object/result lookup.
- `004179F0` and `00419E50` for indirect ordinary dispatch.
- The switch block from `00404580` through `004046B0`.
- Other ordinary function helpers and string resources in the text-processing region.

No exact incoming caller or object-structure relationship was recovered for the target
block.

### 6. Streaming zlib relationship

No verified relationship exists.

The target block contains no direct reference or transfer to `0044D0E0`, `0044DA80` or
`00457D40` in the bounded scan. `004179F0` and `00419E50` resolve through unrelated
indirect pointers. This disproves a direct, verified article-to-inflate relationship at
the inspected code.

## New evidence

- `results/step32_ghidra.json`: focused no-analysis Ghidra export.
- `results/step32_ghidra.log`: focused headless log.
- `results/step32_ghidra_full.json`: bounded full-auto Ghidra export.
- `results/step32_ghidra_full.log`: full-auto headless log.
- `results/step32_markup_provenance.json`: normalized evidence and hash report.
- `results/step32_regression.log`: six structural CLI tests.
- `scripts/Step32.java`: reproducible Ghidra collection script.
- `scripts/step32_evidence.py`: hash and evidence consolidator.

## Disproved

- A direct transfer from the ordinary `00404634/00404651` block to `0044D0E0`, `0044DA80`
  or `00457D40` was not found.
- The exact target block is not a verified zlib stream consumer.
- `00419E50` and `004179F0` are not established as zlib wrappers; both are indirect
  application thunks.

## Remains unresolved

- Exact containing function entry and complete body.
- Function parameters and return values for that block.
- Origin object/field that supplies EBX.
- Whether EBX contains annotated or rendered markup in the selected article.
- Direct or indirect article/DAT producer feeding that buffer.
- The actual target of each indirect thunk.

## Recommended Step 33

Trace `00421EB0` and the object field represented by `ESI+0x20/0x58`, then create verified
xrefs from the ordinary text-buffer producer to `00421E90`. Use the Ghidra switch-table
base `004046B4` and case table `004046C0` to recover the target block's complete body.
Stop at the first real producer if it leads to a DAT frame or article buffer, and require
the zampillare and libro controls before claiming a zlib relationship.
