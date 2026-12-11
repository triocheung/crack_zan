# Step 34 - Article Object Provenance and First-Writer Identification

## Decision

**C - Another downstream accessor/presentation component was confirmed.**

The Step 34 pass did not identify an article producer or stored-article writer.
`FUN_00422100` is an indirect thunk, and following its pointer target enters the
protected `.securom` region. This branch was stopped.

## New commands executed

~~~powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step34.java (Join-Path (Resolve-Path results).Path 'step34_ghidra.json') *> results/step34_ghidra.log
python -B scripts/step34_evidence.py
~~~

No analysis copy or original executable was run.

## Address validation

The Ghidra image base is `00400000`, language `x86:LE:32:default`.

| Requested | Resolved | Mapping | Function/instruction |
|---|---|---|---|
| `0041A15C` | `0041A15C` | `.text` | `SUB ESP,0x104` |
| `00422100` | `00422100` | `.text` | `JMP dword ptr [00D8BC84]` |
| `00470F5E` | `00470F5E` | `.text` | `00470F5E PUSH EBP` |
| `0044D0E0` | `0044D0E0` | `.text` | `0044D0E0 PUSH EBX` |
| `00457D40` | `00457D40` | `.text` | `00457D40 PUSH EBX` |

At `0041A162`, exact disassembly gives:

~~~text
0041A162 JMP 0x00421EB6
e9 4f 7d 00 00
~~~

The disassembled function owner is `0041A15C`. Ghidra decompilation recovers
`00421EB6` as a tail implementation that preserves the lookup/fallback behavior:

~~~text
FUN_00421eb6:
  search param_1[0x38] for param_2
  return the object-field text if found
  otherwise copy param_2 to a local 256-byte buffer
  call FUN_00422100(param_1, buffer, result)
  pass a positive result to FUN_00421eb0
~~~

This reconciles the exact `JMP` and the earlier decompiler call flow.

## FUN_00422100 classification

The complete ordinary instruction listing is:

~~~text
00422100 JMP dword ptr [0x00d8bc84]
~~~

At `00D8BC84`, four little-endian pointers are:

| Target | Memory block |
|---|---|
| `00DAE2A0` | `.securom` |
| `00515E34` | `ars` |
| `004CF87C` | `.data` |
| `004ADF4C` | `.data` |

Verified observations:

- `00422100` is mapped in ordinary `.text`.
- It is an indirect thunk through `00D8BC84`.
- `00421EB6` calls it on the positive fallback path.
- Its result is passed to `00421EB0`.

Not verified:

- allocation at `00422100`,
- source-buffer ownership,
- article-payload retrieval,
- any data write or copy,
- any conversion or decoding,
- a relation to a frame ordinal or DAT offset.

## FUN_0041A15C classification

`0041A15C` is an object/text fallback lookup:

1. Search `param_1[0x38]` for `param_2`.
2. Return existing text if found.
3. Normalize `param_2` through `0041D7C0`.
4. Copy it into a local 256-byte stack buffer through `0041D850`.
5. Enter the indirect `00421EB6/00422100/00421EB0` chain.

This establishes lookup and temporary-buffer use, not article content generation.
There is no verified object field, cache field or writer populating the fallback result.

## First-writer search

The only evidence-backed first-writer candidates in this bounded pass are ordinary
object-field access and stack copy. Neither is a stored-article writer:

- no frame ordinal read,
- no content-offset base use,
- no payload length reference,
- no DAT-backed cache population,
- no `#z`, `#wi`, `lt` or `lh` construction,
- no call or xref to `0044D0E0`, `00457D40`, or `00470F5E`.

The pointer target list does not provide an ordinary-code writer. Its `.securom`
target requires stopping the branch rather than protected-component circumvention.

## Article relevance

Zampillare frame 101992 at DAT offset 470247094 remains the primary validation
reference. Libro frame 50662 at offset 447437121 remains the independent holdout.

Step 34 found no verified link among them and:

- `0041A15C`,
- `00422100`,
- `00421EB6`,
- `00421EB0`,
- `0044D0E0`,
- `00457D40`,
- `00470F5E`.

## Generic ordinary file-read component

`00470F5E` is confirmed to implement ordinary CRT-style text conversion:

- handle/state lookup through `004DFDE0`,
- CR/LF handling,
- text-mode `0x48/0x80` flags,
- byte copying and character count return.

This was not classified as article decoding.

## Stopping rationale

The Step 34 budget covered `00422100` and its immediate tail/call chain. It reached:

1. an indirect thunk,
2. a pointer table containing `.securom`,
3. generic object/text lookup.

Further tracing would require protected/inaccessible components or broad whole-image
analysis. Neither is allowed. The pass stops here.

## Highest-information next experiment

The strongest verified alternative is the ordinary DAT/cache side:

1. Correlate a capture buffer at `00470F5E` or `0044D0E0` with the exact zampillare
   frame and libro frame signatures.
2. Identify the actual function that fills the consumed buffer.
3. Trace only that writer back to its stored payload source.

Do not start from `00422100` again.
