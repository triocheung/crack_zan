# Step 33 - Text Buffer Ownership and Producer Classification

## Decision checkpoint

**B. A downstream ordinary text-processing component was verified, but no evidence
connects it to the stored article payload.**

No Step 33 result establishes that a named text lookup generates, owns or decodes article
content. The available ordinary code is an object/field lookup and dispatch layer
downstream of an unresolved article producer.

## Commands executed

~~~powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step33.java (Join-Path (Resolve-Path results).Path 'step33_ghidra.json') *> results/step33_ghidra.log
python -B scripts/step33_evidence.py
~~~

No executable was run. The DAT, `zan.exe`, and `zan-analysis.exe` were read-only inputs.

## Function classifications

### 00421E90 - confirmed forwarding wrapper

The 18-byte body consists of argument moves, `CALL 00421EB0`, stack cleanup and return:

~~~text
00421e90 MOV EAX,[ESP+8]
00421e94 MOV ECX,[ESP+4]
00421e98 PUSH EAX
00421e99 PUSH ECX
00421e9a CALL 00421eb0
00421e9f ADD ESP,8
00421ea2 RET
~~~

Confirmed: forwards two arguments to `00421EB0`.

Not confirmed: allocation, ownership, copying, character conversion, markup processing,
object construction or DAT decoding.

### 00421EB0 - confirmed indirect application dispatch

The complete five-byte body is:

~~~text
00421eb0 JMP dword ptr [00d88ff8]
~~~

The four little-endian pointers stored at `00D88FF8` begin:

~~~text
0041A15C
0041BF5E
00578718
004DFFD4
~~~

Confirmed: indirect application dispatch. The target is selected by the application's
existing runtime dispatch setup.

Not confirmed: all specific target implementations, except the ordinary first target
`0041A15C` was examined below. Buffer ownership was not established.

### 0041C230 - confirmed nested named-field lookup

The function accepts an object pointer and two text keys. It:

1. substitutes a default NUL key when both keys are empty,
2. performs lookup through `0041EF80` on `param_1[0]`,
3. returns `0041EF60` for the matching nested value,
4. invokes `param_1[2]` as an optional fallback callback,
5. returns zero if no match or fallback result exists.

Confirmed: nested named-field lookup and returned text-object/reference retrieval.

Not confirmed: allocation, copying, character conversion, markup processing or stored
DAT transformation. The function references only ordinary lookup structures and a
callback; it does not contain a visible article-frame or DEFLATE handoff.

### 0041C2D0 - confirmed lookup wrapper

`0041C2D0` calls `0041C230`. When lookup fails it returns the fourth argument; when it
succeeds it calls `0041DF70` and returns that result.

Confirmed: lookup and fallback behavior.

Not confirmed: buffer ownership, copying, markup processing or payload decoding.

### 0041A15C - confirmed object-text lookup

`0041A15C`:

1. looks for `param_2` in `param_1[0x38]` using `0041EF80/0041EF60`,
2. converts or normalizes `param_2` through `0041D7C0`,
3. copies it to a local 256-byte stack buffer using `0041D850`,
4. calls `00422100(param_1, local-buffer, &result)`,
5. calls `00421EB0(result, result-state)` on a positive object lookup.

Confirmed: object-text lookup and object fallback lookup.

Not confirmed: article payload decoding, text-buffer ownership, character conversion,
markup processing or DAT-to-runtime output.

The stack buffer is a local temporary buffer for lookup input. It does not establish
ownership of EBX or the downstream article text.

## Text representation

The verified ordinary components are lookup and dispatch components. They operate on
named object fields and text key/value structures.

The evidence does not establish whether a particular field contains:

- annotated markup,
- already-rendered markup,
- plain text,
- a text-object reference,
- or another intermediate representation.

The saved zampillare and libro samples establish a downstream representation:

- zampillare annotated sample: 1,540 bytes,
- zampillare rendered sample: 1,216 bytes,
- libro rendering: 9,818 bytes.

Removing `#z`, `#wi` and `lt` annotation commands reproduces the zampillare rendered
span exactly. This is downstream annotation evidence only; the `00421E90/00421EB0`
lookup chain does not create or prove that span.

## Compression reassessment

No direct ordinary text-to-inflate relationship was found.

The text lookup chain is:

~~~text
00421E90 -> 00421EB0 -> 00D88FF8 dispatch -> ordinary object/text handlers
~~~

The zlib chain remains:

~~~text
0044D0E0 -> 00457D40 / 00458170
~~~

The bounded static pass found no direct or computed xref between these chains. Absence
of a direct reference is not conclusive for an indirect relationship, but no ordinary
indirect edge was verified.

No decompression trial was added in Step 33.

## Updated article-processing architecture

~~~text
ZING2008.DAT
  -> lexical/navigation structures
  -> encoded article frames (payload transform unresolved)
  -> ordinary object/text lookup
       0041C230 / 0041C2D0
       00421E90 / 00421EB0 / 0041A15C
  -> downstream text/markup dispatch
       00404634 / 00404651 / 004179F0 / 00419E50
  -> verified runtime rendered/annotated samples

Separate identified capability:
0044D0E0 -> 00457D40 / 00458170
  (ordinary zlib reader; article use unverified)
~~~

## Negative results

- No allocation/copy/ownership behavior was found in `00421E90` or `00421EB0`.
- No character conversion or markup parser was found in those functions.
- No direct xref between the text lookup chain and `0044D0E0` was found.
- No verified indirect edge from the text lookup chain to zlib was found.
- No exact DAT frame producer was found for the text buffer.
- No protected component or protected-component unpacking was attempted.

## Recommendation for Step 34

Trace `00422100`, which is called by `0041A15C` after local text preparation. Establish
whether it resolves an ordinary object, frame identifier or already-cached text buffer.
Then trace only the positive object path back to the first content-buffer write and
DAT-read relationship. Require both zampillare and libro controls; do not add decompression
trials unless an actual input/output byte range is identified.
