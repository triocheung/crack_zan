# Step 35 - DAT Read Buffer and Cache Consumer Provenance

## Decision

**C - Generic file I/O or cache infrastructure only; no article-specific consumer was verified.**

The 32 KiB read window is verified and its zampillare/libro frame displacements are
calculated. The consumed data has no ordinary caller or frame-selection consumer
verified beyond `00470F5E`.

## Commands executed

~~~powershell
& C:/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat (Resolve-Path step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path scripts).Path -postScript Step35.java (Join-Path (Resolve-Path results).Path 'step35_ghidra.json') *> results/step35_ghidra.log
python -B scripts/step35_evidence.py
~~~

No executable was launched. No new runtime capture or decompression experiment was run.

## Address and function validation

The Ghidra image base is `00400000`; language is `x86:LE:32:default`.

`00470F5E` begins with:

~~~text
00470f5e PUSH EBP
00470f5f MOV EBP,ESP
00470f61 SUB ESP,0xc
~~~

The decompiler and disassembly agree on the parameter use:

- parameter 1: handle/descriptor,
- parameter 2: destination buffer,
- parameter 3: requested byte count.

The function uses:

- handle table `004DFDE0`,
- mask `00D90750`,
- 36-byte handle-entry calculation,
- handle state byte at entry+4,
- CR/LF and text-mode flags.

## Read operation

At `00470FCC`:

~~~text
PUSH 0
PUSH [EBP-0xc]     ; bytes-read return
PUSH requested_count
PUSH destination
PUSH handle
PUSH 004036A6
~~~

The deobfuscated call target is calculated at:

~~~text
00470FE1 LEA EAX,[0x1119ff47]
00470FE7 XOR EAX,0x114a49d7
00470FED CALL EAX
00470FEF TEST EAX,EAX
~~~

Raw bytes:

~~~text
00470FED ff d0
00470FEF 85 c0
~~~

The success path starts at `0047108A`. Failure calls `GetLastError` and jumps through
`0049626C`. This is ordinary I/O and text-mode handling.

The function calls indirect target `0053B690`, which itself jumps through
`00B6A764`. Ghidra did not establish a direct ReadFile name at `0053B690`; the
Procmon stack supplies the runtime evidence that the stack ends through
KERNELBASE `ReadFile`.

## Buffer ownership

The destination in parameter 2 is caller-provided.

No allocation, persistent cache field or article owner was established inside
`00470F5E`. The handle table is ordinary stream state. After reading, the function:

- writes text-mode newline state,
- converts CR/LF combinations,
- mutates handle flags,
- returns the produced byte count.

This is not article decoding.

## First consumer

The earliest interpreter identified is `00470F5E` itself. It consumes stored bytes only
as text-mode file I/O bytes.

No Ghidra xref to `00470F5E` was recovered in the bounded project, and no ordinary
caller or destination consumer was established. Therefore no cache refill or frame
selection operation is verified.

## Recorded read windows

### Zampillare

Read window:

~~~text
[470246912, 470279680)
length 32768
~~~

Frame 101992:

~~~text
absolute [470247094, 470247634)
displacement [182, 722)
~~~

The six-byte frame header occupies displacement `[182,188)`. The 534-byte payload
occupies `[188,722)`, from absolute `470247100`.

### Libro

Read window:

~~~text
[447436800, 447469568)
length 32768
~~~

| Ordinal | Absolute frame start | Window displacement | Header/payload |
|---:|---:|---:|---|
| 50662 | 447437121 | 321 | 6-byte header, 3233-byte payload |
| 50663 | 447440360 | 3560 | 6-byte header, 1540-byte payload |
| 50664 | 447441906 | 5106 | 6-byte header, 458-byte payload |

### Casa control

Read window `[431893504,431926272)`. Frame 15690 starts at absolute 431893828,
displacement 324.

## Negative and positive relationships

Positive:

- exact read offsets and lengths are preserved,
- zampillare and libro frame displacements are exact,
- `00470F5E` is confirmed to use a caller destination and handle state,
- success/failure/byte-count behavior is confirmed.

Negative:

- no article-specific frame selection in `00470F5E`,
- no executable-equivalent relative offset-base operation,
- no cache allocation or replacement,
- no first writer or reader consumer,
- no verified edge to `0044D0E0` or `00457D40`.

## Data-flow diagram

~~~text
Procmon ReadFile
  -> 0053B690 indirect thunk
  -> 00470F5E handle/state wrapper
  -> caller-provided destination buffer
  -> [unverified ordinary consumer/caller]

ZING2008.DAT 32 KiB window
  -> exact frame subrange (zampillare/libro/casa)
  -> [payload interpretation not established]

Independent verified capability:
0044D0E0 -> 00457D40
  (inflate reader; no DAT/article handoff)
~~~

## Export naming correction

The original Step 35 Ghidra script queried `getReferencesTo(toAddr(0x53b690))`
and used the correct address `0053B690`. The JSON field name
`references_to_00453b690` was a naming typo: it prefixed `00453B690` despite
the queried address being `0053B690`.

The export script has been corrected to emit
`references_to_0053b690`. The original `step35_ghidra.json` remains unchanged
as evidence; no Ghidra rerun or Step 35-37 rerun was performed.

## Stopping rationale

The initial read-side budget ended in generic I/O infrastructure. No
article-specific cache, frame selector or payload transformer was found at the
read buffer interface. Following protected indirect targets or broadening to
whole-call-graph search would exceed this checkpoint.

## Recommended next experiment

Identify the ordinary caller or caller object that supplies the destination buffer
to `00470F5E`. The first verified return/consumer should then be checked against
the exact zampillare and libro frame displacements. This is preferable to another
decompression or slot-statistics experiment.
