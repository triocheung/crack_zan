# Step 36 — Cache Alignment and DAT Buffer Owner Identification

## Decision

**C — The saved reads confirm 512-byte round-down arithmetic, but the
executable implementation and DAT buffer owner remain unresolved.**

No article-specific cache consumer was verified. Focused Ghidra work found
ordinary code fragments that use 512-unit arithmetic and object-relative
pointer fields, but did not recover their containing function boundaries,
callers, or a data-flow edge to the DAT read path. Their strongest dispatches
are indirect jumps; those branches were not followed.

## New commands and scope

Executed from `zing2008_analysis`:

```powershell
& 'C:\ghidra\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat' (Resolve-Path .\step30_project).Path Windows -process zan-analysis.exe -readOnly -noanalysis -scriptPath (Resolve-Path .\scripts).Path -postScript Step36.java (Join-Path (Resolve-Path .\results).Path 'step36_ghidra.json') *> .\results\step36_ghidra.log
python -B .\scripts\step36_evidence.py
```

Independent structural checks:

```powershell
python -B .\scripts\zing_dat.py inspect
python -B .\scripts\zing_dat.py resolve 15690 50662 101992
python -B -m unittest discover -s .\tests -v
```

The Ghidra script used the existing read-only `Windows` project and authorized
analysis copy. It did not rerun auto-analysis, alter the saved project, execute
either executable, or follow an indirect target. Its bounded raw-pattern scan
covered ordinary `.text` (`00401000..00495FFF`); it did not inspect protected
components. Candidate instruction neighborhoods were decoded only where a
specific byte signature or direct call justified the read.

## DAT table and independent arithmetic

The DAT header descriptors independently decode as:

| Structure | Descriptor bytes | Interval | Verified layout |
|---|---|---|---|
| Content frames | `19565bb9 254065fa 0001` | `[425089977, 624977402)` | Content-relative offsets are based at `0x19565BB9` |
| Content boundary table | `11ce8f80 12254e60 0001` | `[298749824, 304434784)` | 5,684,960 bytes = 1,421,240 big-endian uint32 entries |

The structural parser uses the table ordinal as a zero-based index. Step 36
read the actual four-byte entries and added each big-endian relative offset to
the content base; the resulting positions agree with the framed records and
the established parser.

For each article ordinal, `table_base + ordinal * 4`, rounded down to 512
bytes, predicts the fourth recorded read exactly:

| Article | Zero-based ordinal | Entry offset | Predicted and observed read start |
|---|---:|---:|---:|
| casa | 15,690 | 298,812,584 | 298,812,416 |
| libro | 50,662 | 298,952,472 | 298,952,192 |
| zampillare | 101,992 | 299,157,792 | 299,157,504 |

The primary article frame starts also match `offset & ~0x1FF`:

| Article | Frame start | Final read start | Displacement | Payload |
|---|---:|---:|---:|---:|
| casa, frame 15,690 | 431,893,828 | 431,893,504 | 324 | 3,659 bytes |
| libro, frame 50,662 | 447,437,121 | 447,436,800 | 321 | 3,233 bytes |
| zampillare, frame 101,992 | 470,247,094 | 470,246,912 | 182 | 534 bytes |

The following libro frames are contained in the same 32 KiB window, rather
than starting at the window's aligned base: frame 50,663 begins at displacement
3,560 (1,540-byte payload) and frame 50,664 at displacement 5,106 (458-byte
payload). Their distinct positions are retained in the JSON evidence.

All 15 saved ReadFile offsets are divisible by 512; their greatest common
divisor is 512. Eight are divisible by 1,024, five by 2,048, and none by 4,096,
32,768, or 524,288. Thus 512 is the largest tested power-of-two alignment
common to all offsets; larger alignments do not explain all captures. This
mathematical agreement does **not** locate the rounding in application code:
pre-aligned requests or an I/O/cache layer could produce the same observations.

The zampillare second read is `[303937536, 304434784)`, length 497,248. Its end
equals the content-index descriptor's exclusive end exactly. This supports a
section-boundary-limited read length, but does not establish which component
limited it. Its length is not a multiple of 512; the other 14 recorded lengths
are.

## Focused Ghidra findings

The Step 36 export validates image base `00400000` and executable `.text`
`00401000..00495FFF`. The existing listing contained only 295 instructions
across three functions before the new bounded windows. Accordingly, the
instruction-signature results are evidence about the scanned bytes, not proof
that every ordinary function or indirect caller was recovered.

| Rank | Addresses | Verified instructions | Classification and limit |
|---:|---|---|---|
| 1 | `00446C90..00446D03`; helper `00447490` | `EDI` is range-checked against fields in `ESI`; `MOV EAX,EDI; CDQ; AND EDX,0x1FF; ADD EAX,EDX; SAR EAX,9` computes signed division by 512. The quotient and `ESI` are passed to `00447490`. After a zero status check, `[ESI+8]` is set to `[ESI+0x20]-[ESI+0x48]+EDI`. | Strong buffer-backed sector-selection/subrange **candidate**. No containing function or caller is recovered. `00447490` is `JMP dword ptr [00D8F264]` (`FF 25 64 F2 D8 00`); the pointer target was not followed. |
| 2 | `00446A49..00446A66`; `00413FD6..00414009` | Both sequences store `EAX << 9` at `[ESI+0x48]` and initialize/copy several `ESI` pointer fields. At `00413FDE`, `NEG EAX` precedes the shift. | Consistent with a 512-unit object field and buffer-state setup. EAX provenance, object identity, field types, capacity, and DAT relevance are unknown; these snippets do not prove a shared object. |
| 3 | `00456747`; `00456802..00456823`; `004767D7`, `00476599` | A raw `0x8000` immediate candidate is near `SHL EAX,9`; the shifted value is passed to `004767D7`, followed by a call to `00476599`. The two direct targets each resolve to a single indirect `JMP` through `00D8BBB0` and `00D8FC38`. | Possible buffer/size helper path, unresolved at indirect dispatch. No allocation semantics or DAT relationship is verified. |
| 4 | `0044C69A..0044C6D7` | `EAX` is capped at `0x100000`; `CDQ; AND EDX,0x1FF; ADD EAX,EDX; SAR ECX,9` precedes reciprocal-multiply arithmetic. | The `0x1FF` is a signed-division correction after `CDQ`, not extraction of the source offset's low nine bits. No cache interpretation is established. |
| 5 | `004661AE`, `0047F24C`, `00492761`, `00492782` | The `0x80000` byte patterns have different uses: add then shift/mask for byte-table access, a bit test, or a PUSH/RET/JMP transfer sequence. | Constant matches alone do not identify a 512 KiB cache or read. No DAT handoff was found. |

No exact `AND r/m32, 0xFFFFFE00` encoding was found in the raw `.text`
signature scan. The two `AND ...,0x1FF` hits were decoded and shown above to
use `CDQ`'s sign extension. This rejects the proposed interpretation of those
two hits as direct low-bit extraction; it does not rule out equivalent
alignment arithmetic implemented differently or with parameter-supplied
constants.

The `00470F5E` function remains generic handle-to-buffer I/O: its inferred
parameters are handle/descriptor, caller-provided destination, and requested
byte count. It calls indirectly at `00470FED` (`FF D0`) and checks the result at
`00470FEF` (`85 C0`); the existing decompilation shows a produced-byte-count
return and conditional text-mode conversion. No direct ordinary caller was
recovered. The DAT's handle flags are unknown, so text mode is not asserted.

## Ownership and relationship assessment

| Question | Result |
|---|---|
| Who provides `00470F5E`'s destination and length? | Its caller supplies both; that caller is unresolved. |
| Who manages DAT file positions? | No article-specific position manager is verified. |
| Is the destination a persistent cache allocation? | Not established by `00470F5E` or the saved call stack. |
| Is there a cache owner/capacity/valid-byte count? | The `ESI`-relative snippets are candidates only; no structure definition or allocation/release lifecycle is proven. |
| Do 512 KiB index reads and 32 KiB article reads share a user-mode cache? | They share the saved runtime read stack, but no shared cache owner/refill path is proven. |
| Is the candidate sector path connected to article frame selection? | No verified pointer/call/data-flow edge. |
| Is there a relation to `0044D0E0` or `00457D40`? | None verified from these candidates or `00470F5E`. |

Evidence summary:

```text
DAT table/frame bytes
  -> Python structural parser and 512-byte arithmetic (verified)
  -> saved Procmon read windows (verified)

00470F5E generic caller-buffer read
  -> caller destination/length (caller unresolved)
  -> [no verified edge to a DAT cache or frame selector]

00446C90 sector/subrange candidate
  -> 00447490 indirect JMP [00D8F264]
  -> [target and DAT relationship unresolved]
```

## What changed, what was disproved, and what remains

**New evidence:** the content index layout and all three predicted table read
starts were independently verified from DAT bytes; all three article anchor
frames match the 512-byte round-down; zampillare's shortened read ends at the
index-section boundary; and a focused ordinary-code pass found sector-unit and
buffer-field candidates.

**Disproved:** the two apparent `AND 0x1FF` sites do not mask the original
offset; they bias signed division after `CDQ`. The `0x80000` immediate sites
are not, by themselves, evidence of cache capacities.

**Unresolved:** the application function boundaries and callers of the
sector/subrange code; the owner and lifecycle of its `ESI`-relative memory;
whether any of it services the DAT captures; and the first article-specific
consumer or transformation. The indirect dispatches remain stopping points.

## Next experiment

The highest-information next step is a read-only, symbol/function-boundary
recovery for the small ordinary code regions around `00446A49` and
`00446C90`, then trace only the direct caller that supplies the `ESI` object
and `EDI` position. Test a DAT relationship against the existing Procmon
windows and frame offsets before attributing the object to articles. Stop if
the route enters an inaccessible indirect target; do not broaden into payload
or compression experiments.

## Reproduction and integrity

The Python evidence builder verifies the table entries and read windows,
checks the three SHA-256 values before and after, and runs all six structural
tests. The final hashes are:

| File | SHA-256 |
|---|---|
| `ZING2008.DAT` | `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962` |
| `zan.exe` | `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d` |
| `zan-analysis.exe` | `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7` |

All six tests passed. `zan.exe` remained closed, and neither executable was
run.
