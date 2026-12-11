# Step 37 — Paired Content-Index Reads and Sector Buffer Recovery

## Independent decisions

- **Part A — A1.** Each of the three saved read-2/read-3 pairs has multiple
  content-index candidates whose resolved nonzero frame starts round down to
  the recorded read-3 start. All candidates are supplemental frames, and
  candidate multiplicity does not identify which one was requested.
- **Part B — B2.** A bounded ordinary `.text` sector-buffer accessor candidate
  was recovered at `00446C60`, containing the sector arithmetic at
  `00446C90`. It computes a signed sector quotient, calls an indirect helper,
  and selects an object-relative subrange. No relationship to the DAT read
  path, article selection, or `00470F5E` was verified.

The analysis did **not** decode article payloads or establish that any of
these read pairs are article-decoding operations.

## Scope, safety, and commands

The DAT and saved Process Monitor exports were read-only inputs. Ghidra used
the existing `step30_project\Windows` project and authorized analysis copy
`zan-analysis.exe` with `-readOnly -noanalysis`; only bounded `.text`
disassembly and transient candidate functions were created. Ghidra discarded
those changes on exit. Neither executable was run, and `zan.exe` remained
closed.

Commands executed from `zing2008_analysis`:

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

The first Ghidra compilation attempt exposed two script API type errors; they
were corrected before the successful focused runs. A later decompilation
attempt exposed an uninitialized `DecompInterface`; the script was corrected
and rerun. The saved `step37_ghidra.log` is the successful final run. No
whole-image auto-analysis was performed.

Reproducible artifacts:

- `scripts\step37_paired_reads.py` and `results\step37_paired_reads.json`
- `scripts\Step37.java`, `results\step37_ghidra.json`, and
  `results\step37_ghidra.log`
- `scripts\step37_sector_buffer.py` and `results\step37_sector_buffer.json`
- `tests\test_step37_paired_reads.py` and
  `results\step37_regression.log`

The JSON retains every inspected index candidate, frame boundary, raw table
entry, reference resolution, control-flow instruction, and decompiler result.

## Part A — read-pair evidence

### Layout and candidate-sector arithmetic

The existing structural parser and the DAT bytes confirm a boundary table at
`298749824`, with `1,421,240` zero-based entries, four bytes per entry, and
big-endian unsigned offsets. The relative content-offset base is
`0x19565BB9` (`425089977`). A 512-byte table sector contains 128 entries.
For each read 2:

```text
first_ordinal = (read2_offset - 298749824) / 4
candidate range = [first_ordinal, first_ordinal + 128)
```

| Query | Saved read 2 offset / length | First ordinal | Inspected ordinals |
|---|---:|---:|---:|
| casa | 302,992,896 / 524,288 | 1,060,768 | 1,060,768–1,060,895 |
| libro | 303,381,504 / 524,288 | 1,157,920 | 1,157,920–1,158,047 |
| zampillare | 303,937,536 / 497,248 | 1,296,928 | 1,296,928–1,297,055 |

These are the first 512 bytes of each captured table read, not an assumption
that a 512 KiB read is aligned to the whole 32 KiB article window. Zampillare's
shortened read ends at `304434784`, the exclusive content-index section end.

### Direct frame matches

The direct-match rule was applied to each nonzero candidate frame:
`frame_offset & ~0x1FF == recorded_read3_offset`. Every listed frame is fully
inside its actual 2,048-byte read. `entry` is the table-entry byte address;
`raw` is its four stored bytes in big-endian order. Frame/payload sizes are
bytes.

| Query | Candidate ordinal | Entry | Raw | Frame offset | Displacement | Frame/payload | Supplemental target |
|---|---:|---:|---|---:|---:|---:|---:|
| casa | 1,060,768 | 302,992,896 | `07274cbd` | 545,106,038 | 118 | 54 / 44 | 103,152 |
| casa | 1,060,770 | 302,992,904 | `07274cf7` | 545,106,096 | 176 | 54 / 44 | 103,153 |
| casa | 1,060,772 | 302,992,912 | `07274d31` | 545,106,154 | 234 | 42 / 32 | 15,690 |
| casa | 1,060,774 | 302,992,920 | `07274d5f` | 545,106,200 | 280 | 69 / 59 | 15,691 |
| casa | 1,060,776 | 302,992,928 | `07274da8` | 545,106,273 | 353 | 44 / 34 | 15,692 |
| casa | 1,060,778 | 302,992,936 | `07274dd8` | 545,106,321 | 401 | 71 / 61 | 15,692 |
| casa | 1,060,780 | 302,992,944 | `07274e23` | 545,106,396 | 476 | 71 / 61 | 15,692 |
| libro | 1,157,974 | 303,381,720 | `0750fe68` | 547,838,497 | 33 | 72 / 62 | 50,662 |
| libro | 1,157,976 | 303,381,728 | `0750feb4` | 547,838,573 | 109 | 73 / 63 | 50,662 |
| libro | 1,157,978 | 303,381,736 | `0750ff01` | 547,838,650 | 186 | 73 / 63 | 50,662 |
| libro | 1,157,980 | 303,381,744 | `0750ff4e` | 547,838,727 | 263 | 69 / 59 | 50,662 |
| libro | 1,157,982 | 303,381,752 | `0750ff97` | 547,838,800 | 336 | 76 / 66 | 50,662 |
| libro | 1,157,984 | 303,381,760 | `0750ffe7` | 547,838,880 | 416 | 68 / 58 | 50,662 |
| libro | 1,157,986 | 303,381,768 | `0751002f` | 547,838,952 | 488 | 42 / 32 | 50,662 |
| zampillare | 1,296,990 | 303,937,784 | `078c2672` | 551,715,371 | 43 | 45 / 35 | 101,986 |
| zampillare | 1,296,992 | 303,937,792 | `078c26a3` | 551,715,420 | 92 | 69 / 59 | 101,983 |
| zampillare | 1,296,994 | 303,937,800 | `078c26ec` | 551,715,493 | 165 | 44 / 34 | 101,987 |
| zampillare | 1,296,996 | 303,937,808 | `078c271c` | 551,715,541 | 213 | 68 / 58 | 101,983 |
| zampillare | 1,296,998 | 303,937,816 | `078c2764` | 551,715,613 | 285 | 41 / 31 | 101,988 |
| zampillare | 1,297,000 | 303,937,824 | `078c2791` | 551,715,658 | 330 | 43 / 33 | 101,989 |
| zampillare | 1,297,002 | 303,937,832 | `078c27c0` | 551,715,705 | 377 | 47 / 37 | 101,990 |
| zampillare | 1,297,004 | 303,937,840 | `078c27f3` | 551,715,756 | 428 | 45 / 35 | 101,991 |
| zampillare | 1,297,006 | 303,937,848 | `078c2824` | 551,715,805 | 477 | 44 / 34 | 101,992 |

The recorded read-3 starts are `545105920` (casa), `547838464` (libro), and
`551715328` (zampillare). Each of the 23 direct candidates is classified by
the established parser as a supplemental frame with a 10-byte
reference-bearing header. The table gives its resolved reference separately;
it does not assert that every candidate is the requested record.

There are also 6, 7, and 9 zero-word boundaries, respectively, whose rounded
positions coincide with the same read starts. They are structural boundaries,
not frames, and are excluded from the direct-match counts. No candidate's
resolved primary target itself aligns to the paired read-3 start; such
reference-resolved coincidences are zero for all three pairs.

### Positive and negative controls

The existing read-4/read-5 pairs recover the known primary-frame anchors:

| Query | Read 4 table window | Read 5 content window | Direct aligned-start match | Known article ordinals in sector/window |
|---|---:|---:|---:|---|
| casa | 298,812,416 / 524,288 | 431,893,504 / 32,768 | 15,690 | 15,690 and 15,691 |
| libro | 298,952,192 / 524,288 | 447,436,800 / 32,768 | 50,662 | 50,662–50,664 |
| zampillare | 299,157,504 / 524,288 | 470,246,912 / 32,768 | 101,992 | 101,992 |

The known adjacent libro and casa frames remain inside their corresponding
32 KiB windows even though only the first frame shares the window's aligned
start.

Cross-testing each read-2 candidate set against all three read-3 starts gave:

| Candidate set \ read-3 offset | casa `545105920` | libro `547838464` | zampillare `551715328` |
|---|---:|---:|---:|
| casa | 7 | 0 | 0 |
| libro | 0 | 7 | 0 |
| zampillare | 0 | 0 | 9 |

This specificity supports a real paired table/content-window relationship;
it does not resolve candidate multiplicity or intent.

### Supplemental-target relationships

The candidate frames are physically in read 3; their referenced primary
records are separate. The references to known primary records resolve as:

- casa: candidates `1,060,772`, `1,060,774`, and `1,060,776–1,060,780`
  reference `15,690`, `15,691`, and `15,692`. Those primary frames are inside
  the saved casa read-5 window. The other two targets, `103,152–103,153`, are
  outside it.
- libro: all seven candidates reference primary frame `50,662`, inside its
  saved read-5 window.
- zampillare: eight candidates reference `101,983` and `101,986–101,991`,
  outside the saved read-5 window; candidate `1,297,006` references primary
  frame `101,992`, which is inside it.

The existing Step 20 relationship export has a slot-7 reference and zero
positive lexical postings for 20 of the 23 direct candidates; three candidates
have no corresponding row in that saved comparison. These records remain supplemental-frame candidates, not verified article
content or search keys; any navigation role is provisional. The direct
read-pair relationship is therefore stronger than any semantic classification
of the individual candidates.

## Part B — bounded Ghidra recovery

### Scope and boundaries

The final Ghidra run verified image base `00400000`, ordinary `.text`
`00401000..00495FFF`, and the analysis-copy SHA-256. It decoded bounded
regions around `00446A49`, `00446C60`, `00446C90`, and `00447490`; it did not
run auto-analysis. The relevant recovered candidate ranges are:

| Candidate | Entry bytes / boundary evidence | Bounded body | Result |
|---|---|---|---|
| `004469F6` | `56 57 53` (`PUSH ESI; PUSH EDI; PUSH EBX`) | `[[004469F6,00446A87] [00446B1B,00446B59]]` | Transient function containing `00446A49`; ends in `RET` paths at `00446B51` and `00446B59`. No caller recovered. |
| `00446C60` | `56 8B 74 24 08` (`PUSH ESI; MOV ESI,[ESP+8]`), then saves `EDI` and loads the second stack argument | `[[00446C60,00446C73] [00446C75,00446D46]]` | Bounded sector/subrange accessor candidate containing `00446C90`; returns at `00446D40` and `00446D46`. No direct caller recovered. |

The disassembler verifies the `00446C60` body through the two return paths,
but the one-byte gap at `00446C74` and untraversed indirect branch remain
uncertain. Neither requested target (`00446A49` or `00446C90`) is itself a
function entry. `00446C60` is a prologue-supported candidate entry, but has no
verified incoming caller. Candidate entries were created only in the
transient read-only analysis; the project changes were discarded.

At `00446A49`, `SHL EAX,9` (`C1 E0 09`) stores a 512-unit-scaled value in
`[ESI+0x48]` (`89 46 48`). The same containing candidate initializes fields
at `[ESI+0x40]`, `[ESI+0x50]`, `[ESI+0x4C]`, `[ESI+0x08]`, `[ESI]`,
`[ESI+0x0C]`, and `[ESI+0x04]`. The surrounding code tests a byte and uses a
computed switch jump. These are object-relative observations, not a verified
DAT cache structure.

### Exact sector arithmetic and return behavior

Raw instructions at `00446CD7..00446CE7`:

```text
00446cd7  8b c7             MOV EAX,EDI
00446cd9  99                CDQ
00446cda  81 e2 ff 01 00 00 AND EDX,0x1ff
00446ce0  03 c2             ADD EAX,EDX
00446ce2  c1 f8 09          SAR EAX,9
00446ce5  50                PUSH EAX
00446ce6  56                PUSH ESI
00446ce7  e8 a4 07 00 00    CALL 00447490
```

For signed `EDI`, `CDQ; AND EDX,0x1FF; ADD EAX,EDX; SAR EAX,9` computes
signed floor division by 512: the correction is zero for nonnegative values
and 511 for negative values. It is not `offset & ~0x1FF`, a remainder, or a
direct low-bit mask. The two pushed values are the object pointer and sector
quotient; the target's actual parameter convention is not known.

On the no-error path, `00446CF6..00446D00` computes
`[ESI+0x20] - [ESI+0x48] + EDI` and stores it in `[ESI+0x08]`. A cached-range
test uses `[ESI+0x48]`, `[ESI]`, `[ESI+0x20]`, and `EDI`; other range checks
use `[ESI+0x50]` and `[ESI+0x54]`. Exact field types, ownership, allocation,
replacement, invalidation, and release are unknown.

The candidate body returns zero at `00446D40` (`XOR EAX,EAX; RET`) and
`0xFFFFFFFF` at `00446D46` (`OR EAX,0xFFFFFFFF; RET`) on distinct status
paths. Ghidra inferred
`uint FUN_00446C60(uint *param_1,uint param_2)`, but the name and signature
are decompiler reconstructions, not symbols.

Relevant full pseudocode from the bounded candidate:

```c
undefined4 FUN_00446c60(uint *param_1, uint param_2)
{
    if ((int)param_2 < 0) {
        /* Ghidra could not recover the indirect jumptable. */
        return (*_DAT_00d8503c)();
    }
    if (param_1[10] == 0xffff80f6)
        param_1[10] = 0;
    if (param_1[10] == 0) {
        param_2 += param_1[0x14];
        if ((int)param_1[0x15] < (int)param_2 && param_1[0xf] == 0)
            param_1[10] = 0xffff80f6;
        if (param_1[10] == 0) {
            if (param_1[0xf] != 0 && *param_1 < param_1[2])
                *param_1 = param_1[2];
            if ((int)param_2 < (int)param_1[0x12] ||
                (int)((*param_1 - param_1[8]) + param_1[0x12]) <= (int)param_2)
                func_0x00447490(param_1,
                    (int)(param_2 + ((int)param_2 >> 0x1f & 0x1ffU)) >> 9);
            if (param_1[10] == 0)
                param_1[2] = (param_1[8] - param_1[0x12]) + param_2;
            else if (param_1[10] == 0xffff80f6 &&
                     param_2 == param_1[0x15])
                param_1[10] = 0;
        }
    }
    if (param_1[10] == 0)
        return 0xffffffff;
    if (param_1[9] == 0)
        func_0x0043b950(0x4c0f90, param_1[10], param_2,
                        *(undefined4 *)(param_1[0xb] + 0xc));
    return 0;
}
```

This pseudocode is corroborated by the full raw instruction listing in
`results\step37_ghidra.json`; it is not evidence that the object is DAT-backed.
The thunk at `00447490` is exactly `FF 25 64 F2 D8 00`:
`JMP dword ptr [00D8F264]`. The negative-argument path at `00446C6E` is
`FF 25 3C 50 D8 00`, an indirect jump through `[00D8503C]`. Neither indirect
target was followed.

### Caller evidence and decompiler discrepancy

The transient function candidate at `004469F6` contains `00446A49`; its
bounded body has ordinary file-mode-like byte tests and a computed jump table
at `00446A81` (`FF 24 9D 5C 6B 44 00`). Its decompiler output mentions
`func_0x00446C60`, but the complete disassembly of that recovered function
body has no direct `CALL 00446C60`, and no direct caller reference to
`00446C60` was recovered. Therefore this apparent call is **not** accepted as
a verified caller edge; the pseudo may reflect unresolved computed flow or
decompiler boundary overreach.

The only verified sector-helper call is `00446CE7 -> 00447490`, raw bytes
`E8 A4 07 00 00`. Its destination is the indirect jump above. The bounded
instruction-boundary scan produced one verified rel32 transfer into the
candidate neighborhood; the remaining 221 raw `E8/E9` byte-pattern hits did
not verify as instruction-boundary transfers. `00470F5E`, the saved DAT
handle, and the 0x80000/0x8000/0x800 read sizes have no established data-flow
edge to this object or routine.

### Buffer-ownership observations

| Observed field / operation | Supported interpretation | Not established |
|---|---|---|
| `[ESI+0x48]`, also written from a value scaled by 512 near `00446A49` | Sector-scaled position/base candidate | File position versus cache base; object identity |
| `[ESI+0x50]`, `[ESI+0x54]` | Offset adjustment and upper comparison operands | Logical file length, cache capacity, or valid byte count |
| `[ESI+0x20]`, `[ESI]`, `[ESI+0x08]` | Range check and returned/stored subrange calculation | Which field is a buffer pointer, which is an index, and who allocated it |
| `[ESI+0x28]` | Status/error sentinel tested and changed by the routine | Error enum, invalidation semantics, or DAT relation |
| `00446CE7` call | Requests work using `ESI` and a sector quotient | Whether helper refills, maps, reads, or dispatches elsewhere |
| `00470F5E` | Separate generic handle-to-caller-buffer read from Step 35 | No verified caller or shared buffer/data-flow path to this candidate |

Thus buffer/subrange selection is the strongest ordinary component recovered;
cache ownership and generic-I/O/DAT integration remain unresolved.

## Verified, disproved, and unresolved

**Newly verified:** the three read pairs have 7, 7, and 9 exact supplemental
frame matches; all cross-article controls are zero; read-4/read-5 anchors
validate the table/frame parser. Ghidra recovered bounded ordinary code
containing both candidate regions, including the signed sector quotient,
range tests, pointer/subrange calculation, return paths, and an indirect
sector helper.

**Disproved or rejected:** none of the paired matches is unique; zero-word
boundaries are not frames; supplemental target alignment does not create
additional read-3 matches. The two `AND 0x1FF` interpretations as direct
offset masks are rejected. The apparent `004469F6 -> 00446C60` decompiler
call is contradicted by that function's bounded instruction listing and is
not treated as a direct caller.

**Unresolved:** which candidate record in each read-2 sector the application
requested; the meanings and ownership/lifecycle of the `ESI` fields; verified
direct callers of `00446C60`; the two indirect dispatch destinations; and any
relationship to `00470F5E`, DAT frame selection, article decoding, or zlib.

## Highest-information next experiment

Perform one bounded, instruction-boundary-verified direct-caller search for
the recovered `00446C60` entry and `00470F5E`, starting only from ordinary
function entries already supported by prologues and direct control flow. Trace
at most one caller level to determine who supplies the `ESI` object and
position; require a concrete handle or DAT-buffer data-flow edge before
attributing the routine to these captures. Stop if that route depends on
either indirect dispatch above or enters inaccessible code.

## Integrity and regression results

Final SHA-256 values:

| File | SHA-256 |
|---|---|
| `ZING2008.DAT` | `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962` |
| `zan.exe` | `2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d` |
| `zan-analysis.exe` | `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7` |

The six existing structural regression tests and four new focused arithmetic
tests passed (10 total). The log is `results\step37_regression.log`.
