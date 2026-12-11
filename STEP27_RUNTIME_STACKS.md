# Step 27 — Article read stacks

Completed on three supplied native captures and sixteen stack CSV exports. Procmon and zan.exe were already running at the initial check. No fresh application startup was needed to observe article reads. The old search windows have no saved stacks and are historical controls only.

## Observed reads and stack attribution

The offline PML reader found five successful ReadFile events on the exact DAT path per capture. All fifteen events belonged to `zan.exe` PID 20440 and TID 13116. The reads followed the same order of section slots in all three captures, 7 → 10 → 1 → 10 → 1. The last call in each capture was a 32 KiB read containing the complete reference frame or contiguous frame group.

| Capture | Zero-based PML event index | Read start | Length | Entire frames covered |
|---|---:|---:|---:|---|
| zampillare | 10982 | 470,246,912 | 32,768 | 101,992 |
| libro | 1044 | 447,436,800 | 32,768 | 50,662–50,664 |
| casa | 1707 | 431,893,504 | 32,768 | 15,690–15,691 |

All fifteen DAT reads have identical ordered 19-address stacks. Every supplied stack CSV matches that address sequence, including `libro1.CSV`, where user-mode module names were unresolved. Since the CSVs lack an event identifier, their names cannot establish a one-to-one mapping. The calls from deepest visible application frame through the operating-system boundary are `zan.exe+0x3770074` → `zan.exe+0x70fef` → `KERNELBASE!ReadFile+0xec` → `ntdll!NtReadFile+0xc` in the symbolized export. Procmon records stack addresses at observation time, so these are attribution offsets without independent function names or return semantics. The two app frames appear for both indexes and article reads. No separate module appears on these read stacks. `step27_existing.pml` has the same SHA-256 as `step27_zampillare.PML` and does not constitute another capture.

The evidence establishes a common in-process read path. It provides no identifiable content transformation, no proof that an entire 32 KiB returned window is consumed, and no basis for attributing a particular frame to nomenclature rendering from the read alone. A fresh startup trace is unnecessary for this read-path question. More file I/O stacks with the same signature would add little. The meaningful next evidence is a documented stage contract, symbolized diagnostic build or authorised paired input and first-stage output for zampillare with libro held out. No active debugging or executable analysis was performed.

The native captures were parsed read-only using the public `procmon-parser` 0.4.0 library in the analysis-local `.step27_deps` directory. Both original SHA-256 values matched. [Offline parser source](https://github.com/eronnen/procmon-parser) · [Step 27 script](scripts/step27_pml_findings.py) · [Machine-readable results](results/step27_runtime_stacks.json)

```powershell
python -m pip install --target zing2008_analysis/.step27_deps procmon-parser==0.4.0
python -B zing2008_analysis/scripts/step27_pml_findings.py
```

## Exact file ranges

Offsets are absolute decimal bytes and intervals are half-open. A read whose start is before a frame can still contain the whole frame.

| Article | Frame | Start | End exclusive | Length |
|---|---:|---:|---:|---:|
| zampillare | 101,992 | 470,247,094 | 470,247,634 | 540 |
| libro | 50,662 | 447,437,121 | 447,440,360 | 3,239 |
| libro | 50,663 | 447,440,360 | 447,441,906 | 1,546 |
| libro | 50,664 | 447,441,906 | 447,442,370 | 464 |
| casa | 15,690 | 431,893,828 | 431,897,493 | 3,665 |
| casa | 15,691 | 431,897,493 | 431,899,483 | 1,990 |

[Verified frame inputs](results/step26_decoder_feasibility.json)

## Capture protocol

Use the currently working installation. Check the current Procmon capture state before clearing, stopping or starting anything. Preserve any existing relevant trace first. Use the already working Procmon version on Windows 10.

1. Retain File System and Process/Thread event classes. Keep **Filter → Drop Filtered Events** off. Avoid capture-time filters that drop other PIDs or Image Load events. Add Time of Day, Sequence and Thread ID columns where available, alongside Process Name, PID, Operation, Path, Result and Detail.
2. Start a clean capture only once any current trace is preserved or confirmed unneeded. Capture ten seconds of idle, then use normal `Ricerca semplice` searches for zampillare, libro and casa, one at a time. Note timestamps for submission and visible article display, including when these happen together. Keep gaps between actions. Record unsuccessful or unexpected UI outcomes.
3. Stop capture and save **All events** in **Native Process Monitor Format (PML)**. The PML preserves stack data. Export a companion CSV for the exact DAT path with the same PID and operation columns preserved for other processes too. A second CSV filtered to relevant Image Load events is useful if one occurs. Preserve each CSV from the same capture.
4. For matched ReadFile events, open Event Properties → Stack. Preserve the user-mode frames and module offsets even when symbols are unavailable, and include the sequence or timestamp, PID and TID from the event. Save screenshots for a qualifying event for each article and any distinct auxiliary stack. Symbol resolution can be performed later from the PML. The CSV supports range correlation but does not preserve the stack.

[Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) · [Native capture and save instructions](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/troubleshoot-apps-start-failure-use-process-monitor)

## Analysis and decision rules

Use the CSV tool to identify candidate events, then join them to native PML stack rows by sequence where available and verify timestamp, PID, TID, path, offset and length. Compare each article with idle, and compare recurring user-mode module offsets across the three lookups. Separate failed or paging operations and broad reads covering multiple frames. Retain same-thread evidence without treating a shared thread as a shared processing routine.

```powershell
python -B zing2008_analysis/scripts/analyse_article_reads.py captured.csv --pid 20440 --dat-path 'E:\Users\jkerchek\Desktop\zing2008\ZING2008.DAT' --phases phases.json
```

Use the exact DAT path and PID from the capture. The optional phase JSON is an array of objects with `phase`, `start`, and `end`, interpreted using same-day local clock values. The analyser also retains operation counts and marks other PIDs separately. A shared stack through ReadFile establishes a read path. A decoder claim would require documented component semantics and a verifiable link to the bytes it emits. A matching application frame with no symbol is an attribution lead only.

If the warm trace shows successful rendering but no matching read, first confirm capture health with other app events or DAT controls. Then a separately authorised normal startup is needed to test whether loading from a fresh process exposes the read path. This does not clear the OS cache or prove that resident mappings are unused. A fresh trace that still only yields generic read calls establishes the limit of this diagnostic. Additional stack-capable file I/O tracing can improve attribution, while verifying the transformation needs a supported diagnostic or a paired first-stage sample. No current instance restart is part of this protocol.
