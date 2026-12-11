# Step 26 — cdBook architecture and decoder feasibility

The installed files and saved runtime evidence expose **no identified decoder-facing interface**. The six article frames now have independently checked payload offsets and SHA-256 values. This pins down candidate inputs for a future diagnostic or comparative test. The transformation between stored payloads and annotated markup remains unidentified.

## A. Application components

| Evidence | zan.exe | Rimuovi.exe |
|---|---|---|
| Outer executable | x86 PE32, linker header 6.0, UPX0 and UPX1 sections plus .rsrc | x86 PE32 with ordinary .text, .rdata, .data and .rsrc sections |
| Toolchain indicators | DOS-stub Rich literal at byte 216, no populated PE debug directory | Rich literal at byte 208, no populated PE debug directory |
| Visible interface | Ten imported Windows libraries, no export or delay-import directory | Twelve imported Windows libraries, no export or delay-import directory |
| Managed runtime | No PE CLR directory | No PE CLR directory |
| Text and UI | GDI32 and USER32 dependencies, version and UI resources | Ordinary imports include Windows code-page conversion, TextOutA, ExtTextOutA, clipboard and WinINet |
| Named codec evidence | Partial inflate and Mark Adler literals reported in Step 23. Targeted exact version banner and common inflate API literals absent. | Full zlib 1.1.3 inflate credit at byte 458,269 |

The Rich marker and linker header are toolchain clues. They do not identify the compiler used for the article engine. The visible resource directory identifies UI assets such as icons, bitmap resources and version information. The outer import table identifies available Windows libraries. It does not identify the program's article-level call graph. Both files carry the cdBook release version `213jZ - 2007-05-04`. The ordinary character and drawing imports listed for `Rimuovi.exe` were verified in that executable only. A companion executable's zlib credit does not attribute an inflate stage to `zan.exe`. [Microsoft PE layout](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [Earlier PE inventory](STEP23_TRACK_B_PE.md)

Reprocessing the saved live-process baseline and the three saved article-related snapshots yielded the same 58 module basenames. The executable was the only non-Windows path in each. Neither a separate cdBook decoder nor a recognizable external XML, HTML or RTF engine was identified in those snapshots. Windows drawing libraries and the custom brace-command stream are consistent with native application-managed presentation. The snapshots cannot exclude a transient module or code linked into the executable, and they do not identify the final draw calls. The live PID was checked separately without debugger attachment.

## B. Article representations

The new probe reads each requested boundary pair from slot 10, checks the resulting frame offset, the big-endian total-length field and the signed marker, and fingerprints precisely the frame and payload bytes. The six sample headers are six bytes long. The signed marker is preserved as a value without assigning it a general semantic label.

| Article | Ordinal | Absolute frame offset | Frame bytes | Marker | Stored payload bytes |
|---|---:|---:|---:|---:|---:|
| zampillare | 101,992 | 470,247,094 | 540 | 18 | 534 |
| libro | 50,662 | 447,437,121 | 3,239 | 26 | 3,233 |
| libro | 50,663 | 447,440,360 | 1,546 | 44 | 1,540 |
| libro | 50,664 | 447,441,906 | 464 | 18 | 458 |
| casa | 15,690 | 431,893,828 | 3,665 | 25 | 3,659 |
| casa | 15,691 | 431,897,493 | 1,990 | 43 | 1,984 |

| Article | Annotation and rendering | Dependencies and limits |
|---|---|---|
| zampillare | 1,540 annotated bytes, with comparison beginning at byte 34. The observed command removal reproduces the 1,216-byte rendering exactly. | Linked ordinal 101,992 and supplemental evidence. The complete rendering sample has no bitmap command. |
| libro | 9,818 rendered bytes from two matching buffers. No complete annotated sample. | 50,663 has nomenclature evidence. One rendered bitmap address resolves in slot 9. Required first-stage inputs and frame cardinality remain unknown. |
| casa | The 211-byte annotated etymology yields its 198-byte rendered counterpart. Definition and grammar fragments are 127 and 17 bytes respectively. | 15,691 has nomenclature evidence. The partial capture does not establish whether other resources are used. |

The evidence establishes multiple representations downstream of the stored frame. Direct decompression into the annotation remains possible in principle, but there is no verified stream or input range for a codec. An intermediate binary or tokenized record could explain how annotations and references are produced, but no repeatable token-to-text or record-field mapping has been found. Shared tables are possible, but known bitmap and nomenclature references establish downstream capabilities, and no shared linguistic table has been shown to participate in the missing step. Prior direct codec trials remain negative in their tested configurations. The correct classification of the stored representation remains unidentified. [Evidence on dependencies](STEP22_CONTENT_DEPENDENCIES.md) · [Updated architecture](STEP25_ARTICLE_PIPELINE.md)

## C. Diagnostic feasibility

| Interface | Useful observation | Limitation and decision |
|---|---|---|
| Process Monitor | Normal file operations, offsets, process and available stacks. Already installed on the host. | Can distinguish frame-local I/O and another bank read, but does not show bytes returned by a decoder. A warm-cache miss is inconclusive. Use only the targeted procedure below if a module or read-path question warrants it. [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) |
| Process Explorer | DLL and mapped-file view, and handles for the selected PID | A point-in-time inventory. The four saved lists already match. Installation solely to repeat them has low value. [Microsoft Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) |
| PE tools | Inspect sections, imports, exports, resources and documented data directories in original binaries | The scripts covered those surfaces. No decoder-facing export appeared. Ordinary module evidence could reopen this branch. [Microsoft PE documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) |
| Ghidra | Static inspection of an independently obtained ordinary module, its known imports and documented interfaces | Inspecting the same visible loader surface would add little. No unpacking or access-control work was attempted. Consider installation from the official release only when there is an ordinary component to inspect. [NSA Ghidra project](https://github.com/NationalSecurityAgency/ghidra) |
| WinDbg | Noninvasive inventory with appropriate permissions and symbols | Microsoft documents that noninvasive mode cannot monitor execution. A breakpoint or live call trace would need a separately authorised diagnostic build or interface. No attachment was performed. [Microsoft noninvasive debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/noninvasive-debugging--user-mode-) |
| Windows Performance Recorder and Analyzer | File I/O and stack evidence if Procmon is missing a relevant event class | The installed recorder offers a separate evidence path, but observing I/O cannot identify produced article data. Consider only if exact-frame trace attribution fails. [Microsoft Windows Performance Toolkit](https://learn.microsoft.com/en-us/windows-hardware/test/wpt) |
| Application APIs and publisher resources | A supported first-stage sample, documented converter or diagnostic contract could directly define input and output | The public search found consultation and installation resources. The local NOMOUSE.TXT documents UI commands including separate result and text panes, navigation and hyperlinks. No reviewed document establishes a machine-readable legacy decoder interface. [Zanichelli consultation guidance](https://assistenza.zanichelli.it/support/solutions/articles/4000176446-come-faccio-a-consultare-i-dizionari-digitali-zanichelli-) |

The current executable-inspection branch stops at the as-stored interfaces. A tool that only reaches the internal transform by circumventing protection is outside scope. The absence of a callable interface does not establish protection of the DAT payload. No tools were installed and no external enquiry was sent.

## D. Cross-edition experiment

The minimum independent dataset is one authorised, intact, normally usable DAT from a known product and edition. Record its version and SHA-256. Its original executable is optional for structural comparison, but useful for version attribution and static entry-point checks. To test article representation rather than container similarity, also obtain one normally viewable overlapping lemma and one independent held-out article with legitimately available reference text or markup. Keep product provenance and avoid relabeling candidate offsets with baseline ordinals.

Run `compare_cdbook.py` as documented in Step 25. It gates on the baseline directory profile and checks frame boundaries and index envelopes. Its role labels, candidate slot numbers and recurrence probe are profile-specific. A rejection is evidence of a mismatch with that profile. A structural match alone supplies no decode result. The comparison uses local inputs, and no alternate authorised copy was found in this workspace. [Comparison command and self-control](STEP25_FUNCTIONAL_CLASSIFICATION.md)

If the candidate profile traverses, locate the overlapping article using a verified candidate-specific posting or a normal read trace. Fingerprint its exact frame, compare stored ranges to the baseline article pair, and reserve the second reference before testing a rule. Matching envelopes with differing payload organization would separate a common container from a common article representation. A proposed token or intermediate-field interpretation should predict the same field expansion or value across both titles and on the reserved entry. Same-edition duplicates can confirm provenance, but add little evidence about format generality.

## E. Ranked decisions

| Rank | Path and evidence | Constraint | Information gain and exact next experiment |
|---|---|---|---|
| 1 | Authorised paired stage sample. zampillare has exact downstream bytes and a fixed candidate payload. | Requires an externally supplied diagnostic sample, format contract or supported converter. Public sources yielded none. | High. Submit or provide the ordinal and payload digest from the JSON after authorisation, obtain exact first-stage bytes and any declared resource inputs, then compare the aligned annotation and use libro as the holdout. Existing draft remains unsent. |
| 2 | Independent same-era DAT comparison. Ragazzini 2008 shares documented UI support and is a plausible control. | Requires a legitimate local copy and a viewable reference. UI lineage does not establish binary compatibility. | Medium to high. Run the structural gates first, then use one overlapping article and a separate holdout to test a shared payload interpretation. The utility is ready. |
| 3 | Normal-operation file and stack trace. Prior logs and cached bytes establish content ranges. | The existing captures lack per-action stacks and timing. Caches and stripped symbols may leave only generic Windows I/O frames. | Medium for component attribution, low for decoding. Capture one short lookup and compare successful exact-frame overlaps and stacks to an idle baseline and a second article. Procmon is already present. |
| 4 | Static analysis of an independently identified ordinary module. The public PE contract permits read-only metadata inspection. | Existing PE and runtime snapshots reveal no such module. | Low on the same files. Proceed only if a trace or legitimate comparison identifies a concrete module. Check the exposed symbols and documented data contract first. |
| 5 | UI copy or rendering output. Useful for text validation. | Only downstream data is currently observable, and adequate references already exist. | Low for the missing transform. Use new output only to furnish a cross-edition holdout or to test a documented format claim. |

### Targeted optional manual trace

Keep the existing instance running. If you choose to collect the component-attribution trace, start Procmon with the Step 25 settings and keep the PML. Capture ten seconds of idle first. Open `Ricerca semplice` using Alt+S, enter **zampillare** and press Enter. If the results pane separates selection from display, note when you submit and when you select the result. Otherwise record one combined interval. Repeat with **libro**, then stop capture. Retain successful and failed events for the exact DAT and any Image Load events during those times. For successful ReadFile calls whose ranges overlap 470,247,094–470,247,634 or 447,437,121–447,442,370, open Event Properties → Stack and record the first attributable application or decoder module and symbol if shown. Also record any repeated supporting DAT ranges absent from idle. Keep unrelated trace content local. A warm run with no reads is inconclusive. A named relevant component or reproducible read from a verified auxiliary bank would justify follow-up. This trace is optional for the current decoder decision.

## Reproduction

```powershell
python -B zing2008_analysis/scripts/step26_decoder_feasibility.py
python -B -m unittest discover -s zing2008_analysis/tests -v
```

Both original SHA-256 values matched and all five regression tests passed. The running dictionary remained at PID 20440. [Machine-readable report](results/step26_decoder_feasibility.json) · [Read-only probe](scripts/step26_decoder_feasibility.py)
