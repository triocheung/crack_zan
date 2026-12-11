# Step 28 — Where the DAT read stack maps in zan.exe

Both Procmon offsets are module-relative virtual addresses (RVAs). The first has no corresponding disk bytes. The second has disk bytes in the packed image, but their relationship to the executing application code is unverified. Neither supplies an ordinary application function body that can be followed into article processing.

## Verified address mapping

The saved module records for PID 20440 in all three PML files give the same executable path, load base 0x00400000 and image size 0x03B86000. The PE32 preferred base and SizeOfImage match. All fifteen native read stacks match the address sequence in the symbolized zampillare1 CSV. Subtracting the independently recorded load base from each CSV Address reproduces its Location suffix exactly. The observed base is what licenses this subtraction even when an executable can be rebased.

| Runtime VA | RVA | Section RVA interval, end exclusive | Displacement | File offset |
|---|---|---|---|---|
| 0x00470FEF | 0x00070FEF | UPX0 [0x1000, 0x3672000) | 0x6FFEF | None |
| 0x03B70074 | 0x03770074 | UPX1 [0x3672000, 0x3B84000) | 0xFE074 | 0xFE474 |

For a location inside VirtualSize, subtract the section VirtualAddress to obtain its displacement. A displacement below SizeOfRawData maps to PointerToRawData plus displacement, subject to file bounds. UPX0 has zero raw size despite its 0x400 raw pointer. UPX1 starts at file byte 0x400 and its raw size is 0x512000. Both sections permit execution. Their content flags describe uninitialized and initialized data respectively. Execute permission alone establishes no instruction boundary. [Microsoft PE format, section table and flags](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#section-table-section-headers)

At 0xFE474 the sixteen disk bytes begin **85 2b 38 7e 2e 0a 5b e4 ca 40 21 60 a2 47 03 30**. As a narrow test of a possible caller cross-reference, the preceding fifteen bytes contain none of the x86 CALL opcodes E8, FF or 9A. Thus the disk window supplies no ordinary CALL ending at that address under a return-address interpretation. Procmon does not certify that interpretation. This check cannot establish what bytes executed. The PE entry RVA is 0x3B83D60, elsewhere in UPX1. Treating arbitrary bytes in that section as instructions would provide no independent attribution to the lookup. [Mapping evidence](results/step28_address_mapping.json) · [Packaged image evidence](STEP23_TRACK_B_PE.md)

## Function and component classification

Observed stack order, deepest visible application frame first. Arrows show stack adjacency during ReadFile. Direct call edges and function starts within zan.exe remain unresolved.

```text
zan.exe + 0x3770074
  └─ zan.exe + 0x70fef
       └─ KERNELBASE!ReadFile + 0xec
            └─ ntdll!NtReadFile + 0xc
```

| Component | Evidence and classification |
|---|---|
| File reading | ReadFile and NtReadFile are symbolized OS frames. The nearer zan.exe frame is a candidate read wrapper. Its occurrence on index and article reads supports a shared I/O role. Buffer ownership, wrapper boundaries and CRT involvement remain unknown. |
| Outer application caller | The deeper frame recurs at the same address. The disk mapping yields no verified inbound or outbound application cross-reference. Its higher-level purpose is unknown. |
| Resource management and text conversion | No attributable open, close, allocation, release or character conversion routine on this branch. The earlier PE resources identify assets. Conversion imports observed in the separate remover supply no call edge here. |
| Compression and parsing | The partial inflate credit has no verified function or input cross-reference from these frames. A codec, parser, and documented content-processing technology remain unidentified. |
| Rendering | The zampillare annotation-to-rendering comparison establishes downstream behavior. Neither the read stack nor the available bytes identify the routine that implements it. |

Ghidra 12.2 PUBLIC is present at C:/ghidra/ghidra_12.2_PUBLIC. The distribution metadata, GUI launcher and support/analyzeHeadless.bat are present. No launch or installation was needed. The blocker is the absence of an attributable ordinary function body at the two targets. Static analysis stopped there without unpacking, process access, additional captures or codec trials. [Official Ghidra project](https://github.com/NationalSecurityAgency/ghidra)

## Next decisive experiment

Obtain one publisher-authorized first-stage test vector for **zampillare**, specifying the exact consumed input ranges (including any auxiliary tables), the operation or documented representation, and the immediate output bytes. Anchor it to ordinal 101,992, frame [470247094, 470247634), with 534 payload bytes after the six-byte header. The payload SHA-256 is 72e70b625aa3bc34339bad4f7c2b0d71664d2acf5d690dd6b092b2d5bc7151d6. This vector is the missing prerequisite.

1. Use only the stated DAT inputs and documented operation in standalone Python. Require exact equality with the supplied first-stage bytes. If those bytes are intermediate records, retain them and verify the documented conversion to the saved annotation separately.
2. Require the aligned annotation from byte 34 to produce the saved 1,216-byte rendering exactly under the existing command filter.
3. Freeze the conversion before testing **libro**. Apply it to the indexed 50,662–50,664 frame group and any dependencies prescribed by the same rules. Require exact agreement with the independent 9,818-byte rendering and lossless raw JSON export. Record the first mismatching stage and offset if comparison fails. A first-stage match alone validates only that stage.

## Reproduction and integrity

Run from the repository root using the existing Step 27 analysis-local procmon-parser dependency. The probe reads saved PML module tables, Step 27 results, bounded PE fields and two original-file hash streams. All five existing regression tests passed. Both original hashes matched the Step 27 checkpoint and are recorded in full in the JSON. [Probe](scripts/step28_address_mapping.py) · [Verified results](results/step28_address_mapping.json)

```powershell
python -B zing2008_analysis/scripts/step28_address_mapping.py
python -B -m unittest discover -s zing2008_analysis/tests -v
```

## Step 28B — Ghidra static analysis

Ghidra 12.2 headless auto-analysis succeeded on the original PE with the dictionary closed. The post-analysis script queried the containing instruction, containing function and references to each exact address.

| VA | Block | Initialized | Instruction | Function | Incoming references |
|---|---|---|---|---|---:|
| 00470FEF | UPX0 | No | None | None | 0 |
| 03B70074 | UPX1 | Yes | None | None | 0 |
| 03F83D60 (PE entry control) | UPX1 | Yes | PUSHAD | entry | 2 |

The control confirms that the analyzer recognized code elsewhere in the same initialized block. Neither stack location yields a static function tree. These results describe the on-disk Ghidra listing. The saved runtime stack still supports the shared I/O classification. No article technology was identified. The zampillare test vector and libro holdout experiment above remain open. Both original hashes matched and all five regressions passed.

To reproduce, run analyzeHeadless.bat with a new temporary project location and project name, followed by -import pointing to zan.exe, -scriptPath pointing to the scripts directory, and -postScript Step28Frames.java. [Ghidra output](results/step28b_ghidra.log) · [Post-analysis script](scripts/Step28Frames.java)
