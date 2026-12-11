# Step 43 article transform targets

The inspected paths do not identify the routine that expands the 534 bytes at DAT interval [470247100, 470247634) into the captured 1,540-byte Windows-1252 annotation. The clearest markup-table lead is a static pointer to the command name `lt`. The clearest buffer writer is the streaming inflate wrapper. No verified call or buffer handoff connects them.

## Static table evidence

| VA | Observed bytes or reference | Interpretation |
|---|---|---|
| 0x004C0888 | First DWORD points to 0x004A1BA4, the NUL-terminated string `lt` | Candidate markup command descriptor in .data. Neighboring entries 0x18 bytes away point to `dlh` and `h`. The pointer at descriptor +0x0C leads to 0x004622B0, whose first instruction is RET. That entry supplies no expansion code. |
| 0x004A1B9C, 0x004A1BA0 | NUL-terminated `#wi`, `#z` adjacent to `lt` | Command vocabulary. No literal pointer to either start in ordinary .text, .rdata or .data. |
| 0x004A1A0C | `{lh|` pushed at 0x00404634 | Related markup-processing path. Its case table at 0x004046C0 and jump table at 0x004046B4 select code branches. |
| 0x00458138 | Indexed jump at 0x00457D90 | Inflate state dispatch. No observed article-token mapping. |

Exact case-sensitive scans of all raw .rdata and .data bytes found zero occurrences of `{lt|`, `RA_`, `RI_`, `B9 5B 56 19` or `19 56 5B B9`. Consequently there are no string-hit VAs for the requested immediate-reference check. The entire raw .text section also lacks the little-endian DWORD 0x19565BB9, ruling out literal imm32 PUSH/MOV/CMP operands with that value there. Computed offsets and indexed references remain possible.

## Targeted call chains

| Targets | Verified role and limit |
|---|---|
| 0x00470F5E, 0x0053B690 | Low-level read path, with CALL EAX at 0x00470FED and read-result test at 0x00470FEF. The thunk at 0x0053B690 jumps through [0x00B6A764]. The earlier capture associates this path with the 32 KiB read. The inspected instructions do not establish where the 534-byte slice is handed off. |
| 0x0044D0E0, 0x00457D40 | The wrapper refills through [ESI+0x20] at 0x0044D122 and calls inflate at 0x0044D149 with a caller-supplied destination. Its optional dictionary path calls 0x00458170. Incoming wrapper transfers occur at 0x0044DA92, 0x0040D597, 0x00449685 and 0x0047D39D. No argument is bound to this payload or the annotated destination. The payload prefix D1 81 fails the ordinary zlib header method check. |
| 0x0041C2D0, 0x0041C230 | Named-field lookup with fallback. CALL at 0x0041C2DF enters the nested resolver. No verified formatted output. |
| 0x0041A15C, 0x00421EB6 | Stack setup and tail jump at 0x0041A162 share an object-text fallback path. The body calls 0x00422100 at 0x00421F24 and dispatches a positive result at 0x00421F36. |
| 0x00421E90, 0x00421EB0 | Two-argument forwarding call at 0x00421E9A reaches JMP DWORD PTR [0x00D88FF8]. The indirect dispatch leaves the concrete result consumer unresolved. |

## Verification and scope

Python parsed the PE32 section headers at image base 0x00400000. Capstone decoded bounded direct control flow at the requested addresses. The JSON records section offsets and sizes, instruction snippets, direct callee entries, and candidate incoming E8/E9 sites. Raw incoming matches can include embedded data. Indirect jumps and switch cases limit traversal. Prior Step 31 and Steps 33-35 static evidence supplied semantic identifications. Neither executable execution nor Ghidra auto-analysis was used in this pass.

Both read-only SHA-256 computations matched the Step 31 manifest. ZING2008.DAT yielded `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962`. The analysis executable yielded `e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7`. All 38 existing unittest regressions passed in 54.579 seconds.

[Machine-readable evidence and disassembly](results/step43_article_transform_targets.json)
