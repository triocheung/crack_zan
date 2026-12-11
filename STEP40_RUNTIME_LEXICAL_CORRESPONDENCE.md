# Step 40 - Runtime markup and Slot 7 field correspondence

## Final decisions

- **A1 - Verified complete runtime correspondence:** the zampillare `lt|RA_` argument and primary Slot 7 record 518205 agree exactly across all 17 existing validated bytes, and the 24-byte argument and 24-byte payload length agree exactly.
- **B2 - Candidate mask positions:** positions 17-23 of family `5074e6` have candidate bytes `bf 2d 81 80 8c 6f 8a`, supported only by the zampillare plaintext source. They are not promoted to production masks.
- **C2 - Strong field structure, unresolved semantics:** repeated `FE` fields are common and exact repetition occurs in 5,289 primary records, but embedded control meanings and display/navigational roles remain unresolved.

## Phase 1 - exact correspondence

The original zampillare annotated span is 1,540 bytes. Its annotated span SHA-256 is `75ac45cd646962c2b153d427e21e590db18476227b8b6559baba0ee9a6429b06`.

The exact CP1252 `lt` command occupies half-open bytes `[74,106)`. Its `RA_` argument suffix occupies `[81,105)`:

```text
FE 7A 61 6D 70 69 6C 6C 61 AA 72 65
FE 7A 61 6D 70 69 6C 6C 61 AA 72 65
```

Record 518205 has primary article ordinal 101992 and source offset 420460817. It has a 27-byte envelope, a 24-byte payload, supplemental family `5074e6`, and primary prefix `507ce6`.

Existing known bytes:

```text
FE 7A 61 6D 70 69 6C 6C 61 AA 72 65 FE 7A 61 6D 70
```

Unknown bytes:

```text
D6 41 ED E1 26 1D EF
```

All 17 known bytes agree; there are zero contradictions. The target and payload are both 24 bytes. The family-wide scan found no other equally strong record with 24 payload bytes and exact agreement across all 17 known positions.

## Phase 2 - runtime inventory

Existing exports contain zampillare, libro and casa runtime or fragment records. The inventory includes 33 usable `lt`/`lh` command records and the complete or partial arguments present in those artifacts. `RA_` occurs once, on zampillare. No independent `RI_` runtime argument was found.

Repeated memory copies were counted once per source article/export. The zampillare rendering export and annotated span are associated with the same displayed article, and the 2 matching runtime copies are not separate observations.

## Phase 3 - three-byte prefixes

All 16 supplemental-to-primary pairs differ only by `0x08` in the second byte:

```text
5074e6 -> 507ce6
```

This establishes a family relationship, not a plaintext `RA_`/`RI_` identifier. `RA_` has direct runtime evidence, while `RI_` is unverified. Record-class flags, independent family selectors and encoded identifiers remain alternative explanations.

## Phase 4 - repeated lexical fields

The validated-decoded walk of all 139,891 primary records found:

| Measurement | Count |
|---|---:|
| Multiple `FE` boundaries | 56,212 |
| Second `FE` fields with partial coverage | 56,212 |
| Exact first/second field repetition | 5,289 |
| `53 5F FE` prefixes | 3,822 |
| `F4` followed by digits | 15,785 |
| `15` exception | 1 |

The 15/000Fronte record remains exceptional. The zampillare known `AA` is at payload position 10; this does not establish accent, stress or phonetic semantics. `AB`, `BC`, `BD`, `BF`, `DC` and `D8` remain unassigned control observations.

## Phase 5 - mask extension

The existing `5074e6` mask remains unchanged:

```text
8E 72 50 79 2F 22 E2 35 DE AD BA AE 8E 8B B5 BE 5D
```

One-source candidate tail for positions 17-23:

```text
BF 2D 81 80 8C 6F 8A
```

This is level 2 evidence only. It has no independent confirmation and was not used for partitioned validation. A hypothetical full-mask count would improve supplemental coverage by 62 and primary coverage by 3,631 in the tested family, but these changes remain non-definitive and were not promoted.

## Phase 6 - article relevance

The correspondence establishes a stored navigation/lexical record link and independently captured markup. It does not establish a direct shared representation with the 534-byte zampillare article payload. The 534-byte payload, 1,540-byte annotated buffer and 1,216-byte rendered buffer remain different representation stages.

Highest-information next experiment: obtain a publisher-authorized intermediate frame-to-markup trace or a first-stage zampillare sample, hold out libro for independent confirmation, and identify the exact producer and input of the 1,540-byte annotated buffer.
