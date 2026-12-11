# Step 19 container and content architecture

## Complete byte map

The first 20,010 bytes contain a 10-byte preamble and two consecutive tables of 1,000 ten-byte slots. A populated slot contains a big-endian absolute start and exclusive end, plus a big-endian tag equal to 1. All 51 populated descriptors are disjoint and in bounds, including one descriptor with zero length. Exactly 51 ten-byte all-zero gaps account for the remaining 510 bytes outside the header and section intervals. This accounts for every byte in the 625,448,038-byte file. The preamble's individual fields remain unknown.

| First-bank slot | Range | Bytes | Share | Role |
|---:|---|---:|---:|---|
| 1 | `0x19565bb9–0x254065fa` | 199,887,425 | 31.95908% | Indexed content frames |
| 2 | `0x148d2e4d–0x185f46c5` | 64,100,472 | 10.24873% | Dense and sparse lexical indexes |
| 3 | `0x12254e6a–0x148d2e43` | 40,361,945 | 6.45329% | Lexical postings |
| 4 | `0x0ee6c390–0x0ee6c54e` | 446 | 0.00007% | Field names and codes |
| 5 | `0x0ee6b28a–0x0ee6c386` | 4,348 | 0.00070% | 151 padded fields, purpose open |
| 6 | `0x19564a55–0x19565baf` | 4,442 | 0.00071% | 201 sparse records pointing into slot 7 |
| 7 | `0x185f46cf–0x19564a4b` | 16,188,284 | 2.58827% | 728,892 dense records with content-ordinal-compatible trailers |
| 8 | `0x00004e2a–0x0ee6b280` | 249,979,990 | 39.96815% | Aligned 15-bit values; purpose unknown |
| 9 | `0x0ee6c558–0x11cdf47e` | 48,705,318 | 7.78727% | Contains article bitmap-referenced records; remaining layout open |
| 10 | `0x11ce8f80–0x12254e60` | 5,684,960 | 0.90894% | Content boundary table |
| 11 | `0x11ce1276–0x11ce8f76` | 32,000 | 0.00512% | Unknown |
| 12 | `0x11cdf488–0x11cdf488` | 0 | 0% | Empty descriptor |
| 13 | `0x11cdf492–0x11ce126c` | 7,642 | 0.00122% | Unknown |
| 81–86 | Resource tail | 168,992 | 0.02702% | Six TrueType SFNTs |

The second bank contains 18 BMPs (slots 0–307, sparse), two RIFF/WAVEs (401–402), and 12 named cdBook interface INF forms (501–512). Individual byte ranges and percentages are in the machine-readable map. The fonts' table lengths account for their descriptor sizes after 0–3 bytes of internal trailing alignment, before the separate ten-byte gaps. BMP and RIFF length fields match their descriptors. All 18 BMP slot numbers plus 1,000 appear as bitmap references in the forms. This links the directory directly to the interface, independently of file-signature matching. The forms include `DocTrovato.inf`, `RicImmediata.inf`, and `RicTommaseo.inf`.

Slots 5–7 share a little-endian uint16 length, that many bytes, and a zero pad for odd lengths. Slots 6–7 add a big-endian uint32 trailer. All 201 slot 6 trailers land on slot 7 record starts with matching field lengths. Only nine raw field bodies match, so equal length and a verified pointer do not establish literal duplication. All 728,892 slot 7 trailers resolve to nonempty indexed frames when interpreted as ordinals (606,325 nonnegative-marker targets and 122,567 negative-marker targets). The field and reference semantics remain unverified.

Slot 7 trailers point to the main `casa` and `libro` candidates 31 and 26 times, respectively, and to each nomenclature companion three times. Eight point to the `stracciare` candidate and five to `zampillare`. The known slot 2 lexical masks did not produce any matching slot 7 bodies for the four exact spellings. This was a cross-section comparison with a newly identified envelope, without inferring that the same body encoding applies.

[Complete section map](results/step19_sections.json) · [Section report](results/step19_section_map.txt)

## Frame classification

| Structural class | Frames | Payload median | Payload p10–p90 | Signed marker range |
|---|---:|---:|---:|---:|
| Referenced primary | 106,148 | 369 B | 227–640 B | 9–81 |
| Unreferenced nonempty within linked range | 153 | 318 B | 106–2,519 B | 6–53 |
| Nonnegative beyond linked range | 796,200 | 93 B | 81–286 B | 7–126 |
| Reference-bearing supplemental | 266,542 | 35 B | 30–57 B | −106 to −9 |

The distribution excludes the six-byte common frame header and the four-byte target field on supplemental frames. There are also 252,197 zero words. Each nonempty class has the same set of 16 observed six-byte payload prefixes. The shared prefix pattern crosses structural categories and therefore cannot identify article types on its own. Supplemental references reach earlier ordinals at most 106,304, with median fanout 2 and maximum 44. Later nonnegative frames remain a distinct analytical class without a verified common semantic role.

The known *casa* and *libro* main-article candidates receive 26 and 33 supplemental references. Their nomenclature companions receive one each and have bucket J postings. The main candidates and companions all occur in the referenced-primary class, so incoming references distinguish linked records from later nonnegative frames but do not prove independent article status.

[Frame data](results/step19_frames.json) · [Frame report](results/step19_frame_architecture.txt)

## Public technical evidence

- The local Windows version resource identifies I.Co.Ge. Informatica of Trento and gives version `213jZ - 2007-05-04`. Searches for the requested spelling `213j.3` did not establish that it names the same build. A third-party catalog lists a related `zank.exe` for a Zanichelli German dictionary under the cdBook description. That identifies a comparison candidate, with no verified binary correspondence. [Related executable listing](https://www.processchecker.com/file/zank.exe.html)
- The edition-specific accessibility documentation establishes a legitimate interface integration and links back to the 2007 technical interface report. Its scope is application interaction. It supplies no DAT schema or storage codec. [2008 report](https://www.cavazza.it/drupal/it/node/214) · [2007 report](https://www.cavazza.it/drupal/it/node/210)
- StarDict documents separate metadata, index and data files, with optional dictzip random-access compression. This is a historical comparison for the separation of lookup and storage. Its documented on-disk organization differs from the two cdBook banks. The GoldenDict interoperability list examined did not identify a cdBook reader. [StarDict specification](https://github.com/huzheng001/stardict-3/blob/master/dict/doc/StarDictFileFormat) · [GoldenDict format list](https://github.com/goldendict/goldendict/wiki/Supported-Dictionary-Formats)
