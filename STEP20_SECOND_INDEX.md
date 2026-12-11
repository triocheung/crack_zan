# Step 20 second index

## Verified envelopes and navigation

Slots 6 and 7 both use a little-endian uint16 body length, a variable-length body, one zero pad byte for odd lengths, and a big-endian uint32 trailer. Both intervals walk exactly to the descriptor end. Slot 6 trailers are slot 7 byte offsets relative to its start. The 201 anchors land at dense ordinals `0, 3644, …, 728800`. The last group has 92 records. That exact period verifies navigation checkpoints and does not by itself establish alphabetic grouping.

Every anchor has the same body length as its linked dense record. Nine bodies match exactly. The sparse export preserves both bodies and their bytewise differences so further experiments can be reproduced. Slot 7 has no duplicate raw bodies, and only 356,621 of 728,891 adjacent pairs increase in raw byte order. Adjacent content ordinals increase 498,883 times, decrease 106,426 times, and are equal 123,582 times. Neither field provides a simple global sort order. Decoded key order is still unknown.

## Coverage and cross-index evidence

| Content frame class | Slot 7 rows | Distinct targets | Unreferenced frames or boundaries |
|---|---:|---:|---:|
| Referenced primary | 431,352 | 106,148 | 0 |
| Other nonnegative | 174,973 | 164,846 | 631,507 |
| Supplemental | 122,567 | 122,567 | 143,975 |
| Zero word | 0 | 0 | 252,197 |

There are 393,561 distinct targets and 775,482 nonempty frames outside the slot 7 target set. The median and maximum fanout are one and 56. Each targeted supplemental frame has exactly one slot 7 record. The slot 7 relationship is direct at the ordinal level, but it includes supplemental and non-lemma targets. Its bodies cannot yet serve as canonical headwords.

| Ordinal | Lookup context | Slot 7 records | All decoded positive lexical postings | Bucket A postings | Bucket J postings |
|---:|---|---:|---:|---:|---:|
| 15,690 | casa main candidate | 31 | 526 | 13 | 0 |
| 15,691 | casa nomenclature | 3 | 813 | 1 | 348 |
| 50,662 | libro main candidate | 26 | 461 | 16 | 0 |
| 50,663 | libro nomenclature | 3 | 566 | 1 | 253 |
| 50,664 | libro-associated candidate | 3 | 33 | 2 | 0 |
| 90,934 | stracciare | 8 | 118 | 2 | 0 |
| 101,992 | zampillare | 5 | 40 | 1 | 0 |

The cross-index report contains target offsets and raw slot 7 records for those seven ordinals plus every decoded positive posting occurrence, with lexical bucket, source offset, body and position value. Negative-count posting lists remain opaque and can contain further occurrences. Across all buckets, the report counts distinct targets and overlap. Slot 7 covers 105,154 of the 106,310 distinct decoded bucket A targets and all 118 decoded bucket J targets. Of 254 recovered lemma-field anchors, 253 have at least one covered target. These overlaps support a broad navigation or reference index that includes headwords alongside other link types. They do not identify the slot 7 bodies as aliases or establish a one-to-one key mapping.

## Unknown sections and frame prefixes

The section at `0x4e2a..0x0ee6b280` ends at decimal 250,000,000 and remains structurally unresolved. The tested two-byte length walks approach the far boundary under several incompatible interpretations and do not land at the exact end. This is insufficient evidence of a length envelope. Neither unknown section yielded plausible standard resource headers under the tested BMP, RIFF, PNG, ID3, GIF, Ogg and ZIP checks. The BMP and RIFF checks accepted all 18 and two corresponding known resources, respectively.

At `0x0ee6c558`, the first 40 consecutive candidate records use a big-endian uint32 payload length followed by that many bytes. They cover exactly 614,568 bytes; the next uint32 exceeds the remaining section. Numerous candidate suffixes repeat triplets such as `c8 d0 d4` and long `ff` runs. This is consistent with some image-like members, but no standard signature or directory link yet verifies their role. The last candidate payload has length 7,642, the same as descriptor 13, but only 34 corresponding bytes match.

Across the indexed frames, prefix associations are very weak with structural class (Cramér's V 0.00313), payload-length bin (0.00367), ordinal range (0.00372), or membership in the decoded nomenclature-target set within referenced primaries (0.01365). Among 266,542 supplemental-to-primary pairs, 16,775 share a prefix, versus 16,658.48 expected under independent pairing with the observed marginals. These measurements provide no practically useful category discriminator. The prefix meaning remains unverified.

## Deliverables and next experiment

[Slot 6 raw JSON](exports/slot6_records.json) · [Slot 7 raw JSON, gzip-compressed](exports/slot7_records.json.gz) · [Cross-index report](results/step20_cross_index.json) · [Frame and region probes](results/step20_frame_probes.json)

Reconstructing each exported length, body, pad, and trailer reproduced the original DAT bytes for all 729,093 records. The next discriminating test is to match the first 40 slot 9 candidate offsets or ordinal numbers against resource arguments in the embedded interface forms. A verified reference to one of these exact starts would establish the role of the framed subsection and help determine whether the subsequent region uses a different envelope. Do this before testing other codecs or attempting to interpret unidentified bodies.
