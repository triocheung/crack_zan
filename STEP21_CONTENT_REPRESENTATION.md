# Step 21 resources and article representation

## Slot 9 and slot 8

The first 40 slot 9 records walk from absolute byte 250,004,824 to 250,619,392 using a four-byte big-endian payload length followed by exactly that many bytes. The next word is out of bounds under this rule. Several initial bodies contain raster-like triplets and runs; their leading bytes do not expose a verified bitmap header or dimensions. A standard bitmap normally contains metadata that identifies the dimensions, bit depth, and row stride. Flat byte runs alone cannot supply that information. [Windows bitmap storage](https://learn.microsoft.com/windows/win32/gdi/bitmap-storage) · [DIB header and stride](https://learn.microsoft.com/windows/win32/api/wingdi/ns-wingdi-bitmapinfoheader)

The two bitmap arguments in the verified `libro` rendering produce the following candidate offsets. Only the slot 9 base yields a plausible length-framed sequence for both.

| Rendering argument | Slot 9 relative offset | Absolute address | Consecutive lengths from the address |
|---|---:|---:|---|
| `@BMP:@00094112` | 606,482 | 250,611,306 | 210, 222, 7,642 |
| `@BMP:@001e787c` | 1,996,924 | 252,001,748 | 1,866, 10,564 |

The first address matches initial record ordinal 37 exactly. This ties a slot 9 record to an article rendering's bitmap reference, independently of the raster-like evidence elsewhere in the section. The second address lies beyond the initial 40-record run and supports a similar envelope at another point. A single continuous walk across slot 9 remains unverified. The embedded interface forms use numbered `@BMP:#` lookups associated with the second header bank's standard BMP resources. They contain no literal `@BMP:@` arguments. Slot 9 should be treated as containing article-associated resources, with other subsection roles and the image encoding still open. No protected resource header was transformed.

The same two arguments produced out-of-range lengths under the absolute-file and slot 8 base interpretations. All 64 sampled aligned 4 KiB pages in slot 8 were unique and nonzero. The Step 20 entropy samples, signature checks and failed exact length walks do not identify the slot 8 role. There is no validated reference into it from the tested article arguments.

## Article representation comparison

| Entry | Lemma-linked ordinals | Stored payload bytes per frame | Verified annotated bytes | Verified rendered bytes |
|---|---|---|---|---|
| libro | 50,662 / 50,663 / 50,664 | 3,233 / 1,540 / 458 | No complete annotated capture | 9,818 |
| zampillare | 101,992 | 534 | 1,540, with comparison start at byte 34 | 1,216 |
| casa | 15,690 / 15,691 | 3,659 / 1,984 | 211-byte etymology fragment | 198-byte etymology, 127-byte definition fragment, 17-byte grammar fragment |

The table compares stored payload sizes and live captures, without treating neighboring records as input parts. Frame linkage is supported by the lexical indexes and cached frame bytes. Annotation removal is verified byte for byte on `zampillare` and the `casa` etymology. No observed step connects the stored bytes directly to an annotated span. The 1,540-byte `libro` companion payload and 1,540-byte `zampillare` annotated span belong to different entries. The bitmap arguments show that rendering `libro` can call out to external resources; they do not establish that the text decoder requires those resources.

The prior direct codec probes and size comparisons remain negative in their tested configurations. A zlib preset dictionary, if used, would have a declared dictionary identifier in a valid zlib stream. No such stream-to-frame association has been verified. The observation that text and annotations are generated downstream is compatible with an intermediate token or binary-record stage, but gives no token dictionary or serialization rules. [RFC 1950](https://www.rfc-editor.org/info/rfc1950/)

## Unresolved lexical branch

A bounded sample took 24 negative-count records from each of four lexical buckets. It yielded 95 distinct byte bodies among 96 records. The repeated body occurs in separate ranges in buckets 64 and 79, with the same signed count field and byte length. This establishes reuse of an opaque posting representation, not its coding scheme or target cardinality. The one recovered lemma anchor with no slot 7 target is `valerio`, whose positive bucket A posting resolves to 106,630. The two indexes therefore differ in coverage even at the lemma level. The slot 7 envelopes and navigation links remain verified, but key bodies and the negative-count lists are a separate branch from article decoding.

## Highest-information next experiment

Obtain a publisher-authorized format specification or a supported export/diagnostic sample for **zampillare, ordinal 101,992** that includes the original 534-byte payload, the output of the first supported decoding stage, and the record or token data immediately before markup generation. Ask the publisher to identify any dictionaries or resource tables consumed at those stages. Keep this request scoped to the existing licensed article. For a holdout, apply the same documented process to the independently captured `libro` article.

Success requires an exact annotated match for `zampillare` after a documented alignment, followed by deterministic rendering agreement on both articles using the existing validator. An authorized human-readable export alone would be a legitimate way to obtain article data but would leave the DAT transformation unverified. Additional UI captures have lower information gain because they observe only stages already verified. No evidence establishes DAT access protection; if the publisher identifies a protected transformation, use the supported export path.

[Machine-readable report](results/step21_resources.json)
