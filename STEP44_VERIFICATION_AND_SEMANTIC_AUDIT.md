# Step 44 Verification and Semantic Audit

## Verification status

- **Round-trip:** PASS
- **Shard count:** 57/57 present with matching file size and SHA-256
- **Frame counts:** 902,501 document; 266,542 supplemental; 252,197 zero
- **Content round-trip:** 199,887,425 content bytes reconstructed byte for byte
- **Codec suite:** 44/44 unittest cases pass

## Top markup commands

- `{f}`: 11241467
- `{cf}`: 4686711
- `{ql}`: 3951983
- `{#z}`: 2656904
- `{inl}`: 1499482
- `{t}`: 1469376
- `{il}`: 1391517
- `{le}`: 1096946
- `{lh}`: 1088912
- `{lh-}`: 1088912
- `{fsnp}`: 936195
- `{pf}`: 931776
- `{pfo}`: 887905
- `{l}`: 760338
- `{#wi}`: 641184
- `{lt}`: 606325
- `{fs}`: 244045
- `{pfu}`: 213598
- `{#hg-}`: 36684
- `{#hk-}`: 36684
- `{#ht-}`: 36684
- `{img}`: 11830
- `{qc}`: 1370
- `{e-}`: 646
- `{e}`: 604
- `{dh}`: 368
- `{d}`: 42
- `{#fr}`: 30
- `{sq}`: 26
- `{ir}`: 15
- `{pfa}`: 10
- `{qr}`: 6
- `{AnnullaRientroIns}`: 3
- `{qj}`: 2

## Unmapped markup and fallback fields

- Zone `{#z|0}` occurs 823974 times and export_articles.py stores it as `zone_0`.
- Zone `{#z|14}` occurs 507789 times and export_articles.py stores it as `zone_14`.
- Zone `{#z|17}` occurs 14586 times and export_articles.py stores it as `zone_17`.
- Zone `{#z|20}` occurs 866 times and export_articles.py stores it as `zone_20`.
- All command names remain in `markup`; field text is produced through generic command removal.
- `lt`/`#wi`/`#z` and hidden/graphic commands are removed or hidden in `visible_markup`, while `lh` is explicitly projected as cross-references.
- Low control bytes and 0xFE/0xAA occurrences are preserved as text/control characters in the export but have no semantic command mapping.

## Frame representation

- Multi-frame articles are not merged into an article-level object. Document rows remain separate, and supplemental rows carry `parent_ordinal`.
- Casa main ordinals are 15690 and 15691; libro spans 50662-50664; zampillare is 101992.
- Non-dictionary document frames (help pages, inflections, appendices, citations and historical entries) are represented as ordinary document rows unless zone extraction supplies fields.

## 20-entry semantic audit

- Ordinal 153, headword `a, A`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 13338, headword `c, C`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 24125, headword `d, D`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 34080, headword `f, F`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 41883, headword `i, I`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 49014, headword `l, L`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 52084, headword `m, M`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 58557, headword `n, N`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 62980, headword `p, P`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 72775, headword `r, R`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 79399, headword `s, S`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 92709, headword `t, T`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 97991, headword `u, U`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 98950, headword `v, V`, fields=grammar,lemma,zone_0, crossrefs=0, anchors=2 (export-field structural verification only).
- Ordinal 15690, headword `casa`, fields=dating,definitions,etymology,forms,grammar,lemma,phrases,proverbs,usage,zone_0,zone_17, crossrefs=22, anchors=31 (verified article family reference).
- Ordinal 15691, headword `casa`, fields=forms,lemma,nomenclature, crossrefs=0, anchors=3 (verified article family reference).
- Ordinal 50662, headword `libro`, fields=dating,definitions,etymology,forms,grammar,lemma,phrases,usage,zone_0,zone_17,zone_20, crossrefs=9, anchors=26 (verified article family reference).
- Ordinal 50663, headword `libro`, fields=forms,lemma,nomenclature, crossrefs=0, anchors=3 (verified article family reference).
- Ordinal 50664, headword `libro-game`, fields=dating,definitions,etymology,grammar,lemma,zone_0, crossrefs=2, anchors=3 (verified article family reference).
- Ordinal 101992, headword `zampillare`, fields=authors,dating,definitions,etymology,examples_and_quotations,forms,grammar,lemma,usage,zone_0, crossrefs=3, anchors=5 (verified article family reference).

## Schema recommendations

- Define one explicit union schema for article fields and zone codes instead of emitting dynamic "zone_<n>" fallback keys.
- Expose a separate markup/control metadata object for retained annotations, and keep the visible projected text field deterministic.
- Separate document-frame grouping from supplemental parent-linked rows; add article_id/headword grouping and a stable frame_order list.
- Represent 0xFE/0xAA and low control bytes as named semantic flags or preserve both hex and Unicode text in the field objects.
- Promote known zones 1, 2, 4, 6, 7, 15 and 19 to first-class typed fields; keep unknown zones under explicit diagnostics.
- Distinguish examples/quotations, authors, proverbs, nomenclature and inflection/appendix documents with an explicit document_type field.

## Artifact

- Complete machine-readable census: `results/step44_semantic_field_audit.json`
