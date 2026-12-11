# ZING 2008 Final Architectural and JSON Schema Report

## Completion Status

Step 45 is complete.

- DAT SHA-256: `d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962`
- DAT size: 625,448,038 bytes
- Frame export: PASS
- Full content round-trip: PASS
- Reconstructed content SHA-256: `9f4cd3da6fcd21386560892669786b5f7b81b091d0c7c1819e8ee823fe1ddb3a`
- Test suite: 50/50 passing
- Dynamic `zone_<n>` fields: eliminated

## DAT Layout

The verified 2008 DAT uses a 13-record header descriptor bank and a second descriptor bank. Relevant verified intervals are:

- Content section: `[425089977, 624977402)` with 199,887,425 bytes
- Content boundary table: `[298749824, 304434784)`
- Preset dictionary: reconstructed at raw offset `0x11CE1276` through exclusive offset `0x11CE8F76`
- Sparse/dense lexical indexes and second navigation indexes are represented outside the content interval

The boundary table contains 1,421,240 zero-based frame ordinals. Frames begin with a big-endian length word:

- 902,501 document frames
- 266,542 negative-marker supplemental frames
- 252,197 four-byte zero frames

## Standalone Codec Pipeline

`scripts/article_codec.py` implements the verified read-only pipeline:

1. Validate descriptor slots and DAT SHA-256.
2. Read and reconstruct the 32,000-byte preset dictionary directly from DAT.
3. Resolve a frame interval from the big-endian boundary table.
4. Read the frame envelope and signed marker/parent header.
5. Unmask payload blocks using the verified article-pad and slot model.
6. Expand zlib streams with the reconstructed preset dictionary.
7. Split decoded bytes at `abs(marker)` into heading and body markup.

The preset dictionary reconstructs to exactly 32,000 bytes and SHA-256 `7f3b7f58722b305a8f4a86372eea5087fab9540191a3f87a49892b7974520a25`.

Verified holdouts include:

- zampillare: 540-byte DAT frame, 1,559-byte decoded span, 1,540-byte annotated span
- casa: main frame 15690 and nomenclature companion 15691; four separately bounded fragments remain exact
- libro: frames 50662-50664 and the exact 9,818-byte runtime rendering holdout
- abachista: paired text/graphic alternatives
- zero and supplemental parent-frame handling

## Final Frame JSON Schema

Each frame row in `exports/articles/frames_*.json` contains:

- `ordinal`, `offset`, `length`
- `source_base64`: the original frame bytes, including header bytes
- `kind`: `document`, `supplement`, `zero`, or `undecoded`
- `record_type`: `entry`, `inflection`, `appendix`, `help`, `supplement`, or `zero`
- `marker`, `parent_ordinal` when supplemental
- `heading_markup`, `annotated_markup`, `markup`, `plain_text`
- `title`, `headword`, `anchors`, `cross_references`
- `fields`: explicit semantic fields
- `control_metadata`: command and control-byte inventories

`plain_text` is projected text. `annotated_markup`/`markup` retain the original encoded markup. `source_base64` preserves the raw frame losslessly.

## Unified Article Schema

`exports/articles/article_groups.json` contains 165,980 unified article groups. The manifest at `exports/articles/manifest.json` identifies this file and its SHA-256.

Each article group contains:

- `article_id`
- `headword`
- `record_type`
- `frame_ordinals`
- `constituent_frames`
- `supplemental_ordinals`
- `supplemental_frames`

Casa is grouped at ordinals 15690-15691. Libro is grouped at ordinals 50662-50664. Each constituent and supplemental frame carries its offset, length, source Base64, heading markup, annotated markup, and plain text.

## Explicit Zone Mapping

All 18 zone codes are explicit:

| Zone | JSON field | Evidence |
|---|---|---|
| 0 | `general_content` | General body and help text, including Help pages |
| 1 | `lemma` | Canonical headword and lexical lemma text |
| 2 | `grammar` | Grammatical category and morphological labels |
| 3 | `language` | Language/source labels |
| 4 | `etymology` | Etymology and historical derivation |
| 5 | `usage` | Register, usage and usage restrictions |
| 6 | `definitions` | Numbered senses and definitions |
| 7 | `examples_and_quotations` | Examples and quotations |
| 8 | `authors` | Quotation and citation authors |
| 9 | `proverbs` | Proverbs and proverbial expressions |
| 10 | `nomenclature` | Nomenclature and terminology sections |
| 11 | `phrases` | Phrases and idiomatic locutions |
| 12 | `forms` | Derived and inflected forms |
| 13 | `anagrams` | Anagram data |
| 14 | `anagram_index` | Anagram-index rows such as `anagrammi con AB` |
| 15 | `dating` | Dates and historical dating |
| 17 | `graphic_lemma_variant` | Hidden/graphic lemma layout carrying variants such as `lemmi,,arc` |
| 19 | `historical_lemma` | Historical heading lemma |
| 20 | `sfumature` | Word-meaning/usage nuance articles headed “sfumature” |

## Markup Command Mapping

The final exporter documents all 34 observed command names. Semantic examples include:

- `lh`/`lh-`: cross-reference open/close
- `lt`: anchor or lookup target
- `#z`: semantic zone marker
- `#wi`: white/graphic control
- `#hg+`/`#hg-`: hidden graphic alternatives
- `#hk+`/`#hk-`: hidden text alternatives
- `#ht+`/`#ht-`: hidden technology state
- `img`: image resource
- `f`, `pf`, `pfo`, `pfu`, `fs`, `cf`: font, position, size and color controls
- `le`, `il`, `inl`, `t`, `l`, `d`, `sq`, `ir`, `qc`, `qr`: layout and spacing controls
- `ql`, `fsnp`: paragraph and non-printing/spacing controls
- `dh`, `e`/`e-`, `pfa`, `qj`: header/divider and specialized layout controls

The complete role table is stored as `markup_command_roles` in `exports/articles/manifest.json`.

## Control Metadata

Proprietary low/control bytes and 0xAA/0xFE separators remain lossless in `source_base64` and annotated markup. Their decoded inventory is named in `control_metadata` and the manifest’s `control_character_roles` table.

## Verification

The full suite now contains 50 unittest cases:

- 44 existing/codec regression cases
- 6 Step 45 semantic schema and article-grouping cases

The suite passed in full. The DAT and all 57 shard hashes were re-verified after the final export, and the reconstructed content interval matched the DAT byte for byte.
