# Step 30B — Publisher documentation and the DAT

The search engine returns documents, principally dictionary entries. A document can have several searchable areas. An occurrence, a document, and a stored content frame are three distinct units. The manual specifies how to select documents but supplies neither physical field numbers nor a serialization format.

## Sources and scope

The root Manuale.DOC declares RTF and code page 1252. Windows RichTextBox loaded the complete file through section 14. This analysis uses its text layer. Embedded button and screen illustrations were not transcribed. NOMOUSE.TXT was read to its final hyperlink shortcut. It independently confirms the search tabs, field traversal, index selection, result list, document pane and navigator. Sections 1–2 and 12–14 address the product, deployment, access and support. Sections 4–5 and 9–10 distinguish result navigation, display preferences, in-document finding and editing/printing from indexed retrieval. Precise in-document finding can distinguish case and accents even though ordinary indexed searches fold them. The source hashes, section inventory and annotation observations are in [the evidence file](results/step30b_documentation.json).

## Search architecture and normalisation

* **§3.** Immediate search browses lemma prefixes in the dictionary and the abbreviations/symbols section, excluding the other appendices. Simple search can match words within a lemma, wildcard endings, or navigate from an inflected form. Advanced search ANDs populated fields. An explicit area prefix overrides the containing input field. The manual illustrates lemma and full text with l:pro* .e tt:piano. Tommaseo-Bellini has its own lemma lookup.
* **§§6–8.** Introductions, contributors and abbreviation lists are browsable through the general index and excluded from indexed search. Distinguish these guides from searchable dictionary entries for abbreviations. Predefined selections for grammar, authors and dates insert alternatives joined by OR. Other field indexes list the terms actually occurring in that field. The navigator proposes five alphabetically nearby words in a selectable index, then resolves a word to matching entries. This behavior can make an arbitrary text word navigable without a stored hyperlink for every occurrence.
* **§11.1.** Split at space, apostrophe, slash, hyphen and paragraph end. Keep letters, digits and comma, ignoring other codes. Lowercase letters, remove accents and diacritics, and remove a comma at word end. Thus an internal comma survives the stated filter. Periods within abbreviations disappear: OO.PP. indexes as oopp and the query omits the periods. Pero, però and PERO collide in ordinary search. The manual describes similar input-side normalization without defining a complete Unicode folding table. Retain the original displayed spelling alongside the key.
* **§11.2.** Ordered adjacency accepts .s, a space, hyphen or apostrophe. Near (.v) and not-near (.nv) default to five words. The .d parameter can change mid-expression. Adjacency binds first, then AND, NOT and proximity, then OR. Parentheses change grouping. Asterisk matches zero or more characters but cannot stand alone, question mark matches one, and exclamation separates alternative endings. These rules govern search expressions. The current postings CLI accepts exact CP1252 keys and does not implement this language.

## Annotation evidence and limits

The JSON enumerates all 26 zone switches in zampillare with their offsets and subsequent literal text through the next switch. Formatting commands have been removed from the literal-text column, so glyphs supplied by formatting commands are absent there. The original annotated export retains them. Comparison used the independent casa etymology fragment and the existing annotation counts. Libro supplies rendered text only. **No numeric identifier is verified as an internal searchable field ID.**

| #z | Observed span or transition | Candidate interpretation |
|---|---|---|
| 15, 4 | Both articles switch to 15 at the date and back to 4 immediately afterwards. Zampillare also opens its etymological note with 4. | Strong date and etymology context. The return to 4 can precede only closing punctuation. |
| 1, 2 | Headword spelling or variant, then grammatical labels after section letters | Lemma and grammatical category candidates |
| 5 | raro and lett. | Usage labels, single article |
| 6 | Definition prose, synonym content and an uncredited example | Broad body span. Its coverage argues against equating every example with 7. |
| 7, 8 | Two quotation spans followed by POLIZIANO and NIEVO | Cited example and author candidates. Autori is documented. |
| 0, 12 | FLESSIONE and section letters under 0. Punctuation and SIN. under 12. | Structural or presentation roles possible. Search meaning unknown. |

Other numeric identifiers have no evidence in these two samples. The rendering parser keeps original markup, command arguments and source spans. It extracts displayed spelling, etymological layout, sections, senses and links for supported samples. Lossless rendering does not reconstruct removed #z commands or guarantee structured fields for author, dating, grammatical category or every indexed term. Preserve the annotated input separately.

## Positions, datasets and storage

Positive postings store an ordinal delta and a second integer. Bucket 64 gives zampillare twice for ordinal 39595 with values 58 and 123. Bucket 76 gives zampillino twice for supplemental ordinal 853055 with values 32 and 17. Repetition is compatible with occurrence indexing, but the latter pair is not ascending. A negative posting count denotes an unresolved list encoding. A negative frame marker can instead accompany a reference to another ordinal. Neither sign identifies a proximity operator. Candidate retrieval followed by token counting in selected documents would also implement the manual. Current evidence cannot distinguish that strategy from stored positions or a hybrid.

Slot 6 anchors every 3,644th slot 7 record. Slot 7 trailers target content ordinals, sometimes from several different bodies. This suits navigation or alternate access paths. The bodies have no established ordering by normalised spelling or demonstrated positional units. Treat alias as an unverified relation until an independent lookup links two distinct keys with that meaning. [Slot 7 evidence](STEP20_SECOND_INDEX.md)

| Logical collection | Verified physical association or limit |
|---|---|
| Main dictionary | Sampled lemma-field postings in bucket 65 and slot 10 boundaries lead to slot 1 frames in ZING2008.DAT. Homographs and companion entries preclude assuming one frame per spelling. |
| Inflected forms | Tested DAT keys include zampillino and stracciassero. Their supplemental frames reference lemma ordinals. The manual describes declension and conjugation with an archaic-lemma exception. Full paradigm storage is unresolved. |
| Nomenclature | Previously confirmed DAT companions for libro and casa. No universal nomenclature slot established. |
| Tommaseo-Bellini | Separate logical search tab. Physical file and section unknown. |
| Anagrams and games | Sorted-letter keys group inflected forms, e.g. AEMOR groups amerò, amore and romea. Games browse form lists such as palindromes. A separate anagram-solving program is mentioned. Storage for those lists is unknown. |
| Support and multimedia | Browse-only documents and clickable phoneme audio are documented. Sampled bitmap data and embedded fonts are verified in the DAT. Audio and support-document ranges remain unidentified. |

The installation instructions describe distributing program and database together. They give no dataset-to-file map. The workspace has separate manual and keyboard guide files. The absence of another named dictionary file here cannot establish the residence of every logical dataset.

## Validation and next experiments

The sixth regression derives zampillare from the independently saved displayed zampillàre, verifies its lemma-field frame 101992, then checks both postings for the inflection and its distinct supplemental frame. The test performs the accent fold explicitly because postings is an exact-key probe. All six CLI tests passed. The test does not promote lexical keys to aliases or implement publisher search semantics.

1. Compare exact DAT postings for POLIZIANO, NIEVO and control terms from adjacent spans after folding. Require a reproducible field-specific bucket and independent annotated article before assigning a #z to a searchable field. An uncredited example under 6 is a useful negative control.
2. For a document with repeated terms and known complete text, tabulate token ordinals under §11.1 and compare posting integers for at least two adjacent words and a distant occurrence. Freeze the counting origin, area boundaries and treatment of punctuation before testing a second document. A match only on document membership leaves word positions unresolved.
3. For anagrams, seek the documented AEMOR group and require all three forms plus an unrelated group before labeling a physical index. For Tommaseo-Bellini, require an edition-specific entry independently linked to an exact range.
4. The available executable checkpoint recognizes an outer PE entry and shared read stack. No ordinary article-processing function has been established. Use the manual's names for future component hypotheses only after a routine is independently linked to the corresponding behavior. The first-stage DAT conversion remains open.
