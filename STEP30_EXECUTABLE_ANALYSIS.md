# Step 30 — Static comparison and article-position controls

Step 30 had not previously been completed. The earlier temporary executable matched the original packed hash. Under the subsequent approval, official UPX 5.3.1 decompressed the outer layer to a separate file of 62,394,368 bytes, SHA-256 e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7. The input was 5,324,288 bytes. Neither executable was launched.

## Ordinary application evidence

The copy has ordinary .text, .rdata, .data and resource sections. It also has a section literally named .securom. This supplies direct evidence of a separate protection-related component. No inner component was unpacked. The second stack address falls in g-max, outside ordinary .text. No content-processing role is assigned to that section.

The copy imports ReadFile, FindResourceA, LoadResource, LockResource, MultiByteToWideChar, WideCharToMultiByte, TextOutA and ExtTextOutA. GDI drawing and Windows character conversion are consistent with native presentation. Ordinary data includes cdBook UI strings and $cbNav_BitmapNonVisto, consistent with navigator state. None identifies a routine for lemma normalization, proximity, document areas, etymology, definitions, examples, dating or inflection. Those are verified product behaviors in the manual.

The full inflate 1.1.3 credit begins at file offset 0x98D74 in the ordinary image. A second inflate 1.2.2 credit occurs at decimal 9759857 in the overall image. The executable also contains JPEG and bitmap strings, so a compression library has several potential consumers. The DAT article codec remains unknown.

## Independent positional control

The probe used the complete saved zampillare and libro renderings, one fixed counting rule, exact lexical queries and only the known lemma frame ordinals. It counted one-based tokens from the beginning, treating paragraph commands as boundaries, stripping other markup, folding case and accents, splitting on documented separators and retaining internal commas. Custom glyph commands do not contribute decoded letters in this projection. Absolute positions can therefore be sensitive to rendering and frame boundaries.

* Zampillare, frame 101992, bucket 71: ferita, zampillava, sangue have stored values 293, 294, 295. The adjacent words occur at rendered positions 46–48. Other occurrences of ferita and sangue are at 35 and 32. The match is local to the quoted example.
* Libro, frame 50662, bucket 83: insieme, fogli and contengono have values 1164, 1166 and 1168. The same terms occur at 34/36/38 and 668/670/672. Relative gaps agree across articles, but repetition prevents assigning that posting triple to one passage uniquely. In bucket 64 the two values for contengono are 187 and 981. Their raw difference does not reproduce the rendered repeat distance.
* These positive-list samples support stored information about relative word locations. The experiment does not establish a universal origin, absolute positions, delta semantics across repeated postings, or how the runtime evaluates proximity. Negative-count lists were preserved as opaque. No conclusion about slot 7 follows.

[All words, positions, opaque lists and hits](results/step30_positions.json) · [Probe](scripts/step30_positions.py) · [Ghidra transcript](results/step30_ghidra.log) · [Ghidra script](scripts/Step30.java)

The original executable and DAT SHA-256 values match Step 28. All six regression tests passed.

## Ghidra results and next experiment

The default whole-image run encountered a locked-buffer checkpoint error. The headless run seeded in ordinary .text completed and a second project independently confirmed the local instructions. Ghidra analysis can propagate beyond the seed range. Interpret only the ordinary function evidence here. [Successful analyzer transcript](results/step30_ordinary.log) · [Focused instruction verification](results/step30_windows_verify.log)

* 00470FEF now resolves to TEST EAX,EAX in FUN_00470F5E immediately after CALL EAX at 00470FED. In conjunction with the saved ReadFile stack this supports a read-result check. The indirect call alone gives no static API name. Ghidra's noncontiguous body and incomplete call graph do not identify the application consumer.
* 03B70074 in g-max was labeled PUSH ESI by the broader analyzer, with no containing function. The focused listing leaves it undefined. Neither supplies an attributable ordinary caller. The investigation stops at that boundary.
* In ordinary .text, FUN_0044D0E0 calls FUN_00457D40 at 0044D149. Inside the latter, 00457DD4 assigns the address of the string “unknown compression method”. The nearby ordinary 1.1.3 inflate credit and companion header/block diagnostics support identifying an inflate implementation. A named or verified DAT caller is still missing.

The next decisive experiment is to identify the ordinary callers or registration references of FUN_0044D0E0 and determine what supplies its input buffer and consumes its output. An image/resource path would narrow the hypothesis. An article lead requires a link to zampillare payload [470247100,470247634) or a documented intermediate and a reproducible byte comparison against the saved annotation. Validate any rule on libro. Stop at any protected boundary and seek an authorized first-stage vector if the ordinary graph ends.
