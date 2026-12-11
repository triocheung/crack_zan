# Article-processing architecture

Solid arrows represent verified structural or sample-level transitions. Dotted arrows mark a missing mapping or unresolved dependency.

```mermaid
flowchart TD
    L["Verified lemma-field posting for test entries"]
    I["Slot 10 relative content boundaries"]
    F["Slot 1 framed records<br/>stored offsets, lengths and markers"]
    P["Stored article payload<br/>unidentified bytes"]
    U["First-stage transformation and any intermediate records<br/>unresolved"]
    A["Windows-1252 annotated article markup<br/>zampillare span and casa etymology fragment"]
    R["Rendered markup<br/>complete libro and zampillare, partial casa"]
    H["Parsed fields and lossless source spans"]
    G["Native Windows UI and drawing libraries observed<br/>renderer implementation and draw calls unresolved"]
    S["Supplemental and nomenclature records<br/>verified references and confirmed companions"]
    B["Slot 9 bitmap resource"]
    N["Slot 8 seeded numerical sequence"]
    L --> F
    I --> F
    F --> P
    F --> S
    P -.-> U
    S -.-> U
    N -.-> U
    U -.-> A
    A -->|"Observed command removal, exact on tested spans"| R
    R -->|"Python parser and saved references"| H
    R -.->|"Observed presentation stack, call boundary unresolved"| G
    R -->|"Verified libro bitmap address"| B
```

The slot 8 dotted edge marks a hypothesis awaiting evidence. The matching article read windows establish which bytes were present during lookup. They do not identify all inputs that produced a complete rendered article. [Step 25 evidence and validation](STEP25_FUNCTIONAL_CLASSIFICATION.md)

Step 26 verified the exact stored input hashes against the index and found the same module inventory across the saved observations, with no separately identified decoder component. The diagram does not assign the first-stage transformation or the markup consumer to any particular library. [Step 26 decoder feasibility](STEP26_DECODER_FEASIBILITY.md)

Step 31 verified a separate streaming path: refill callback → zlib inflate → caller-owned output buffer. One caller consumes the result a byte at a time. Neither the stored article payload nor the slot 9 bitmap has a verified handoff to that path. The ordinary markup reference at 00404634 offers a downstream anchor for tracing the producer of the article buffer. [Compression data flow](STEP31_COMPRESSION_DATAFLOW.md)
