# Analysis instructions

- Open the installed DAT read-only. Keep probes, reports and exports in this directory. Ignore `ETIM_INT.DAT`.
- Read `FINDINGS.md`, `HYPOTHESES.md` and `PROGRESS.md` before starting a new investigation. Reuse the current probes and bounded reads.
- Use explicit byte orders, half-open section intervals, and source byte offsets. Preserve raw record evidence where interpretation is incomplete.
- Verify candidate structures across entire sections when practical. Use header-supported bases, unrelated controls and captured read windows.
- Label lexical keys, table ordinals, frame relationships and decoded fields by the evidence available. Verify representative decoded records against the application before bulk export.
- Keep the source DAT, executable images and large exports out of version control.
