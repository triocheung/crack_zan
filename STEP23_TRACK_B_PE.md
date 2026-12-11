# Track B — As-stored application architecture

The static inventory parses the original files in read-only mode and reports PE headers, disk sections, visible imports, resource counts and literal signature positions. It does not load executable components. [Microsoft PE format](https://learn.microsoft.com/windows/win32/debug/pe-format)

- `zan.exe` is x86 PE32 (machine 0x14c) with linker header 6.0. This header is insufficient to identify the compiler of the application code. The disk image exposes UPX0, UPX1 and .rsrc. UPX0 has no raw section bytes, UPX1 contains the entry RVA, and the literal UPX! occurs at file offset 992.
- The ten DLLs visible in its static import table are KERNEL32, ADVAPI32, COMCTL32, COMDLG32, GDI32, OLE32, SHELL32, USER32, WINMM and WINSPOOL. The loader and GUI imports include LoadLibraryA, GetProcAddress and VirtualProtect. The visible table covers the packaged file and cannot inventory dynamically loaded components.
- Visible resources include 45 bitmaps, 15 icons, 14 grouped icon entries, a cursor, a grouped cursor and a version resource. The `inflate` and partial Mark Adler strings in `zan.exe` are stronger in combination with the companion evidence than alone. The isolated XML string supplies no serialization evidence. Absence of a plain SecuROM string supplies no conclusion about protection.
- `Rimuovi.exe` is a separate x86 PE32 companion with ordinary sections and an exact `inflate 1.1.3 Copyright 1995-1998 Mark Adler` string at offset 458269. This identifies an inflate component in the installed suite. It does not establish which stored objects it processes. The companion was not executed.
- Windows version metadata identifies both as I.Co.Ge. cdBook for Zanichelli with file version text `213jZ - 2007-05-04`. The separate earlier runtime identifier `213j.3` is not equivalent to this version field without corroboration.
- Associated files include `zan.bin` (390 bytes), `Rimuovi.dat` (311 bytes) and `Manuale.DOC` (981,827 bytes).

The [JSON inventory](results/step23_pe_inventory.json) includes the actual import names and resource IDs. Ordinary compression code is plausible somewhere in the suite. No on-disk article serialization or codec call site was identified, and this result does not justify another broad codec scan.

```powershell
python zing2008_analysis/scripts/step23_pe_inventory.py
```
