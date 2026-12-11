"""Read outer PE metadata and literal signatures without expanding any section."""

import json
import re
import struct
from collections import Counter

from step09a_inspect_regions import ROOT

SECTION = struct.Struct("<8sIIIIIIHHI")
IMPORT = struct.Struct("<IIIII")
RESOURCE = struct.Struct("<II")
WANTED = (b"UPX!", b"UPX0", b"UPX1", b"cdBook", b"ZING2008", b"I.Co.Ge.",
          b"SecuROM", b"inflate", b"deflate", b"zlib", b"bzip2", b"LZMA", b"LZ4",
          b"XML", b"ReadFile", b"CreateFileA", b"CreateFileW")


def inventory(data):
    if data[:2] != b"MZ":
        raise ValueError("Missing DOS signature")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    machine, count, timestamp, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    magic, linker_major, linker_minor = struct.unpack_from("<HBB", data, opt)
    if magic != 0x10B:
        raise ValueError("Expected a PE32 file")
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    section_start = opt + optional_size
    rows = []
    for idx in range(count):
        name, virtual_size, address, physical_size, offset, *_, attributes = SECTION.unpack_from(
            data, section_start + idx * SECTION.size)
        rows.append({"name": name.rstrip(b"\0").decode("ascii", "replace"), "rva": address,
                     "virtual_size": virtual_size, "file_size": physical_size, "file_offset": offset,
                     "characteristics": attributes})

    def from_rva(rva):
        for row in rows:
            displacement = rva - row["rva"]
            if 0 <= displacement < row["file_size"]:
                return row["file_offset"] + displacement
        raise ValueError(f"RVA has no on-disk bytes: {rva:#x}")

    def directory(index):
        if index >= struct.unpack_from("<I", data, opt + 92)[0] or 96 + 8 * (index + 1) > optional_size:
            return 0, 0
        return struct.unpack_from("<II", data, opt + 96 + index * 8)

    def string(offset):
        tail = data.find(b"\0", offset, offset + 512)
        if tail < 0:
            raise ValueError("Unterminated PE name")
        return data[offset:tail].decode("ascii", "replace")

    imports = {}
    import_rva, import_size = directory(1)
    if import_rva and import_size:
        origin = from_rva(import_rva)
        for index in range(min(import_size // IMPORT.size + 1, 128)):
            original_thunk, _, _, name, first_thunk = IMPORT.unpack_from(data, origin + index * IMPORT.size)
            if not name:
                break
            library = string(from_rva(name))
            thunk = from_rva(original_thunk or first_thunk)
            imported = []
            for i in range(1024):
                item = struct.unpack_from("<I", data, thunk + i * 4)[0]
                if not item:
                    break
                imported.append(f"ordinal:{item & 0xffff}" if item & 0x80000000
                                else string(from_rva(item) + 2))
            imports[library] = imported

    types = Counter()
    resource_rva, resource_size = directory(2)
    if resource_rva and resource_size:
        base = from_rva(resource_rva)

        def scan(relative, depth, name):
            if depth > 3 or relative + 16 > resource_size:
                raise ValueError("Invalid resource directory depth or bounds")
            named, ids = struct.unpack_from("<HH", data, base + relative + 12)
            for index in range(named + ids):
                position = relative + 16 + index * RESOURCE.size
                if position + RESOURCE.size > resource_size:
                    raise ValueError("Resource entry outside directory")
                key, target = RESOURCE.unpack_from(data, base + position)
                category = name if depth else f"named:{key & 0x7fffffff}" if key & 0x80000000 else str(key)
                if target & 0x80000000:
                    scan(target & 0x7FFFFFFF, depth + 1, category)
                else:
                    types[category] += 1
        scan(0, 0, None)
    strings = [match[0].decode("ascii", "replace") for match in re.finditer(
        rb"[ -~]{7,}", data) if re.search(rb"(?i)Mark Adler|Copyright.{0,24}inflate|cdBook per", match[0])]
    return {"machine_hex": hex(machine), "format": "PE32", "coff_timestamp_raw": timestamp,
            "linker_version_header": [linker_major, linker_minor], "characteristics": flags,
            "entry_rva": entry, "sections": rows, "visible_imports": imports,
            "resource_leaf_counts_by_type_id": dict(types),
            "literal_signatures_ascii": {key.decode(): data.find(key) for key in WANTED},
            "visible_long_diagnostics": [value[:120] for value in strings[:25]]}


def main():
    parent = ROOT.parent
    report = {}
    for name in ("zan.exe", "Rimuovi.exe"):
        path = parent / name
        if path.is_file():
            report[name] = inventory(path.read_bytes())
    report["associated_file_sizes"] = {name: (parent / name).stat().st_size
                                        for name in ("zan.bin", "Rimuovi.dat", "Manuale.DOC")
                                        if (parent / name).is_file()}
    (ROOT / "results/step23_pe_inventory.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
