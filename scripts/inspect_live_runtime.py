"""Read working-directory metadata, modules, and disk handles for an existing PID."""

import argparse
import ctypes as ct
import hashlib
import json
import re
import struct
import zlib
from collections import defaultdict
from ctypes import wintypes as wt
from pathlib import Path, PureWindowsPath

from inspect_runtime_startup import inspect_modules


def api(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


class ResourceProcess(ct.Structure):
    _fields_ = [("pid", wt.DWORD), ("started", wt.FILETIME), ("name", wt.WCHAR * 256),
                ("service", wt.WCHAR * 64), ("kind", wt.DWORD), ("status", wt.DWORD),
                ("session", wt.DWORD), ("restartable", wt.BOOL)]


def file_users(path):
    """Use Restart Manager's resource query without shutdown or restart calls."""
    rm = ct.WinDLL("rstrtmgr")
    number = wt.DWORD
    pointer = ct.POINTER
    start = api(rm, "RmStartSession", number, pointer(number), number, wt.LPWSTR)
    register = api(rm, "RmRegisterResources", number, number, number, pointer(wt.LPCWSTR),
                   number, ct.c_void_p, number, pointer(wt.LPCWSTR))
    listing = api(rm, "RmGetList", number, number, pointer(number), pointer(number),
                  pointer(ResourceProcess), pointer(number))
    end = api(rm, "RmEndSession", number, number)
    session = number()

    def check(result):
        if result:
            raise ct.WinError(result)

    check(start(ct.byref(session), 0, ct.create_unicode_buffer(33)))
    try:
        check(register(session, 1, (wt.LPCWSTR * 1)(str(path.resolve())), 0, None, 0, None))
        needed, count, reasons = number(), number(), number()
        result = listing(session, ct.byref(needed), ct.byref(count), None, ct.byref(reasons))
        if result == 234:
            count.value = needed.value
            rows = (ResourceProcess * count.value)()
            check(listing(session, ct.byref(needed), ct.byref(count), rows, ct.byref(reasons)))
            return [(row.pid, row.name) for row in rows[:count.value]]
        check(result)
        return []
    finally:
        end(session)


def enum_modules(psapi, process):
    module = wt.HMODULE
    enumerate_modules = api(psapi, "EnumProcessModulesEx", wt.BOOL, wt.HANDLE,
                            ct.POINTER(module), wt.DWORD, ct.POINTER(wt.DWORD), wt.DWORD)
    path_of_module = api(psapi, "GetModuleFileNameExW", wt.DWORD, wt.HANDLE, module,
                         wt.LPWSTR, wt.DWORD)
    modules = (module * 1024)()
    needed = wt.DWORD()
    if not enumerate_modules(process, modules, ct.sizeof(modules), ct.byref(needed), 3):
        raise ct.WinError(ct.get_last_error())
    if needed.value > ct.sizeof(modules):
        raise ValueError("Module list exceeded the metadata bound")
    path = ct.create_unicode_buffer(32768)
    return [path.value for module_id in modules[:needed.value // ct.sizeof(module)]
            if path_of_module(process, module_id, path, len(path))]


class MemoryRegion(ct.Structure):
    _fields_ = [("base", ct.c_void_p), ("allocation", ct.c_void_p),
                ("initial_protection", wt.DWORD), ("size", ct.c_size_t),
                ("state", wt.DWORD), ("protection", wt.DWORD), ("kind", wt.DWORD)]


def find_cached_frames(kernel, process, read, databases, render_output, article):
    offsets = (447437121, 447440360, 447441906, 431893828, 431897493, 470247094)
    signatures = {}
    for database in databases:
        with database.open("rb") as source:
            for offset in offsets:
                source.seek(offset)
                sample = source.read(48)
                if len(sample) == 48 and len(set(sample)) > 16:
                    signatures.setdefault(sample, []).append((database.name, offset))
    query_memory = api(kernel, "VirtualQueryEx", ct.c_size_t, wt.HANDLE, ct.c_void_p,
                       ct.POINTER(MemoryRegion), ct.c_size_t)
    mapped_name = api(ct.WinDLL("psapi", use_last_error=True), "GetMappedFileNameW", wt.DWORD,
                      wt.HANDLE, ct.c_void_p, wt.LPWSTR, wt.DWORD)
    region = MemoryRegion()
    name = ct.create_unicode_buffer(32768)
    chunk_size = 1024 * 1024
    buffer = ct.create_string_buffer(chunk_size)
    visited = scanned = 0
    names = set()
    matches = set()
    phrases = {
        "libro": ("Insieme di fogli che contengono", "pellicola tra la corteccia", "libro di cento pagine"),
        "zampillare": ("Sgorgare con impeto formando uno zampillo", "vc. onomat.", "Fare zampillare"),
        "casa": ("Costruzione adibita ad abitazione", "di etim. incerta", "residenza anagrafica"),
    }
    render_patterns = {
        (label, encoding): phrase.encode(encoding)
        for label, phrase in zip(("definition", "etymology", "secondary"), phrases[article])
        for encoding in ("cp1252", "utf-16-le")
    }
    rendered = set()
    while visited < 2**32 and query_memory(process, visited, ct.byref(region), ct.sizeof(region)):
        base = region.base or 0
        visited = base + region.size
        if region.state != 0x1000 or region.protection & 0x101:
            continue
        if region.kind == 0x40000 and mapped_name(process, base, name, len(name)):
            if name.value.casefold().endswith(".dat"):
                names.add(name.value)
        if region.kind not in (0x20000, 0x40000):
            continue
        remaining_budget = 256 * 1024 * 1024 - scanned
        end = min(visited, base + remaining_budget)
        cursor = base
        carry = b""
        while cursor < end:
            length = min(chunk_size, end - cursor)
            received = ct.c_size_t()
            if read(process, cursor, buffer, length, ct.byref(received)) and received.value:
                data = carry + buffer.raw[:received.value]
                for signature, records in signatures.items():
                    found = data.find(signature)
                    if found >= 0:
                        for filename, offset in records:
                            matches.add((filename, offset, cursor - len(carry) + found))
                for (label, encoding), pattern in render_patterns.items():
                    found = data.find(pattern)
                    while found >= 0:
                        rendered.add((label, encoding, cursor - len(carry) + found))
                        found = data.find(pattern, found + len(pattern))
                carry = data[-max(47, max(map(len, render_patterns.values())) - 1):]
            else:
                carry = b""
            cursor += length
            scanned += length
    print("Mapped DAT paths:", sorted(names))
    print("Cached 48-byte frame signatures (file, file offset, memory address):", sorted(matches))
    print("Candidate memory bytes inspected:", scanned)
    print(f"Displayed {article} text signatures (field, encoding, address):", sorted(rendered))
    candidates = defaultdict(set)
    annotated = set()
    casa_fragments = {}
    start_marker = b"{f|4|11}FLESSIONE"
    end_marker = b"Vedi nomenclatura{lh-}{ql}"
    for label, encoding, address in rendered:
        if encoding != "cp1252" or (article != "casa" and label != "definition"):
            continue
        received = ct.c_size_t()
        if not read(process, address - 2048, buffer, 65536, ct.byref(received)):
            continue
        data = buffer.raw[:received.value]
        if article == "casa":
            patterns = {
                "etymology": rb"\{pf\|91\|5\|13\}[^\x00]{1,500}?\{pf\|93\|5\|13\}",
                "grammar": rb"\{f\|0\|11\}s\. f\.\{ql\}",
                "definition": rb"\{lh\|1\|C_2353_A02010000\}[^\x00]{1,300}?famiglie\{fsnp\|80\}: ",
            }
            for field, pattern in patterns.items():
                for match in re.finditer(pattern, data[:4096]):
                    fragment = match[0]
                    if field == "etymology" and b"di etim. incerta" not in fragment:
                        continue
                    casa_fragments.setdefault((field, b"{#z|" in fragment), fragment)
            if label != "definition":
                continue
        start = data.rfind(start_marker, 0, 2048)
        end = data.find(b"\0", 2048)
        if article != "libro" and end >= 0:
            marked = data.rfind(b"{f|4|11}{#z|0}FLESSIONE", 0, 2048)
            if marked >= 0:
                annotation_start = data.rfind(b"\0", 0, marked) + 1
                annotated.add((data[annotation_start:end], marked - annotation_start))
        if start < 0 or end < 0:
            continue
        raw = data[start:end]
        end_verified = (raw.endswith(end_marker) if article == "libro"
                        else raw.endswith(b"{ql}") if article == "casa"
                        else re.sub(rb"\{[^{}]*\}", b"", raw).rstrip().endswith(b"(NIEVO)."))
        if end_verified and all(pattern in raw for (field, codec), pattern
                                in render_patterns.items() if codec == "cp1252"):
            candidates[raw].add(address - 2048 + start)
    for raw, addresses in candidates.items():
        if len(addresses) < 2:
            continue
        digest = hashlib.sha256(raw).hexdigest()
        print(f"Matching {article} rendering copies:", len(addresses), "bytes:", len(raw),
              "SHA-256:", digest)
        print("zlib sizes for this rendering span, levels 1–9:",
              [len(zlib.compress(raw, level)) for level in range(1, 10)])
        transformations = []
        for upstream, start in sorted(annotated):
            filtered = re.sub(rb"\{(?:#z|#wi|lt)\|[^{}]*\}", b"", upstream[start:])
            if filtered == raw:
                transformations.append({
                    "markup": upstream.decode("cp1252", errors="surrogateescape"),
                    "byte_length": len(upstream),
                    "sha256": hashlib.sha256(upstream).hexdigest(),
                    "comparison_start": start,
                    "removed_commands": ["#z", "#wi", "lt"],
                })
        print("Annotated spans yielding exactly this rendering after filtering:", len(transformations))
        if render_output:
            render_output.write_text(json.dumps({
                "headword": article,
                "displayed_spelling": {"libro": "libro", "zampillare": "zampill\u00e0re",
                                       "casa": "c\u00e0sa"}[article],
                "kind": "runtime rendering span with verified start and end markers",
                "encoding": "Windows-1252",
                "sha256": digest,
                "byte_length": len(raw),
                "matching_copies": len(addresses),
                "annotated_runtime_spans": transformations,
                "markup": raw.decode("cp1252", errors="surrogateescape"),
            }, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
        break
    if article == "casa" and render_output and casa_fragments and not any(
            len(addresses) >= 2 for addresses in candidates.values()):
        fragments = [
            {"field": field, "annotated": has_annotations, "byte_length": len(raw),
             "sha256": hashlib.sha256(raw).hexdigest(),
             "markup": raw.decode("cp1252", errors="surrogateescape")}
            for (field, has_annotations), raw in sorted(casa_fragments.items())
        ]
        render_output.write_text(json.dumps({
            "headword": "casa",
            "displayed_spelling": "c\u00e0sa",
            "kind": "separately bounded runtime fragments",
            "encoding": "Windows-1252",
            "fragments": fragments,
        }, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
        print("Exported bounded casa fragments:", [(f["field"], f["byte_length"]) for f in fragments])
    # Align the first frame with the observed 32 KiB ReadFile window.
    file_window, anchor = (431893504, 431893828) if article == "casa" else (447436800, offsets[0])
    length = 32768
    for database in databases:
        with database.open("rb") as source:
            source.seek(file_window)
            expected = source.read(length)
        for filename, offset, address in sorted(matches):
            if filename != database.name or offset != anchor:
                continue
            memory_window = address - (offset - file_window)
            received = ct.c_size_t()
            if read(process, memory_window, buffer, length, ct.byref(received)):
                actual = buffer.raw[:received.value]
                print(f"{article} window byte-for-byte match:", actual == expected,
                      "file offset:", file_window, "memory address:", memory_window,
                      "length:", len(actual))


def inspect(pid, databases, render_output, article):
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    ntdll = ct.WinDLL("ntdll")
    size = ct.c_size_t
    ptr = ct.c_void_p
    handle = wt.HANDLE
    dword = wt.DWORD
    open_process = api(kernel, "OpenProcess", handle, dword, wt.BOOL, dword)
    close = api(kernel, "CloseHandle", wt.BOOL, handle)
    query = api(ntdll, "NtQueryInformationProcess", ct.c_long, handle, dword,
                ptr, dword, ct.POINTER(dword))
    read = api(kernel, "ReadProcessMemory", wt.BOOL, handle, ptr, ptr, size, ct.POINTER(size))
    process_path = api(kernel, "QueryFullProcessImageNameW", wt.BOOL, handle, dword,
                       wt.LPWSTR, ct.POINTER(dword))
    current = api(kernel, "GetCurrentProcess", handle)
    duplicate = api(kernel, "DuplicateHandle", wt.BOOL, handle, handle, handle,
                    ct.POINTER(handle), dword, wt.BOOL, dword)
    file_type = api(kernel, "GetFileType", dword, handle)
    file_path = api(kernel, "GetFinalPathNameByHandleW", dword, handle, wt.LPWSTR, dword, dword)
    process = open_process(0x0400 | 0x0010, False, pid)
    if not process:
        raise ct.WinError(ct.get_last_error())

    def read_exact(address, length):
        if not address or not 0 < length <= 65536:
            raise ValueError("Invalid remote metadata address or length")
        buffer = ct.create_string_buffer(length)
        actual = size()
        if not read(process, address, buffer, length, ct.byref(actual)) or actual.value != length:
            raise ct.WinError(ct.get_last_error())
        return buffer.raw

    try:
        image = ct.create_unicode_buffer(32768)
        chars = dword(len(image))
        if not process_path(process, 0, image, ct.byref(chars)):
            raise ct.WinError(ct.get_last_error())
        if PureWindowsPath(image.value).name.casefold() != "zan.exe":
            raise ValueError("The selected PID does not belong to zan.exe")
        print("PID:", pid, "\nExecutable:", image.value)
        wow = size()
        status = query(process, 26, ct.byref(wow), ct.sizeof(wow), None)
        if status == 0 and wow.value:
            # Windows 10 WOW64 PEB32 and RTL_USER_PROCESS_PARAMETERS32 offsets.
            params = struct.unpack("<I", read_exact(wow.value + 0x10, 4))[0]
            for label, displacement in (("Working directory", 0x24), ("Command line", 0x40)):
                length, capacity, address = struct.unpack("<HHI", read_exact(params + displacement, 8))
                if length % 2 or length > capacity:
                    raise ValueError(f"Invalid {label} string")
                print(label + ":", read_exact(address, length).decode("utf-16-le") if length else "")
        else:
            print("WOW64 metadata unavailable:", hex(status & 0xFFFFFFFF))

        duplicate_process = open_process(0x0400 | 0x0040, False, pid)
        if not duplicate_process:
            print("Disk handle duplication unavailable:", ct.WinError(ct.get_last_error()))
        else:
            close(duplicate_process)
        try:
            modules = enum_modules(ct.WinDLL("psapi", use_last_error=True), process)
        except OSError:
            try:
                modules = inspect_modules(pid)
            except OSError as error:
                print("Module inventory unavailable:", error)
                modules = []
        for module in modules:
            print("Loaded module:", module)
        if databases:
            find_cached_frames(kernel, process, read, databases, render_output, article)
        if not duplicate_process:
            return
        duplicate_process = open_process(0x0400 | 0x0040, False, pid)
        if not duplicate_process:
            return
        close(process)
        process = duplicate_process
        returned = dword()
        capacity = 65536
        while capacity <= 4 * 1024 * 1024:
            snapshot = ct.create_string_buffer(capacity)
            status = query(process, 51, snapshot, capacity, ct.byref(returned))
            if status == 0:
                break
            if status & 0xFFFFFFFF not in (0xC0000004, 0xC0000023):
                raise OSError(f"Handle snapshot failed: {status & 0xFFFFFFFF:#x}")
            capacity = max(capacity * 2, returned.value)
        else:
            raise ValueError("Handle snapshot exceeded the metadata bound")
        count = struct.unpack_from("<Q", snapshot)[0]
        if 16 + count * 40 > capacity:
            raise ValueError("Invalid handle snapshot length")
        paths = set()
        file_name = ct.create_unicode_buffer(32768)
        for index in range(count):
            remote = struct.unpack_from("<Q", snapshot, 16 + index * 40)[0]
            local = handle()
            if not duplicate(process, remote, current(), ct.byref(local), 0, False, 2):
                continue
            try:
                if file_type(local) == 1 and 0 < file_path(local, file_name, len(file_name), 0) < len(file_name):
                    paths.add(file_name.value)
            finally:
                close(local)
        for path in sorted(paths):
            print("Open disk object:", path)
    finally:
        close(process)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int)
    parser.add_argument("--database", type=Path, action="append", default=[])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--libro-render-output", type=Path)
    group.add_argument("--zampillare-render-output", type=Path)
    group.add_argument("--casa-render-output", type=Path)
    args = parser.parse_args()
    inspect(args.pid, args.database, args.casa_render_output or args.zampillare_render_output
            or args.libro_render_output,
            "casa" if args.casa_render_output else "zampillare" if args.zampillare_render_output else "libro")
    for filename in args.database:
        try:
            print("Restart Manager resource", filename.resolve(), "users:", file_users(filename))
        except OSError as error:
            print("Restart Manager query failed:", error)
