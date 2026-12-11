"""Read only ordinary ZING2008 article data from an authorized original app session."""
import argparse
import ctypes as ct
import hashlib
import json
import struct
import zlib
from ctypes import wintypes as wt
from pathlib import Path

from inspect_live_runtime import MemoryRegion, api

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT.parent / "zan.exe"
CONTENT_START = 0x19565BB9
CONTENT_END = 0x254065FA
LIMIT = 128 << 20


def numbers(block):
    return struct.unpack(f"<{len(block) // 4}I", block)


def article_data(kernel, process):
    query = api(kernel, "VirtualQueryEx", ct.c_size_t, wt.HANDLE, ct.c_void_p,
                ct.POINTER(MemoryRegion), ct.c_size_t)
    read = api(kernel, "ReadProcessMemory", wt.BOOL, wt.HANDLE, ct.c_void_p,
               ct.c_void_p, ct.c_size_t, ct.POINTER(ct.c_size_t))
    ranges = []
    region = MemoryRegion()
    cursor = 0
    while cursor < 2 ** 32 and query(process, cursor, ct.byref(region), ct.sizeof(region)):
        base = region.base or 0
        cursor = base + region.size
        if region.state == 0x1000 and region.kind == 0x20000 and region.protection == 4:
            ranges.append((base, cursor))

    def take(address, length):
        if not 0 < length <= 1 << 20 or not any(lo <= address and address + length <= hi
                                               for lo, hi in ranges):
            return b""
        received = ct.c_size_t()
        block = ct.create_string_buffer(length)
        if read(process, address, block, length, ct.byref(received)) and received.value == length:
            return block.raw
        return b""

    signatures = [struct.pack("<II", CONTENT_START, CONTENT_END), struct.pack("<I", 0x40df90)]
    hits = [set(), set()]
    scanned = 0
    for lo, hi in ranges:
        while lo < hi and scanned < LIMIT:
            size = min(1 << 20, hi - lo, LIMIT - scanned)
            block = take(lo, size)
            for group, signature in zip(hits, signatures):
                i = block.find(signature)
                while i >= 0:
                    if not (lo + i) % 4:
                        group.add(lo + i)
                    i = block.find(signature, i + 1)
            scanned += size
            lo += size if size <= 8 else size - 8
    report = {"private_bytes_checked": scanned, "matches": list(map(len, hits)),
              "streams": [], "files": []}
    files = {addr - 0x50 for addr in hits[0]}
    for addr in hits[1]:
        ctx = numbers(take(addr - 0x20, 0x24))
        if not ctx or not 0 < ctx[3] <= 65536 or not 0 <= ctx[2] <= 32768:
            continue
        owner = numbers(take(ctx[4], 0x58))
        if not owner or owner[16] != addr - 0x20:
            continue
        files.add(owner[9])
        preset = take(ctx[5], ctx[2])
        report["streams"].append({"refill_capacity": ctx[3], "preset_size": ctx[2],
                                  "preset_adler": hex(zlib.adler32(preset)),
                                  "preset_head": preset[:24].hex(), "remaining": owner[21]})
    for addr in sorted(files):
        obj = numbers(take(addr, 0x8c))
        if not obj or obj[20:22] != (CONTENT_START, CONTENT_END):
            continue
        table = numbers(take(obj[31], 1024))
        row = {"read_method": hex(obj[4]), "start": obj[20], "end": obj[21],
               "buffer_size": obj[1] - obj[8], "word_80": obj[32] & 65535,
               "field_84": obj[33], "field_88": obj[34], "offsets": list(table)}
        if len(table) == 256 and max(table) < 1 << 20:
            row["table_head"] = take(obj[30], 96).hex()
            row["sample_slice"] = take(obj[30] + table[0xd5], 32).hex()
        report["files"].append(row)
    # Match the DICTID in the unmasked article's RFC 1950 header before retaining
    # any preset. The 32,000-byte descriptor is the candidate dictionary length.
    wanted = 0x3535f943
    found = {}
    checked = 0
    for lo, hi in ranges:
        while hi - lo >= 32000 and checked < LIMIT:
            size = min(1 << 20, hi - lo)
            block = take(lo, size)
            checked += size
            lo += size - 31999
            if not block:
                continue
            value = zlib.adler32(block[:32000])
            a, b = value & 65535, value >> 16
            for i in range(len(block) - 31999):
                if a == (wanted & 65535) and b == (wanted >> 16):
                    preset = block[i:i + 32000]
                    if zlib.adler32(preset) == wanted:
                        found[hashlib.sha256(preset).hexdigest()] = preset
                if i + 32000 == len(block):
                    break
                a = (a - block[i] + block[i + 32000]) % 65521
                b = (b - 32000 * block[i] + a - 1) % 65521
    report["dictionary_matches"] = list(found)
    if len(found) == 1:
        preset = next(iter(found.values()))
        report["dictionary_head"] = preset[:32].hex()
        (ROOT / "results/step44_preset.bin").write_bytes(preset)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int)
    args = parser.parse_args()
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    open_process = api(kernel, "OpenProcess", wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
    close = api(kernel, "CloseHandle", wt.BOOL, wt.HANDLE)
    path_of = api(kernel, "QueryFullProcessImageNameW", wt.BOOL, wt.HANDLE, wt.DWORD,
                  wt.LPWSTR, ct.POINTER(wt.DWORD))
    process = open_process(0x410, False, args.pid)
    if not process:
        raise ct.WinError(ct.get_last_error())
    try:
        path = ct.create_unicode_buffer(32768)
        length = wt.DWORD(len(path))
        if not path_of(process, 0, path, ct.byref(length)) or Path(path.value).resolve() != ORIGINAL:
            raise ValueError("Only the original installation is supported")
        with ORIGINAL.open("rb") as source:
            digest = hashlib.sha256(source.read(5324289)).hexdigest()
        if digest != "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d":
            raise ValueError("Unexpected original binary")
        report = article_data(kernel, process)
        (ROOT / "results/step44_buffers.json").write_text(json.dumps(report, indent=2) + "\n")
        for row in report["files"]:
            row.pop("offsets")
        print(json.dumps(report))
    finally:
        close(process)


if __name__ == "__main__":
    main()
