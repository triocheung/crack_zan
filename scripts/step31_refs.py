"""Find candidate direct calls, jumps and absolute pointers in ordinary PE sections."""
import json
import re
import struct
import sys
from pathlib import Path

BASE = 0x400000
ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / ".step30/zan-analysis.exe"


def scan(targets):
    found = {hex(t): [] for t in targets}
    with IMAGE.open("rb") as f:
        f.seek(0x3c)
        pe, = struct.unpack("<I", f.read(4))
        f.seek(pe + 6)
        count, = struct.unpack("<H", f.read(2))
        f.seek(pe + 20)
        opt, = struct.unpack("<H", f.read(2))
        f.seek(pe + 24 + opt)
        sections = [struct.unpack("<8sIIII16x", f.read(40)) for _ in range(count)]
        for name, _, rva, size, offset in sections:
            name = name.rstrip(b"\0").decode()
            if name not in (".text", ".rdata", ".data"):
                continue
            f.seek(offset)
            data = f.read(size)
            start = BASE + rva
            for t in targets:
                for m in re.finditer(re.escape(struct.pack("<I", t)), data):
                    found[hex(t)].append([name, hex(start + m.start()), "abs32"])
            if name == ".text":
                for m in re.finditer(rb"[\xe8\xe9]", data[:-4]):
                    i = m.start()
                    dest = start + i + 5 + struct.unpack_from("<i", data, i + 1)[0]
                    if dest in targets:
                        found[hex(dest)].append([name, hex(start + i), m.group().hex()])
    return found


if __name__ == "__main__":
    print(json.dumps(scan({int(arg, 16) for arg in sys.argv[1:]}), indent=2))
