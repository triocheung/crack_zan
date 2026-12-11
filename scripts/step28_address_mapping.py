"""Map the two captured application frames using only saved evidence and PE headers."""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".step27_deps"))
from procmon_parser import ProcmonLogsReader


def main():
    results = ROOT / "results"
    checkpoint = json.loads((results / "step27_runtime_stacks.json").read_text("utf-8"))
    hashes = {}
    for name, expected in checkpoint["sha256_after"].items():
        digest = hashlib.sha256()
        with (ROOT.parent / name).open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
        hashes[name] = digest.hexdigest()
        if hashes[name] != expected:
            raise ValueError(f"Original changed: {name}")

    exe = ROOT.parent / "zan.exe"
    sample = checkpoint["stack_csvs"]["zampillare1.CSV"]
    modules = {}
    for name, capture in checkpoint["captures"].items():
        with (ROOT / "PML" / name).open("rb") as source:
            images = {(m.base_address, m.size) for p in ProcmonLogsReader(source).processes()
                      if p.pid == 20440 for m in p.modules if Path(m.path) == exe}
        (base, size), = images
        if any(r["stack_addresses"] != sample["addresses"] for r in capture["reads"]):
            raise ValueError("Stack differs from the symbolized reference")
        modules[name] = {"base": base, "size": size, "reads": len(capture["reads"])}
    (base, size), = {(m["base"], m["size"]) for m in modules.values()}

    with exe.open("rb") as source:
        source.seek(0x3c)
        source.seek(int.from_bytes(source.read(4), "little"))
        signature, machine, count, _, _, _, opt_size, _ = struct.unpack("<4sHHIIIHH", source.read(24))
        opt = source.read(opt_size)
        if (signature, machine, opt[:2]) != (b"PE\0\0", 0x14c, b"\x0b\x01"):
            raise ValueError("Expected x86 PE32")
        preferred, = struct.unpack_from("<I", opt, 28)
        entry, = struct.unpack_from("<I", opt, 16)
        if size != struct.unpack_from("<I", opt, 56)[0]:
            raise ValueError("Loaded and header image sizes disagree")
        sections = [struct.unpack("<8sIIII12xI", source.read(40)) for _ in range(count)]
        frames = []
        for module, label, va in zip(sample["modules"], sample["locations"], sample["addresses"]):
            if module != "zan.exe":
                continue
            rva = va - base
            if rva != int(label.split("+")[1], 16) or not 0 <= rva < size:
                raise ValueError(label)
            section, = [s for s in sections if s[2] <= rva < s[2] + s[1]]
            name, length, start, raw_size, raw_start, flags = section
            displacement = rva - start
            offset = None
            preceding = None
            window = None
            if displacement < raw_size:
                offset = raw_start + displacement
                if raw_start + raw_size > exe.stat().st_size:
                    raise ValueError("Invalid raw extent")
                before = min(displacement, 15)
                source.seek(offset - before)
                preceding = source.read(before).hex(" ")
                window = source.read(min(16, raw_size - displacement)).hex(" ")
            frames.append(dict(label=label, va=va, rva=rva, section=name.rstrip(b"\0").decode(),
                               section_start=start, section_end=start+length, flags=hex(flags),
                               section_raw_start=raw_start, section_raw_size=raw_size,
                               displacement=displacement, file_offset=offset, preceding_hex=preceding, sample_hex=window))
    report = dict(sha256=hashes, capture_modules=modules, preferred_base=preferred,
                  entry_rva=entry, frames=frames)
    (results / "step28_address_mapping.json").write_text(json.dumps(report, indent=2)+"\n", "utf-8")


if __name__ == "__main__":
    main()
