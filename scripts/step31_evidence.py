"""Consolidate the focused Ghidra evidence and independent DAT resource controls."""
import hashlib
import json
from pathlib import Path

from step31_refs import IMAGE, ROOT, scan

RESULTS = ROOT / "results"


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main():
    expected = json.loads((RESULTS / "step28_address_mapping.json").read_text())["sha256"]
    hashes = {name: digest(ROOT.parent / name) for name in expected}
    if hashes != expected:
        raise ValueError("Original file hash differs")
    hashes["zan-analysis.exe"] = digest(IMAGE)
    if hashes["zan-analysis.exe"] != "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7":
        raise ValueError("Unexpected analysis copy")
    inventory = json.loads((RESULTS / "step31_ghidra.json").read_text())
    if len(inventory["functions"]) != 7 or not all(f.get("pseudocode") for f in inventory["functions"]):
        raise ValueError("Incomplete Ghidra export")

    tags = ("@BMP:@", "@BMP:#", "@BMPZ:@")
    controls = []
    with (ROOT.parent / "ZING2008.DAT").open("rb") as f:
        for r in json.loads((RESULTS / "step19_sections.json").read_text())["descriptors"]:
            if r["role"] not in ("BMP", "TrueType SFNT", "cdBook interface INF", "RIFF/WAVE"):
                continue
            f.seek(r["start"])
            body = f.read(r["bytes"])
            item = {k: r[k] for k in ("bank", "slot", "role", "start", "bytes")}
            item["prefix_hex"] = body[:12].hex()
            if r["role"] == "cdBook interface INF":
                item["selector_counts"] = {tag: body.upper().count(tag.encode()) for tag in tags}
            controls.append(item)
        f.seek(250611306)
        record_size = int.from_bytes(f.read(4), "big")
        bitmap_prefix = f.read(12).hex()
        f.seek(470247094)
        header = f.read(6)
        payload = f.read(534)
    payload_hash = hashlib.sha256(payload).hexdigest()
    if payload_hash != "72e70b625aa3bc34339bad4f7c2b0d71664d2acf5d690dd6b092b2d5bc7151d6":
        raise ValueError("Unexpected article payload")
    references = scan({0x44da80, 0x40d580, 0x449670, 0x44d0e0, 0x457d40,
                       0x4a3864, 0x4a386c, 0x4a3874, 0x458170, 0x457c30, 0x470f5e,
                       0x4a1a0c, 0x4a1ba0, 0x4a1b9c, 0x4a1ba4})
    (RESULTS / "step31_reference_candidates.json").write_text(
        json.dumps(references, indent=2) + "\n", encoding="utf-8")
    classifications = {
        "00457d40": "zlib inflate interface, source and state-machine match",
        "00457c30": "inflateInit2_ interface, major version and sizeof(z_stream) checks",
        "00458170": "inflateSetDictionary interface, dictionary checksum and window setup",
        "0044d0e0": "callback-fed inflate reader, application context and output span",
        "0041d920": "NUL-terminated prefix comparison for resource selectors",
        "0045b230": "Adler-32 checksum used by dictionary setter",
        "0044da80": "forwards owner+0x1c context, destination, requested length",
    }
    report = dict(outcome="C", sha256=hashes, ghidra="step31_ghidra.json",
                  function_classifications=classifications, xrefs="step31_reference_candidates.json",
                  matched_chain=["0044da80", "0044d0e0", "00457d40"],
                  selector_paths={"@BMP:@": "0040e746 -> 00449940",
                                  "@BMP:#": "0040e7ce -> 00449940",
                                  "@BMPZ:@": "0040e884 -> 00449b40"},
                  resources=controls, slot9_control={"file_offset": 250611306, "ordinal": 37,
                  "payload_bytes": record_size, "prefix_hex": bitmap_prefix},
                  article={"ordinal": 101992, "frame_offset": 470247094, "header_hex": header.hex(),
                  "payload_sha256": payload_hash, "payload_bytes": len(payload),
                  "prefix_hex": payload[:12].hex(), "annotated_bytes": 1540, "rendered_bytes": 1216},
                  missing_evidence=["resource tag or article frame bound to a wrapper context",
                                    "identified refill callback and consumed byte range for that object",
                                    "first-stage output and downstream consumer"],
                  new_decompression_trials=0, regression_log="step31_regression.log")
    (RESULTS / "step31_compression_dataflow.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print({tag: sum(r.get("selector_counts", {}).get(tag, 0) for r in controls) for tag in tags})


if __name__ == "__main__":
    main()
