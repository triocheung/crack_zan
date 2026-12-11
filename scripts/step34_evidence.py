"""Consolidate focused Step 34 article-object provenance evidence."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
RESULTS = ROOT / "results"
IMAGE = ROOT / ".step30" / "zan-analysis.exe"


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def map_address(address, blocks):
    value = int(address, 16)
    for block in blocks:
        start = int(block["start"], 16)
        end = int(block["end"], 16)
        if start <= value <= end:
            return block["name"]
    return "unmapped"


def main():
    expected = json.loads((RESULTS / "step28_address_mapping.json").read_text(
        encoding="utf-8"))["sha256"]
    hashes = {name: digest(REPO / name) for name in expected}
    if hashes != expected:
        raise ValueError("Original file hash differs")
    hashes["zan-analysis.exe"] = digest(IMAGE)
    if hashes["zan-analysis.exe"] != "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7":
        raise ValueError("Unexpected analysis copy")

    ghidra = json.loads((RESULTS / "step34_ghidra.json").read_text(encoding="utf-8"))
    pointer = ghidra["00422100_indirect_pointer"][0]
    targets = []
    for target in pointer["little_endian_dwords"]:
        targets.append({
            "address": target,
            "memory_block": map_address(target, ghidra["memory_blocks"]),
        })

    primary = {row["entry"]: row for row in ghidra["primary_functions"] if "entry" in row}
    report = {
        "decision": "C",
        "outcome": "C",
        "sha256": hashes,
        "ghidra": "step34_ghidra.json",
        "ghidra_log": "step34_ghidra.log",
        "regression_log": "step34_regression.log",
        "new_decompression_trials": 0,
        "address_resolution": {
            "image_base": ghidra["image_base"],
            "language": ghidra["original_language"],
            "records": ghidra["address_validation"],
            "call_site": ghidra["0041a15c_call_to_00422100"],
        },
        "00422100": {
            "classification": "indirect thunk",
            "confirmed": [
                "mapped at 00422100 in the .text block",
                "six-byte body is JMP [00D8BC84]",
                "decompiled tail through 00421EB6 calls it",
                "its return is passed to 00421EB0 by the fallback path",
            ],
            "not_confirmed": [
                "allocation",
                "source buffer producer",
                "stored payload retrieval",
                "article text construction",
                "DAT offset use",
                "transformation or decoding",
            ],
            "indirect_pointer": {
                "address": pointer["address"],
                "bytes": pointer["bytes"],
                "targets": targets,
            },
        },
        "0041a15c": {
            "classification": "object/text fallback lookup",
            "confirmed": [
                "allocates a 256-byte stack lookup buffer",
                "looks up param_2 in param_1[0x38]",
                "normalizes param_2 through 0041D7C0",
                "copies normalized text via 0041D850",
                "calls the 00422100/00421EB6 chain on fallback",
            ],
            "not_confirmed": [
                "ownership of the returned content",
                "generation of stored article bytes",
                "markup processing",
                "DAT transformation",
            ],
            "exact_instruction": ghidra["0041a15c_call_to_00422100"],
        },
        "00470f5e": {
            "classification": "generic ordinary file/text conversion",
            "confirmed": [
                "computes CRT-style text conversion state",
                "mutates CR/LF and text-mode control bytes",
                "uses 004DFDE0 handle state",
                "returns produced character count",
            ],
            "article_relationship": "none verified",
        },
        "article_relationship": {
            "zampillare_frame": "101992",
            "zampillare_frame_offset": 470247094,
            "stored_payload_bytes": 534,
            "annotated_markup_bytes": 1540,
            "rendered_markup_bytes": 1216,
            "libro_first_frame_offset": 447437121,
            "libro_rendered_bytes": 9818,
            "verified_links": [],
        },
        "compression_relationship": {
            "0044d0e0_verified": True,
            "00457d40_verified": True,
            "00422100_to_inflate": "none verified",
            "0041a15c_to_inflate": "none verified",
            "00470f5e_to_article_payload": "none verified",
        },
        "stop_reason": [
            "00422100 is only an indirect thunk.",
            "Its pointer table includes addresses outside the ordinary .text block.",
            "Following that table would require protected/inaccessible component analysis.",
            "No writer, DAT offset, frame ordinal or cache-field source was established.",
            "No generic conversion instruction was mistaken for article decoding.",
        ],
        "highest_information_alternative": "Trace 00470F5E back to 0044D0E0 callback/refill ownership or trace the actual DAT cache read from the Procmon/ordinary file-reading side.",
        "next_experiment": "Correlate a captured ReadFile/00470F5E buffer with exact zampillare frame bytes before tracing backward to the function that fills that buffer.",
        "primary_pseudocode": {
            "0041a15c": primary["0041a15c"].get("pseudocode"),
            "00422100": primary["00422100"].get("pseudocode"),
            "00421eb6": next((row.get("pseudocode") for row in ghidra["primary_functions"]
                              if row.get("entry") == "00421eb6"), None),
        },
    }
    (RESULTS / "step34_article_object_provenance.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")

    test = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover",
         "-s", str(ROOT / "tests"), "-v"],
        cwd=ROOT, capture_output=True, text=True)
    log = test.stdout + test.stderr
    (RESULTS / "step34_regression.log").write_text(log, encoding="utf-8")
    if test.returncode != 0:
        raise RuntimeError("Step 34 regression suite failed")

    print(json.dumps({
        "decision": "C",
        "pointer_targets": targets,
        "sha256": hashes,
    }, indent=2))


if __name__ == "__main__":
    main()
