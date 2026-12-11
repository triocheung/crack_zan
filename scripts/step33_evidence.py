"""Consolidate the Step 33 ordinary text-buffer ownership evidence."""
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


def main():
    expected = json.loads((RESULTS / "step28_address_mapping.json").read_text(
        encoding="utf-8"))["sha256"]
    hashes = {name: digest(REPO / name) for name in expected}
    if hashes != expected:
        raise ValueError("Original file hash differs")
    hashes["zan-analysis.exe"] = digest(IMAGE)
    if hashes["zan-analysis.exe"] != "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7":
        raise ValueError("Unexpected analysis copy")

    ghidra = json.loads((RESULTS / "step33_ghidra.json").read_text(encoding="utf-8"))
    functions = {row["entry"]: row for row in ghidra["functions"] if "entry" in row}

    def pseudocode(address):
        return functions.get(address, {}).get("pseudocode", "")

    wrapper = functions["00421e90"]
    indirect = functions["00421eb0"]
    nested_lookup = functions["0041c230"]
    fallback_lookup = functions["0041c2d0"]
    object_lookup = functions["0041a15c"]

    classifications = {
        "00421e90": {
            "confirmed": ["forwarding wrapper"],
            "not_confirmed": ["buffer allocation", "buffer ownership", "text copying",
                              "character conversion", "markup processing", "DAT decoding"],
            "evidence": "MOV arguments; CALL 00421EB0; RET",
        },
        "00421eb0": {
            "confirmed": ["indirect application dispatch"],
            "not_confirmed": ["specific target implementation", "buffer ownership"],
            "evidence": "JMP [00D88FF8]",
            "table_targets": ["0041A15C", "0041BF5E", "00578718", "004DFFD4"],
        },
        "0041c230": {
            "confirmed": ["nested named-field lookup", "returned-text reference",
                          "optional fallback callback"],
            "not_confirmed": ["buffer allocation", "text copying", "character conversion",
                              "markup processing", "stored-payload decoding"],
            "evidence": pseudocode("0041c230"),
        },
        "0041c2d0": {
            "confirmed": ["named lookup wrapper", "fallback argument return"],
            "not_confirmed": ["allocation", "copying", "markup processing", "DAT decoding"],
            "evidence": pseudocode("0041c2d0"),
        },
        "0041a15c": {
            "confirmed": ["object-text lookup", "object fallback lookup"],
            "not_confirmed": ["article payload decoding", "buffer ownership",
                              "character conversion", "markup processing"],
            "evidence": pseudocode("0041a15c"),
        },
    }

    report = {
        "outcome": "B",
        "decision": "B",
        "sha256": hashes,
        "ghidra": "step33_ghidra.json",
        "ghidra_log": "step33_ghidra.log",
        "new_decompression_trials": 0,
        "classifications": classifications,
        "text_representation": {
            "confirmed": ["named field lookup", "object-text lookup", "ordinary markup dispatch compatible"],
            "not_verified": ["annotated versus rendered provenance", "plain-text versus text-object storage",
                             "DAT article payload producer", "exact producer/consumer boundary"],
            "saved_samples": {
                "zampillare_annotated_bytes": 1540,
                "zampillare_rendered_bytes": 1216,
                "libro_rendered_bytes": 9818,
                "relation": "Downstream annotation-removal relationship is saved and verified; this component does not establish that relation.",
            },
        },
        "compression_relationship": {
            "direct_verified": False,
            "indirect_verified": False,
            "ordinary_text_to_inflate_xrefs": [],
            "inflate_wrapper": "0044D0E0",
            "text_lookup": ["00421E90", "00421EB0", "0041C230", "0041C2D0", "0041A15C"],
            "zlib_note": "Absence of direct references does not establish an indirect relationship; no ordinary indirect edge was found in this bounded static pass.",
        },
        "architecture": {
            "stored_container": "ZING2008.DAT",
            "navigation": "sparse/dense lexical structures",
            "encoded_article_payload": "unidentified",
            "ordinary_lookup": ["0041C230", "0041C2D0", "00421E90", "00421EB0", "0041A15C"],
            "downstream_markup_dispatch": ["00404634", "00404651", "004179F0", "00419E50"],
            "inflate_capability": ["0044D0E0", "00457D40", "00458170"],
            "verified_edge_to_stored_payload": False,
        },
        "decision_basis": [
            "00421E90 is confirmed as a forwarding wrapper.",
            "00421EB0 is confirmed as an indirect dispatch through 00D88FF8.",
            "0041C230 is confirmed to perform nested named-field lookup and may invoke param1[2].",
            "0041C2D0 returns a fallback on lookup failure.",
            "0041A15C performs direct object-field lookup, then calls 00422100 and dispatches 00421EB0 on fallback.",
            "No allocation, copy, character conversion or markup processing instruction was established in 00421E90/00421EB0.",
            "No direct or bounded indirect ordinary xref connects this text lookup chain to 0044D0E0.",
        ],
        "regression_log": "step33_regression.log",
    }
    (RESULTS / "step33_text_buffer_ownership.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")

    test = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover",
         "-s", str(ROOT / "tests"), "-v"],
        cwd=ROOT, capture_output=True, text=True)
    log = test.stdout + test.stderr
    (RESULTS / "step33_regression.log").write_text(log, encoding="utf-8")
    if test.returncode != 0:
        raise RuntimeError("Step 33 regression suite failed")

    print(json.dumps({"decision": "B",
                      "classification": report["classifications"],
                      "sha256": hashes}, indent=2))


if __name__ == "__main__":
    main()
