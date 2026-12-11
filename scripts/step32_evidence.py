"""Build and validate the Step 32 static markup-provenance evidence."""
import hashlib
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
RESULTS = ROOT / "results"
IMAGE = ROOT / ".step30/zan-analysis.exe"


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

    ghidra = json.loads((RESULTS / "step32_ghidra.json").read_text(
        encoding="utf-8"))
    containing = ghidra.get("containing_function_entry")
    candidates = ghidra.get("candidate_containing_functions", [])
    matched_candidates = [
        row for row in candidates
        if row.get("contains_00404634") or row.get("contains_00404651")
    ]
    containing_candidate = matched_candidates[0]["entry"] if matched_candidates else None

    pseudocode = ghidra["containing_function"].get("pseudocode", "")
    if "FUN_0044d0e0" in pseudocode or "0044d0e0" in pseudocode:
        inflate_link = "containing-function text references the streaming wrapper"
    elif ghidra["step32_to_inflate_transfers"]:
        inflate_link = "verified direct transfer in containing function"
    elif ghidra["inflate_references_in_containing_function"]:
        inflate_link = "verified reference in containing function"
    else:
        inflate_link = "no verified relationship in containing function"

    helpers = ghidra.get("ordinary_helper_functions", [])
    helper_by_entry = {row.get("entry"): row for row in helpers}
    call419 = helper_by_entry.get("00419e50", {})
    call179 = helper_by_entry.get("004179f0", {})
    lookup219 = helper_by_entry.get("00421e90", {})
    lookup1c2 = helper_by_entry.get("0041c2d0", {})

    report = {
        "outcome": "provenance investigation",
        "sha256": hashes,
        "ghidra": "step32_ghidra.json",
        "ghidra_full_auto": "step32_ghidra_full.json",
        "ghidra_full_auto_log": "step32_ghidra_full.log",
        "containing_function": containing,
        "containing_function_candidate": containing_candidate,
        "candidate_containing_functions": candidates,
        "target_instructions": {
            "00404634": ghidra["target_00404634_instruction"],
            "00404651": ghidra["target_00404651_instruction"],
        },
        "containing_function_signature": ghidra["containing_function"].get(
            "inferred_signature") if ghidra["containing_function"] else None,
        "containing_function_parameters": ghidra["containing_function"].get(
            "high_level_parameters", []) if ghidra["containing_function"] else [],
        "containing_function_callers": ghidra["containing_function"].get(
            "calling_functions", []) if ghidra["containing_function"] else [],
        "containing_function_callees": ghidra["containing_function"].get(
            "called_functions", []) if ghidra["containing_function"] else [],
        "inflate_relationship": inflate_link,
        "step32_to_inflate_transfers": ghidra["step32_to_inflate_transfers"],
        "inflate_references_in_containing_function":
            ghidra["inflate_references_in_containing_function"],
        "known_literals": ghidra["known_literals"],
        "ebx_origin_evidence": {
            "dispatch_instruction": "0040449b CALL 00421e90; 004044a0 MOV EBX,EAX",
            "lookup_wrapper": lookup219,
            "text_lookup_helper": lookup1c2,
            "disassembly": ghidra["windows"],
        },
        "ordinary_helper_functions": {
            "004179f0": call179,
            "00419e50": call419,
            "00421e90": lookup219,
            "0041c2d0": lookup1c2,
        },
        "buffer_classification": {
            "markup_compatible": True,
            "annotated_markup_verified": False,
            "rendered_markup_verified": False,
            "verified_origin": "No runtime producer or DAT handoff was verified; EBX is a text lookup result in the ordinary candidate function",
        },
        "new_ghidra_log": "step32_ghidra.log",
        "regression_log": "step32_regression.log",
    }
    (RESULTS / "step32_markup_provenance.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")

    test = subprocess.run(
        [__import__("sys").executable, "-B", "-m", "unittest",
         "discover", "-s", str(ROOT / "tests"), "-v"],
        cwd=ROOT, capture_output=True, text=True)
    log = test.stdout + test.stderr
    (RESULTS / "step32_regression.log").write_text(log, encoding="utf-8")
    if test.returncode != 0:
        raise RuntimeError("Step 32 regression suite failed")

    print(json.dumps({
        "containing_function": containing,
        "inflate_relationship": inflate_link,
        "sha256": hashes,
    }, indent=2))


if __name__ == "__main__":
    main()
