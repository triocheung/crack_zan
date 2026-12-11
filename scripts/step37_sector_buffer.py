"""Build a cautious summary of the bounded Step 37 Ghidra export."""
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GHIDRA_PATH = ROOT / "results" / "step37_ghidra.json"
OUTPUT_PATH = ROOT / "results" / "step37_sector_buffer.json"


def build_report(source):
    windows = source["actual_disassembly_windows"]
    incoming = {
        row["target"]: row["existing_listing_references"]
        for row in source["existing_listing_incoming_references"]
    }
    indexed_windows = []
    for window in windows:
        rows = window["instructions"]
        addresses = {row["address"] for row in rows}
        predecessors = {address: [] for address in addresses}
        for row in rows:
            for target in row.get("flow_targets", []):
                if target in predecessors:
                    predecessors[target].append({
                        "from": row["address"],
                        "kind": row["flow_type"],
                        "bytes": row["bytes"],
                    })
            fallthrough = row.get("fallthrough")
            if fallthrough in predecessors:
                predecessors[fallthrough].append({
                    "from": row["address"],
                    "kind": "fallthrough",
                    "bytes": row["bytes"],
                })
        indexed_windows.append({
            **window,
            "in_window_predecessors": predecessors,
        })

    call_edges_by_source = {}
    for window in indexed_windows:
        for instruction in window["instructions"]:
            if instruction["flow_type"] == "UNCONDITIONAL_CALL":
                call_edges_by_source[instruction["address"]] = {
                    "source": instruction["address"],
                    "bytes": instruction["bytes"],
                    "target": instruction["flow_targets"][0]
                    if instruction["flow_targets"] else None,
                    "target_incoming_references": incoming.get(
                        instruction["flow_targets"][0], []
                    ) if instruction["flow_targets"] else [],
                }
    call_edges = list(call_edges_by_source.values())

    recovered_candidates = source["bounded_recovered_candidate_functions"]
    candidate_calls = []
    for candidate in recovered_candidates:
        function = candidate.get("function", {})
        for instruction in function.get("disassembly", []):
            if instruction["flow_type"] == "UNCONDITIONAL_CALL":
                candidate_calls.append({
                    "candidate_function": candidate["candidate_entry"],
                    "source": instruction["address"],
                    "bytes": instruction["bytes"],
                    "target": instruction["flow_targets"][0]
                    if instruction["flow_targets"] else None,
                })

    return {
        "step": 37,
        "part": "B",
        "classification": "B2",
        "analysis_copy_sha256": source["analysis_copy_sha256"],
        "image_base": source["image_base"],
        "text_scope": source["text_scope"],
        "method": source["method"],
        "requested_and_resolved_candidates": [
            {
                "requested": row["requested"],
                "resolved": row["resolved"],
                "raw_bytes": row["bytes"],
                "preexisting_containing_function": row.get(
                    "preexisting_containing_function"
                ),
                "preexisting_listing_neighborhood": row[
                    "existing_listing_neighborhood"
                ],
            }
            for row in source["candidate_addresses"]
        ],
        "candidate_entry_evidence": {
            "preexisting_incoming_references": incoming,
            "selected_entry_candidates": source[
                "referenced_prologue_candidates_selected"
            ],
            "recovered_candidate_functions": len(
                recovered_candidates
            ),
            "direct_rel32_transfers_to_candidate_neighborhood": [
                row for row in source[
                    "raw_rel32_transfers_to_candidate_neighborhood"
                ] if row["verified_instruction_boundary"]
            ],
            "raw_rel32_scan_candidates_unverified_count": sum(
                not row["verified_instruction_boundary"]
                for row in source[
                    "raw_rel32_transfers_to_candidate_neighborhood"
                ]
            ),
        },
        "disassembly_windows_with_control_flow": indexed_windows,
        "verified_direct_calls": call_edges,
        "candidate_function_call_edges": candidate_calls,
        "recovered_candidate_functions": recovered_candidates,
        "decompiler_results": [
            {
                "candidate_entry": candidate["candidate_entry"],
                "body": candidate.get("function", {}).get("body"),
                "signature": candidate.get("function", {}).get("inferred_signature"),
                "pseudocode": candidate.get("function", {}).get("pseudocode"),
                "decompiler_message": candidate.get("function", {}).get(
                    "decompiler_message"
                ),
            }
            for candidate in recovered_candidates
        ] + source["decompiled_existing_helpers"],
        "findings": {
            "candidate_function_boundaries": (
                "The 00446A49 fragment is contained by the transiently recovered "
                "entry candidate 004469F6, with a coherent prologue, switch "
                "body, epilogues and RET instructions. The 00446C90 fragment "
                "is contained by entry candidate 00446C60 (bytes "
                "568b742408), whose bounded body returns at 00446D40 and "
                "00446D46. Candidate 00446C60 has no verified direct caller "
                "in the available instruction-boundary evidence."
            ),
            "sector_arithmetic": (
                "At 00446CD7..00446CE2, EDI is copied to EAX; CDQ sign-extends "
                "the signed value into EDX; AND EDX,0x1FF creates a correction "
                "of 0 or 511; adding it before SAR EAX,9 implements signed "
                "floor division by 512, not a low-bit remainder or direct "
                "round-down operation."
            ),
            "buffer_subrange": (
                "The success path at 00446CF6..00446D00 computes "
                "[ESI+0x20]-[ESI+0x48]+EDI and stores it at [ESI+8]. "
                "The surrounding comparisons use [ESI+0x48], [ESI], "
                "[ESI+0x20], [ESI+0x50], and [ESI+0x54], but field meanings "
                "and ownership are not independently established."
            ),
            "other_candidate": (
                "00446A49 stores EAX shifted left by nine into [ESI+0x48] "
                "and initializes other ESI-relative fields. It is an "
                "instruction fragment, not a verified function entry or "
                "proven partner of the 00446C90 fragment."
            ),
            "component_ownership": (
                "The fragments are consistent with sector/subrange buffer "
                "management in the bounded entry candidate 00446C60. Its "
                "ordinary caller, file handle, DAT read destination, cache "
                "allocation lifecycle, and article-selection relationship "
                "remain unverified."
            ),
            "decompiler_boundary_warning": (
                "The 004469F6 decompiler reconstruction names a call to "
                "00446C60, but the recovered function body's complete "
                "instruction listing contains no direct CALL to that address. "
                "This pseudo-call is not accepted as a verified caller edge."
            ),
            "dispatch_limit": (
                "00446CE7 directly calls 00447490; 00447490 is an indirect "
                "JMP through [00D8F264]. Its target was not followed."
            ),
        },
        "unresolved": [
            "Verified direct callers of 00446C60 and its relation to 00470F5E",
            "ESI object type, field definitions, allocation and lifetime",
            "Whether the fragments serve DAT, another file, or memory-stream access",
            "Whether the sector helper reaches the 00470F5E read path",
            "The destination of the 00D8503C and 00D8F264 indirect jumps",
        ],
    }


def main():
    source = json.loads(GHIDRA_PATH.read_text(encoding="utf-8"))
    report = build_report(source)
    OUTPUT_PATH.write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "classification": report["classification"],
        "windows": len(report["disassembly_windows_with_control_flow"]),
        "verified_calls": report["verified_direct_calls"],
        "output": str(OUTPUT_PATH),
    }, indent=2))


if __name__ == "__main__":
    main()
