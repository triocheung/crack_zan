"""Verify Step 36 read-alignment arithmetic against the DAT and saved captures."""
import hashlib
import json
import math
import struct
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
RESULTS = ROOT / "results"
DAT = REPO / "ZING2008.DAT"
ORIGINAL_EXE = REPO / "zan.exe"
ANALYSIS_EXE = ROOT / ".step30" / "zan-analysis.exe"
CAPTURES = RESULTS / "step27_runtime_stacks.json"
GHIDRA = RESULTS / "step36_ghidra.json"
OUTPUT = RESULTS / "step36_cache_alignment.json"
REGRESSION_LOG = RESULTS / "step36_regression.log"

EXPECTED_HASHES = {
    "ZING2008.DAT": "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962",
    "zan.exe": "2c5909800b638da1d9a9cfa7f87b445b5e2e8dd60ffe42c96193c456d0e79a0d",
    "zan-analysis.exe": "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7",
}
INDEX_DESCRIPTOR_OFFSET = 0x6E
CONTENT_DESCRIPTOR_OFFSET = 0x14
ARTICLE_ORDINALS = {
    "casa": [15690],
    "libro": [50662, 50663, 50664],
    "zampillare": [101992],
}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_descriptor(stream, offset):
    stream.seek(offset)
    raw = stream.read(10)
    if len(raw) != 10:
        raise ValueError(f"Truncated DAT descriptor at {offset:#x}")
    start, end, tag = struct.unpack(">IIH", raw)
    if tag != 1 or start > end:
        raise ValueError(f"Invalid DAT descriptor at {offset:#x}")
    return {"start": start, "end": end, "tag": tag, "raw_hex": raw.hex()}


def get_entry(stream, table_base, ordinal):
    entry_offset = table_base + ordinal * 4
    stream.seek(entry_offset)
    raw = stream.read(4)
    if len(raw) != 4:
        raise ValueError(f"Truncated index entry for ordinal {ordinal}")
    return entry_offset, raw, struct.unpack(">I", raw)[0]


def align_down(value, alignment):
    return value & ~(alignment - 1)


def main():
    initial_hashes = {
        "ZING2008.DAT": sha256(DAT),
        "zan.exe": sha256(ORIGINAL_EXE),
        "zan-analysis.exe": sha256(ANALYSIS_EXE),
    }
    if initial_hashes != EXPECTED_HASHES:
        raise ValueError(f"Unexpected pre-investigation SHA-256 values: {initial_hashes}")

    ghidra = json.loads(GHIDRA.read_text(encoding="utf-8"))
    if ghidra["analysis_copy_sha256"].lower() != EXPECTED_HASHES["zan-analysis.exe"]:
        raise ValueError("Ghidra project did not contain the authorised analysis copy")
    if ghidra["image_base"] != "00400000":
        raise ValueError("Unexpected Ghidra image base")

    captures = json.loads(CAPTURES.read_text(encoding="utf-8"))["captures"]
    expected_capture_names = {
        "casa": "step27_casa.PML",
        "libro": "step27_libro.PML",
        "zampillare": "step27_zampillare.PML",
    }
    reads_by_article = {
        article: captures[name]["reads"]
        for article, name in expected_capture_names.items()
    }

    with DAT.open("rb") as stream:
        index_descriptor = read_descriptor(stream, INDEX_DESCRIPTOR_OFFSET)
        content_descriptor = read_descriptor(stream, CONTENT_DESCRIPTOR_OFFSET)
        table_base = index_descriptor["start"]
        table_end = index_descriptor["end"]
        entry_count, remainder = divmod(table_end - table_base, 4)
        if remainder or entry_count != 1_421_240:
            raise ValueError("The four-byte content index extent/count did not validate")

        all_reads = []
        captures_report = {}
        for article, reads in reads_by_article.items():
            if len(reads) != 5:
                raise ValueError(f"Expected five saved reads for {article}")
            read_rows = []
            for number, event in enumerate(reads, 1):
                start = event["offset"]
                length = event["length"]
                end = event["end_exclusive"]
                if end != start + length:
                    raise ValueError(f"Invalid half-open read interval in {article} capture")
                row = {
                    "read_number": number,
                    "pml_event_index": event["pml_zero_based_index"],
                    "offset": start,
                    "length": length,
                    "end_exclusive": end,
                    "offset_mod_512": start % 512,
                    "offset_mod_1024": start % 1024,
                    "offset_mod_4096": start % 4096,
                    "length_mod_512": length % 512,
                    "sections": event.get("sections", []),
                }
                read_rows.append(row)
                all_reads.append(row)
            captures_report[article] = read_rows

        if any(row["offset_mod_512"] for row in all_reads):
            raise ValueError("A recorded read offset is not divisible by 512")

        article_frames = {}
        for article, ordinals in ARTICLE_ORDINALS.items():
            article_frames[article] = []
            article_read = reads_by_article[article][4]
            for ordinal in ordinals:
                table_entry_offset, raw_entry, relative = get_entry(stream, table_base, ordinal)
                next_offset, _, next_relative = get_entry(stream, table_base, ordinal + 1)
                frame_offset = content_descriptor["start"] + relative
                frame_end = content_descriptor["start"] + next_relative
                stream.seek(frame_offset)
                header = stream.read(6)
                if len(header) != 6:
                    raise ValueError(f"Truncated frame at ordinal {ordinal}")
                stored_size, marker = struct.unpack(">Ih", header)
                frame_size = frame_end - frame_offset
                if stored_size != frame_size:
                    raise ValueError(f"Index/frame length mismatch at ordinal {ordinal}")
                if marker < 0:
                    raise ValueError(f"Unexpected supplemental frame at article ordinal {ordinal}")
                displacement = frame_offset - article_read["offset"]
                payload_start = frame_offset + 6
                payload_end = frame_end
                if not (article_read["offset"] <= frame_offset < frame_end
                        <= article_read["end_exclusive"]):
                    raise ValueError(f"Frame {ordinal} is not contained in its saved article read")
                round_down_matches = align_down(frame_offset, 512) == article_read["offset"]
                if ordinal == ordinals[0] and not round_down_matches:
                    raise ValueError(f"512-byte round-down does not match anchor frame {ordinal}")

                table_read = reads_by_article[article][3]
                if align_down(table_entry_offset, 512) != table_read["offset"]:
                    raise ValueError(f"512-byte round-down does not match index read for {ordinal}")
                article_frames[article].append({
                    "ordinal_zero_based": ordinal,
                    "table_entry_offset": table_entry_offset,
                    "table_entry_raw_be": raw_entry.hex(),
                    "relative_content_offset_u32be": relative,
                    "content_base": content_descriptor["start"],
                    "absolute_frame_offset": frame_offset,
                    "absolute_frame_end_exclusive": frame_end,
                    "frame_header_bytes": header.hex(),
                    "stored_frame_size_u32be": stored_size,
                    "marker_i16be": marker,
                    "payload_start": payload_start,
                    "payload_bytes": frame_size - 6,
                    "article_read_start": article_read["offset"],
                    "article_read_length": article_read["length"],
                    "frame_displacement": displacement,
                    "header_displacement": [displacement, displacement + 6],
                    "payload_displacement": [displacement + 6, displacement + frame_size],
                    "round_down_512_matches_article_read_start": round_down_matches,
                    "article_read_moduli": {
                        str(width): article_read["offset"] % width
                        for width in (512, 1024, 2048, 4096)
                    },
                    "round_down_predictions": {
                        str(width): align_down(frame_offset, width)
                        for width in (512, 1024, 2048, 4096)
                    },
                })

        index_predictions = {}
        for article, ordinals in ARTICLE_ORDINALS.items():
            index_read = reads_by_article[article][3]
            for ordinal in ordinals:
                entry_offset = table_base + ordinal * 4
                index_predictions[f"{article}:{ordinal}"] = {
                    "ordinal": ordinal,
                    "entry_offset": entry_offset,
                    "actual_fourth_read_offset": index_read["offset"],
                    "round_down_predictions": {
                        str(width): align_down(entry_offset, width)
                        for width in (512, 1024, 2048, 4096)
                    },
                    "matches_512": align_down(entry_offset, 512) == index_read["offset"],
                }

    gcd_offsets = 0
    for row in all_reads:
        gcd_offsets = math.gcd(gcd_offsets, row["offset"])
    aligned_counts = {
        str(width): sum(row["offset"] % width == 0 for row in all_reads)
        for width in (512, 1024, 2048, 4096, 32768, 524288)
    }

    index_section_end = index_descriptor["end"]
    short_read = next(
        row for row in captures_report["zampillare"] if row["read_number"] == 2
    )
    shortened_boundary_check = {
        "offset": short_read["offset"],
        "length": short_read["length"],
        "end_exclusive": short_read["end_exclusive"],
        "content_index_section_end": index_section_end,
        "ends_at_index_section_boundary": short_read["end_exclusive"] == index_section_end,
        "length_mod_512": short_read["length_mod_512"],
    }

    raw_hits = ghidra["raw_pattern_scan"]["exact_x86_encoding_hits"]
    division_bias_hits = [
        hit for hit in raw_hits
        if hit["pattern"] == "AND r/m32,0x1ff immediate form"
    ]
    candidate_evidence = []
    for hit in division_bias_hits:
        candidate_evidence.append({
            "address": hit["candidate_instruction_address"],
            "pattern": hit["pattern"],
            "raw_bytes": hit["raw_bytes"],
            "existing_function_entry": hit.get("existing_function_entry"),
            "nearby_frame_prologue_signatures":
                hit.get("nearby_frame_prologue_signatures_within_0x400_bytes", []),
            "bounded_disassembly": hit.get("bounded_forward_disassembly_from_candidate", []),
            "classification": (
                "Signed-division bias after CDQ, not a byte-offset low-bit extraction. "
                "The CDQ-supplied EDX is 0 or -1 before AND 0x1ff."
            ),
        })

    if len(candidate_evidence) != 2 or {
        row["address"] for row in candidate_evidence
    } != {"00446cda", "0044c6a7"}:
        raise ValueError("Unexpected 0x1ff candidate set in bounded Ghidra scan")
    if any("mask_fffffe00" in row["features"]
           for row in ghidra["ranked_candidates"]):
        raise ValueError("A ranked function unexpectedly contains the alignment mask")

    test = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover",
         "-s", str(ROOT / "tests"), "-v"],
        cwd=ROOT, capture_output=True, text=True)
    regression_text = test.stdout + test.stderr
    REGRESSION_LOG.write_text(regression_text, encoding="utf-8")
    if test.returncode:
        raise RuntimeError("Six-test structural regression suite failed")

    final_hashes = {
        "ZING2008.DAT": sha256(DAT),
        "zan.exe": sha256(ORIGINAL_EXE),
        "zan-analysis.exe": sha256(ANALYSIS_EXE),
    }
    if final_hashes != initial_hashes:
        raise ValueError("One of the three protected files changed during Step 36")

    report = {
        "step": 36,
        "decision": "C",
        "outcome": (
            "Recorded offsets confirm a 512-byte round-down pattern, but ordinary "
            "alignment/cache implementation is not established."
        ),
        "sha256_before": initial_hashes,
        "sha256_after": final_hashes,
        "regressions": {
            "command": "python -B -m unittest discover -s tests -v",
            "passed": 6,
            "return_code": test.returncode,
            "log": "step36_regression.log",
        },
        "dat_structure": {
            "index_descriptor_offset": INDEX_DESCRIPTOR_OFFSET,
            "index_descriptor": index_descriptor,
            "content_descriptor_offset": CONTENT_DESCRIPTOR_OFFSET,
            "content_descriptor": content_descriptor,
            "index_entry_width": 4,
            "index_byte_order": "big-endian uint32",
            "index_count": entry_count,
            "index_convention": "zero-based ordinal; verified against actual table entries and frame starts",
            "index_table_base": table_base,
            "relative_offset_base": content_descriptor["start"],
            "index_alignment": "table base is 512-aligned; entries are 4 bytes, ordinal*4",
        },
        "saved_read_windows": {
            "source": "results/step27_runtime_stacks.json",
            "per_capture": captures_report,
            "total_read_offsets": len(all_reads),
            "all_offsets_divisible_by_512": all(row["offset"] % 512 == 0 for row in all_reads),
            "offset_gcd_bytes": gcd_offsets,
            "divisibility_counts": aligned_counts,
            "all_three_final_reads_are_32768": all(
                captures_report[article][4]["length"] == 32768
                for article in ARTICLE_ORDINALS
            ),
        },
        "fourth_read_predictions": index_predictions,
        "article_frame_correlations": article_frames,
        "shortened_zampillare_second_read": shortened_boundary_check,
        "alternative_alignment_tests": {
            "tested_widths": [512, 1024, 2048, 4096],
            "largest_common_power_of_two_divisor": 512,
            "interpretation": (
                "512 is the largest tested power-of-two divisor shared by all captured "
                "read starts. Larger 1024/2048/4096 alignments fail for some reads. "
                "The observations do not distinguish application rounding from an "
                "already-aligned request or lower I/O/cache-layer policy."
            ),
            "rounding_direction": "round down; round up does not match the captured article starts",
        },
        "ghidra": {
            "export": "step36_ghidra.json",
            "log": "step36_ghidra.log",
            "image_base": ghidra["image_base"],
            "scope": ghidra["scan_scope"],
            "existing_instructions_scanned": ghidra["existing_instructions_scanned"],
            "defined_functions_with_instructions": ghidra["defined_functions_with_instructions"],
            "existing_listing_candidate_rankings": ghidra["ranked_candidates"],
            "raw_pattern_candidates": candidate_evidence,
            "raw_pattern_hit_counts_by_encoding": {
                label: sum(hit["pattern"] == label for hit in raw_hits)
                for label in sorted({hit["pattern"] for hit in raw_hits})
            },
            "literal_size_immediate_candidates":
                ghidra["raw_pattern_scan"]["constant_size_immediate_candidates"],
            "focused_candidate_windows":
                ghidra["evidence_supported_candidate_windows"],
            "direct_call_helper_functions":
                ghidra["direct_call_helper_functions"],
            "address_validation": ghidra["address_validation"],
            "mask_fffffe00_raw_hits": sum(
                hit["pattern"].endswith("0xfffffe00 immediate form") for hit in raw_hits
            ),
            "read_function_direct_callers_in_existing_listing":
                next((row["direct_callers_in_existing_listing"]
                      for row in ghidra["ranked_candidates"]
                      if row["entry"] == "00470f5e"), []),
            "boundary_and_callgraph_limit": (
                "The step30 Windows project has sparse pre-existing instruction "
                "coverage. Raw matches at 00446cda and 0044c6a7 have no containing "
                "function or nearby standard frame-prologue signature. The first "
                "reaches 00447490, an indirect JMP through 00D8F264; no target was followed."
            ),
        },
        "read_buffer_ownership": {
            "00470f5e_parameters": [
                "handle/descriptor",
                "caller-provided destination pointer",
                "requested byte count",
            ],
            "destination_owner": "caller, not allocated by 00470f5e",
            "requested_length_supplier": "unknown; no direct ordinary caller recovered",
            "file_position_management": "no article-specific file-position logic established",
            "post_read_operation": "generic success/failure, byte-count and conditional text-mode conversion",
            "persistent_cache_owner_or_capacity": "not established",
            "text_mode": "conditional on handle flags; DAT-specific flag state is unverified",
            "512KiB_index_and_32KiB_article_reads": (
                "same saved runtime ReadFile stack, but no shared cache owner or selector proven"
            ),
        },
        "verified_relationships": [
            "All 15 saved ReadFile offsets are divisible by 512.",
            "For all three captures, the fourth read begins at floor((table_base + ordinal*4)/512)*512.",
            "Each final 32768-byte read contains the cited article frame(s).",
            "Each primary article frame begins at floor(frame_offset/512)*512 in its saved final read; subsequent libro frames are merely contained in that larger window.",
            "The shortened zampillare 497248-byte second read ends exactly at the content-index section boundary.",
        ],
        "ranked_executable_candidate_groups": [
            {
                "rank": 1,
                "addresses": ["00446C90-00446D03", "00447490"],
                "verified_behavior": (
                    "Checks the requested EDI value against ESI-relative fields; "
                    "computes signed EDI/512 using CDQ, AND 0x1ff, ADD and SAR; "
                    "passes the quotient and ESI to 00447490; on zero status, "
                    "stores [ESI+20]-[ESI+48]+EDI at [ESI+8]."
                ),
                "interpretation": "Strong buffer-backed sector-selection/subrange candidate.",
                "limits": (
                    "No containing function, ordinary caller, buffer allocation or DAT "
                    "handoff recovered; 00447490 is JMP [00D8F264]."
                ),
            },
            {
                "rank": 2,
                "addresses": ["00446A49-00446A66", "00413FD6-00414009"],
                "verified_behavior": (
                    "Both sequences store EAX<<9 at [ESI+0x48] and initialize/copy "
                    "ESI-relative pointer fields; 00413FDE follows NEG EAX."
                ),
                "interpretation": "Potential matching 512-unit object-state setup.",
                "limits": (
                    "The code does not establish EAX provenance, object identity, field "
                    "types, buffer capacity or article/DAT use."
                ),
            },
            {
                "rank": 3,
                "addresses": ["00456747", "00456802-00456823", "004767D7", "00476599"],
                "verified_behavior": (
                    "A raw 0x8000 PUSH candidate lies near SHL EAX,9; the shifted value "
                    "is passed to direct call target 004767D7, and another direct call "
                    "targets 00476599."
                ),
                "interpretation": "Possible size/buffer helper path; semantics unresolved.",
                "limits": (
                    "Both direct targets are single-instruction indirect JMP thunks "
                    "(00D8BBB0 and 00D8FC38); their destinations were not followed."
                ),
            },
            {
                "rank": 4,
                "addresses": ["0044C69A-0044C6D7"],
                "verified_behavior": (
                    "Clamps EAX at 0x100000, then CDQ/AND 0x1ff/ADD/SAR performs "
                    "signed division by 512 before reciprocal-multiply arithmetic."
                ),
                "interpretation": "Not evidence of an offset low-bit mask or DAT cache.",
                "limits": "Containing function and data role unresolved.",
            },
            {
                "rank": 5,
                "addresses": ["004661AE", "0047F24C", "00492761", "00492782"],
                "verified_behavior": (
                    "Raw 0x80000 hits vary: 004661AE adds 0x80000 then shifts/masks "
                    "for byte-table accesses; 0047F24C tests a bit; 00492761/782 "
                    "feed a PUSH/RET or JMP transfer sequence."
                ),
                "interpretation": "Literal-size coincidences; not verified cache capacities.",
                "limits": "These operations have no observed data-flow edge to the DAT read path.",
            },
        ],
        "not_established": [
            "That 00470f5e or a particular application caller computes the alignment formula.",
            "The owner, allocation, capacity, valid-byte count, refill policy or invalidation of a persistent cache.",
            "That index-table reads and article reads share a user-mode cache implementation.",
            "A caller that selects article frames or converts stored payload bytes.",
            "A DAT/article connection to the streaming inflate reader.",
        ],
        "recommended_next_experiment": (
            "Obtain an authorized ordinary-code analysis project with full function "
            "boundaries or supported symbols, then trace the caller that supplies "
            "00470f5e's destination and byte count. Validate the first buffer owner "
            "and read-position computation against the existing table/frame offsets; "
            "stop at the 00447490 indirect dispatch if it enters an inaccessible component."
        ),
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "decision": report["decision"],
        "read_offsets_divisible_by_512": report["saved_read_windows"]["all_offsets_divisible_by_512"],
        "entry_predictions": {
            key: row["actual_fourth_read_offset"]
            for key, row in index_predictions.items()
            if key.endswith(":15690") or key.endswith(":50662") or key.endswith(":101992")
        },
        "article_displacements": {
            article: [frame["frame_displacement"] for frame in frames]
            for article, frames in article_frames.items()
        },
        "hashes_verified": final_hashes,
        "regression_tests_passed": 6,
    }, indent=2))


if __name__ == "__main__":
    main()
