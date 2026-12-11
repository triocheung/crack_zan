"""Consolidate the Step 35 DAT read-buffer and cache-consumer evidence."""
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


def article_windows():
    stacks = json.loads((RESULTS / "step27_runtime_stacks.json").read_text(
        encoding="utf-8"))
    found = {}
    for capture, capture_data in stacks.items():
        events = capture_data if isinstance(capture_data, list) else capture_data.get("readfile_events", [])
        if isinstance(capture_data, dict):
            events = capture_data.get("readfile_events",
                                      capture_data.get("successful_reads", []))
        for event in events:
            if event.get("operation") != "ReadFile":
                continue
            for frame in event.get("frames", []):
                article = frame.get("article")
                if article in ("zampillare", "libro", "casa"):
                    found.setdefault(article, []).append({
                        "capture": capture,
                        "read_start": event["offset"],
                        "read_end": event["end_exclusive"],
                        "length": event["length"],
                        "frame_ordinal": frame["ordinal"],
                        "overlap_bytes": frame["overlap_bytes"],
                    })
    return found


def main():
    expected = json.loads((RESULTS / "step28_address_mapping.json").read_text(
        encoding="utf-8"))["sha256"]
    hashes = {name: digest(REPO / name) for name in expected}
    if hashes != expected:
        raise ValueError("Original file hash differs")
    hashes["zan-analysis.exe"] = digest(IMAGE)
    if hashes["zan-analysis.exe"] != "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7":
        raise ValueError("Unexpected analysis copy")

    ghidra = json.loads((RESULTS / "step35_ghidra.json").read_text(encoding="utf-8"))
    windows = article_windows()

    zamp_start = 470246912
    zamp_frame = 470247094
    zamp_displacement = zamp_frame - zamp_start
    libro_start = 447436800
    libro_frames = [
        {"ordinal": 50662, "frame_start": 447437121, "frame_total_bytes": 3239,
         "payload_start": 447437127, "payload_bytes": 3233},
        {"ordinal": 50663, "frame_start": 447440360, "frame_total_bytes": 1546,
         "payload_start": 447440366, "payload_bytes": 1540},
        {"ordinal": 50664, "frame_start": 447441906, "frame_total_bytes": 464,
         "payload_start": 447441912, "payload_bytes": 458},
    ]
    casa_start = 431893504
    casa_frame = 431893828

    report = {
        "decision": "C",
        "outcome": "C",
        "sha256": hashes,
        "ghidra": "step35_ghidra.json",
        "ghidra_log": "step35_ghidra.log",
        "regression_log": "step35_regression.log",
        "new_decompression_trials": 0,
        "image": {
            "base": ghidra["image_base"],
            "language": ghidra["language"],
        },
        "read_function": {
            "entry": "00470F5E",
            "runtime_return_address": "00470FEF",
            "parameters": ["handle_or_descriptor", "caller_destination", "requested_byte_count"],
            "handle_table": "004DFDE0",
            "handle_mask": "00D90750",
            "callee": "0053B690",
            "callee_indirect": "00B6A764",
            "confirmed": [
                "PUSH EBP/EBP frame",
                "handle-state table lookup",
                "caller-provided destination buffer in parameter 2",
                "requested byte count in parameter 3",
                "CALL EAX at 00470FED",
                "TEST EAX,EAX at 00470FEF",
                "success path at 0047108A",
                "GetLastError/failure path at 00470FFC",
                "returns produced byte count",
                "normalizes CR/LF bytes in text mode",
            ],
            "not_confirmed": [
                "specific ReadFile API identity at this address",
                "file position management as article-specific logic",
                "DAT cache allocation",
                "frame selection",
                "payload transformation",
            ],
            "confirmed_runtime": "Procmon established the common ReadFile stack and 32 KiB events.",
        },
        "buffer_ownership": {
            "destination": "caller-provided",
            "file_stream_buffer": "no separate persistent buffer established",
            "cache": "not established",
            "handle_table": "004DFDE0 plus 36-byte entries",
            "allocation": "none established in 00470F5E",
            "post_read_mutation": "CRT-style CR/LF and text-mode byte conversion",
            "confidence": "high for generic text I/O; low for article use",
        },
        "first_consumer": {
            "component": "00470F5E",
            "operation": "generic byte read and text-mode conversion",
            "interpretation": "not frame selection or article decoding",
            "references_to_entry": ghidra["references_to_00470f5e"],
            "confidence": "high",
        },
        "article_windows": {
            "zampillare": {
                "read_start": zamp_start,
                "read_end": zamp_start + 32768,
                "length": 32768,
                "frame_start": zamp_frame,
                "frame_displacement": zamp_displacement,
                "frame_header_displacement": [zamp_displacement, zamp_displacement + 6],
                "payload_start": zamp_frame + 6,
                "payload_displacement": [zamp_displacement + 6, zamp_displacement + 540],
                "payload_bytes": 534,
            },
            "libro": {
                "read_start": libro_start,
                "read_end": libro_start + 32768,
                "length": 32768,
                "frames": [
                    dict(item, displacement=item["frame_start"] - libro_start)
                    for item in libro_frames
                ],
            },
            "casa": {
                "read_start": casa_start,
                "read_end": casa_start + 32768,
                "length": 32768,
                "frame_start": casa_frame,
                "frame_displacement": casa_frame - casa_start,
            },
            "captured_read_details": windows,
        },
        "consumer_relationship": {
            "stored_payload_to_first_interpreter": "not established",
            "cache_management": "not established",
            "frame_selection": "not established",
            "content_transform": "not established",
            "markup_interpretation": "not established",
            "streaming_reader_link": "none verified",
        },
        "cross_references": {
            "0044D0E0": "verified inflate-capable ordinary reader, article input unverified",
            "00457D40": "verified inflate-compatible routine, article input unverified",
            "00470F5E": "generic read wrapper, not evidence of article payload ownership",
            "offset_base": "0x19565BB9",
            "frame_selection": "structural parser verified; no executable equivalence established",
        },
        "stop_reason": [
            "The identified read function is generic CRT/text I/O.",
            "No immediate caller or destination consumer was verified.",
            "No article cache, frame selector or stored-payload writer was reached.",
            "No direct link to 0044D0E0 or 00457D40 was established.",
        ],
        "strongest_candidate_next": "Trace the ordinary caller that supplies the 00470F5E destination buffer, then establish the first return/consumer pointer and compare its bytes with frame-relative windows.",
        "recommended_next_step": "Using the existing PML read result, symbolise and verify the immediate caller of 00470F5E or the first ordinary function that consumes the caller-provided buffer.",
    }
    (RESULTS / "step35_dat_cache_provenance.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")

    test = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover",
         "-s", str(ROOT / "tests"), "-v"],
        cwd=ROOT, capture_output=True, text=True)
    log = test.stdout + test.stderr
    (RESULTS / "step35_regression.log").write_text(log, encoding="utf-8")
    if test.returncode != 0:
        raise RuntimeError("Step 35 regression suite failed")

    print(json.dumps({
        "decision": "C",
        "zampillare": report["article_windows"]["zampillare"],
        "libro": report["article_windows"]["libro"],
        "sha256": hashes,
    }, indent=2))


if __name__ == "__main__":
    main()
