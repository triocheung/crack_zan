"""Build the Step 25 evidence summary without rerunning slot 8 discovery."""

import json
import struct

from analyse_dat_access import analyse, overlaps
from compare_cdbook import compare, inspect
from parse_rendering import remove_observed_annotations
from step09a_inspect_regions import ROOT
from step24_slot8_structure import READS, verify_hashes
from validate_rendering import check_sample


def read_json(relative):
    return json.loads((ROOT / relative).read_text(encoding="utf-8-sig"))


def runtime_control(sections):
    dat = r"C:\Test\ZING2008.DAT"
    phases = [{"phase": "startup", "start": "10:00:00", "end": "10:01:00"},
              {"phase": "idle", "start": "10:01:00", "end": "10:02:00"}]
    cases = [
        ("10:00:00.0000001", "20440", dat, "ReadFile", "SUCCESS", "Offset: 20,000, Length: 20"),
        ("10:00:59", "4", dat, "ReadFile", "SUCCESS", "Offset: 249,999,999, Length: 2"),
        ("10:01:00", "20440", dat, "CreateFileMapping", "SUCCESS", ""),
        ("10:01:01", "20440", dat, "ReadFile", "END OF FILE", "Offset: 250,000,000, Length: 8"),
        ("10:01:02", "20440", r"D:\Test\ZING2008.DAT", "ReadFile", "SUCCESS", "Offset: 30,000, Length: 8"),
    ]
    fields = ("Time of Day", "PID", "Path", "Operation", "Result", "Detail")
    result = analyse((dict(zip(fields, case)) for case in cases), sections, phases, dat, 20440)
    hits = result["slot_8_read_events"]
    assert [(hit["actor"], hit["overlap_bytes"]) for hit in hits] == [("app_pid", 10), ("other_pid", 1)]
    assert len(result["counts"]["idle"]) == 2
    return result


def main():
    snapshot = read_json("results/step24_slot8_structure.json")
    source = ROOT.parent / "ZING2008.DAT"
    baseline = inspect(source, ROOT.parent / "zan.exe", 8)
    assert baseline["frames"]["count"] == sum(baseline["frames"]["header_classes"].values())
    assert not compare(baseline, baseline)
    assert baseline["indexes"]["sparse_trailers_at_dense_starts"] == 201
    assert baseline["generated_section"]["seed_candidate"] == snapshot["recurrence"]["seed"]
    sections = baseline["sections"]
    entry = next(row for row in sections if (row["bank"], row["slot"]) == (0, 8))
    start, end = entry["start"], entry["end"]
    with source.open("rb") as db:
        db.seek(90)
        descriptor = db.read(10)
        assert struct.unpack(">IIH", descriptor) == (start, end, entry["tag"])
        db.seek(end)
        separator = db.read(10)
    assert separator == bytes(10)
    exports = ROOT / "exports"
    samples = read_json("exports/rendering_sample_inventory.json")
    samples.pop("stracciare")
    for article in samples.values():
        for frame in article["lemma_field_candidate_frames"]:
            frame["stored_payload_bytes"] = frame["frame_size"] - 6
    casa = read_json("exports/casa_runtime_rendering.json")
    etymology = {item["annotated"]: item["markup"].encode("cp1252", errors="surrogateescape")
                 for item in casa["fragments"]
                 if item["field"] == "etymology"}
    assert remove_observed_annotations(etymology[True]) == etymology[False]
    validations = [
        check_sample(exports / "libro_runtime_rendering.json", exports / "libro_rendering_parsed.json"),
        check_sample(exports / "zampillare_runtime_rendering.json",
                     exports / "zampillare_annotated_parsed.json", annotated=True),
    ]
    assert all(row["exact_bytes"] for row in validations)
    windows = {phase: [{"offset": offset, "length": size, "overlaps": overlaps(offset, size, sections)}
                       for offset, size in events] for phase, events in READS.items()}
    report = {
        "slot_8": {**entry, "descriptor_offset": 90, "descriptor_raw_hex": descriptor.hex(),
                   "next_separator_raw_hex": separator.hex(),
                   "directory_populated_tag_counts": {"1": len(sections)},
                   "known_consumer": None, "exact_recurrence_mismatches": snapshot["recurrence"]["corrected_mismatches"],
                   "extent_mod_2048": [start % 2048, end % 2048],
                   "extent_mod_4096": [start % 4096, end % 4096]},
        "saved_search_windows": windows,
        "runtime_control_synthetic": runtime_control(sections),
        "pipeline": {"samples": samples, "rendering_validations": validations,
                     "casa_etymology": {"annotated_bytes": len(etymology[True]), "rendered_bytes": len(etymology[False]),
                                        "exact_removal_match": True},
                     "stored_to_annotated_transform": None},
        "comparison_self_control": {key: baseline[key] for key in
                                    ("frames", "indexes", "lexical_index", "generated_section", "resource_formats")},
        "comparison_candidate_available": False,
        "fresh_procmon_capture_available": False,
        "sha256_after": verify_hashes(),
    }
    (ROOT / "results/step25_functional_classification.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
