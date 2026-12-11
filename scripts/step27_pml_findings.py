"""Correlate saved Procmon PML reads with verified article ranges offline."""

import csv
import hashlib
import json
import sys
from pathlib import Path

from analyse_article_reads import ROOT
from step24_slot8_structure import verify_hashes


def main():
    sys.path.insert(0, str(ROOT / ".step27_deps"))
    from procmon_parser import ProcmonLogsReader

    results = ROOT / "results"
    inputs = json.loads((results / "step26_decoder_feasibility.json").read_text(encoding="utf-8"))
    sections = json.loads((results / "step19_sections.json").read_text(encoding="utf-8"))["descriptors"]
    frames = [(article, row["ordinal"], row["file_offset"], row["file_offset"] + row["frame_size"])
              for article, entry in inputs["article_inputs"].items()
              for row in entry["lemma_field_candidate_frames"]]
    dat_path = str(ROOT.parent / "ZING2008.DAT").casefold()
    source = ROOT / "PML"
    exports = {}
    for path in sorted((source / "csv").glob("*.csv")):
        with path.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        exports[path.name] = {"addresses": [int(row["Address"], 16) for row in rows],
                              "modules": [row["Module"] for row in rows],
                              "locations": [row["Location"] for row in rows]}
    traces = {}
    for path in sorted(source.glob("step27_*.pml")):
        with path.open("rb") as stream:
            reader = ProcmonLogsReader(stream)
            reads = []
            dat_operations = []
            for index, event in enumerate(reader):
                if str(event.path).casefold() != dat_path:
                    continue
                item = {"pml_zero_based_index": index, "pid": event.process.pid, "tid": event.tid,
                        "filetime": event.date_filetime, "result_code": event.result,
                        "operation": event.operation.name}
                dat_operations.append(item)
                if event.operation.name != "ReadFile":
                    continue
                start = event.details["Offset"]
                end = start + event.details["Length"]
                reads.append({**item, "offset": start, "end_exclusive": end, "length": end - start,
                              "frames": [{"article": name, "ordinal": ordinal,
                                          "overlap_bytes": min(end, right) - max(start, left)}
                                         for name, ordinal, left, right in frames
                                         if max(start, left) < min(end, right)],
                              "sections": [[row["bank"], row["slot"]] for row in sections
                                           if max(start, row["start"]) < min(end, row["end"])],
                              "stack_addresses": event.stacktrace,
                              "matching_stack_csvs": [name for name, entry in exports.items()
                                                     if entry["addresses"] == event.stacktrace]})
            traces[path.name] = {"total_events": len(reader), "dat_operations": dat_operations, "reads": reads}
        traces[path.name]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    report = {"captures": traces, "stack_csvs": exports, "sha256_after": verify_hashes()}
    (results / "step27_runtime_stacks.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
