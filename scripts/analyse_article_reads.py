"""Match Process Monitor CSV read windows to reference article frames."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path, PureWindowsPath

from analyse_dat_access import CSV_FIELDS, RANGE, clock
from step09a_inspect_regions import ROOT


def analyse(rows, articles, dat_path, pid, phases):
    windows = [(clock(row["start"]), clock(row["end"]), row["phase"]) for row in phases]
    windows.sort()
    if (any(start >= end for start, end, _ in windows)
            or any(left[1] > right[0] for left, right in zip(windows, windows[1:]))):
        raise ValueError("Use nonoverlapping same-day phase intervals")
    target = PureWindowsPath(dat_path)
    counts = Counter()
    events = []
    for row_number, row in enumerate(rows, start=2):
        if PureWindowsPath(row["Path"]) != target:
            continue
        time = clock(row["Time of Day"])
        phase = next((label for start, end, label in windows if start <= time < end), "unassigned")
        actor = "app_pid" if row["PID"].strip() == str(pid) else "other_pid"
        counts[(phase, actor, row["Operation"], row["Result"])] += 1
        if row["Operation"].casefold() != "readfile":
            continue
        match = RANGE.search(row["Detail"])
        if match is None:
            counts[(phase, actor, "ReadFile without parsed range", row["Result"])] += 1
            continue
        start, size = (int(value.replace(",", "")) for value in match.groups())
        hits = []
        for article, info in articles.items():
            for frame in info["lemma_field_candidate_frames"]:
                frame_start = frame["file_offset"]
                frame_end = frame_start + frame["frame_size"]
                count = min(frame_end, start + size) - max(frame_start, start)
                if count > 0:
                    hits.append({"article": article, "ordinal": frame["ordinal"], "overlap_bytes": count,
                                 "covers_entire_frame": count == frame["frame_size"]})
        if hits:
            events.append({"csv_row_number": row_number, "phase": phase, "actor": actor,
                           "thread_id": row.get("Thread ID") or row.get("TID") or None,
                           "sequence": row.get("Sequence") or row.get("Sequence Number") or None,
                           "offset": start, "length": size, "frames": hits, "event": row})
    return {"frame_overlaps": events,
            "dat_operations": [{"phase": phase, "actor": actor, "operation": operation,
                                "result": result, "count": count}
                               for (phase, actor, operation, result), count in sorted(counts.items())],
            "scope": "Logged ranges, including unsuccessful operations. Match PML stacks separately."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--dat-path", required=True)
    parser.add_argument("--pid", required=True, type=int)
    parser.add_argument("--phases", type=Path)
    parser.add_argument("--encoding", default="utf-8-sig")
    args = parser.parse_args()
    report = json.loads((ROOT / "results/step26_decoder_feasibility.json").read_text(encoding="utf-8"))
    phases = json.loads(args.phases.read_text(encoding="utf-8-sig")) if args.phases else []
    with args.capture.open(encoding=args.encoding, newline="") as source:
        rows = csv.DictReader(source)
        if not CSV_FIELDS <= set(rows.fieldnames or ()):
            parser.error("Required English Procmon columns are missing")
        result = analyse(rows, report["article_inputs"], args.dat_path, args.pid, phases)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
