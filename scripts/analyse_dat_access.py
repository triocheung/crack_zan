"""Summarize English Process Monitor CSV events against verified DAT sections."""

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path, PureWindowsPath

from step09a_inspect_regions import ROOT

NUMBER = r"([0-9]+(?:,[0-9]{3})*)"
RANGE = re.compile(r"\bOffset:\s*" + NUMBER + r",\s*Length:\s*" + NUMBER, re.I)
CLOCK = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?\s*(AM|PM)?", re.I)
CSV_FIELDS = {"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"}


def clock(value):
    match = CLOCK.fullmatch(value.strip())
    if match is None:
        raise ValueError(f"Unsupported time of day: {value!r}")
    hour, minute, second = map(int, match.groups()[:3])
    fraction, meridiem = match.groups()[3:]
    if minute > 59 or second > 59 or (not 1 <= hour <= 12 if meridiem else hour > 23):
        raise ValueError(f"Invalid time of day: {value!r}")
    if meridiem:
        hour = hour % 12 + (12 if meridiem.upper() == "PM" else 0)
    return ((hour * 60 + minute) * 60 + second) * 10**7 + int((fraction or "").ljust(7, "0"))


def overlaps(offset, size, sections):
    return [{"bank": row["bank"], "slot": row["slot"],
             "overlap_bytes": min(offset + size, row["end"]) - max(offset, row["start"])}
            for row in sections if max(offset, row["start"]) < min(offset + size, row["end"])]


def analyse(rows, sections, phases, dat_path, app_pid):
    intervals = sorted((clock(row["start"]), clock(row["end"]), row["phase"]) for row in phases)
    if (len({phase for _, _, phase in intervals}) != len(intervals)
            or any(start >= end for start, end, _ in intervals)
            or any(left[1] > right[0] for left, right in zip(intervals, intervals[1:]))
            or any(phase == "unassigned" for _, _, phase in intervals)):
        raise ValueError("Use uniquely named, nonoverlapping, same-day intervals")
    summary = {phase: Counter() for _, _, phase in intervals}
    summary["unassigned"] = Counter()
    hits = []
    target = PureWindowsPath(dat_path)
    for row in rows:
        if PureWindowsPath(row["Path"]) != target:
            continue
        tick = clock(row["Time of Day"])
        phase = next((name for start, end, name in intervals if start <= tick < end), "unassigned")
        actor = "app_pid" if row["PID"] == str(app_pid) else "other_pid"
        operation = row["Operation"]
        counts = summary[phase]
        counts[(actor, operation, row["Result"])] += 1
        match = RANGE.search(row["Detail"]) if operation.casefold() == "readfile" else None
        if match is None:
            continue
        offset, size = (int(value.replace(",", "")) for value in match.groups())
        for section in overlaps(offset, size, sections):
            counts[(actor, f"read_range_bank_{section['bank']}_slot_{section['slot']}", row["Result"])] += 1
            if (section["bank"], section["slot"]) == (0, 8):
                hits.append({"phase": phase, "actor": actor, "event": row, "offset": offset,
                             "requested_bytes": size, **section})
    return {"dat_path": dat_path, "app_pid": app_pid, "phase_intervals": phases,
            "counts": {phase: [{"actor": actor, "operation_or_range": op, "result": result, "count": count}
                               for (actor, op, result), count in sorted(counters.items())]
                       for phase, counters in summary.items()},
            "slot_8_read_events": hits,
            "scope": "ReadFile lengths are logged ranges, not proof of consumption or physical disk IO. "
                     "Mapping events without offsets are counted by operation only. Other PID events are unattributed."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument("--dat-path", required=True, help="Exact DAT path as shown in the capture")
    parser.add_argument("--app-pid", required=True, type=int)
    parser.add_argument("--phases", type=Path, help="JSON array of phase, start and end strings")
    parser.add_argument("--section-map", type=Path, default=ROOT / "results/step19_sections.json")
    parser.add_argument("--encoding", default="utf-8-sig")
    args = parser.parse_args()
    phases = json.loads(args.phases.read_text(encoding="utf-8-sig")) if args.phases else []
    sections = json.loads(args.section_map.read_text(encoding="utf-8-sig"))["descriptors"]
    with args.csv_path.open(encoding=args.encoding, newline="") as source:
        rows = csv.DictReader(source)
        if not CSV_FIELDS <= set(rows.fieldnames or []):
            parser.error("Required English Procmon columns are missing")
        result = analyse(rows, sections, phases, args.dat_path, args.app_pid)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
