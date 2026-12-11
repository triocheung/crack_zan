"""Inspect as-stored PE interfaces and fingerprint verified article inputs."""

import hashlib
import json
import mmap
import ntpath
import struct

from parse_rendering import load_rendering, remove_observed_annotations
from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step23_pe_inventory import inventory
from step24_slot8_structure import verify_hashes

DIRECTORIES = {0: "exports", 1: "imports", 2: "resources", 6: "debug",
               9: "tls", 10: "load_config", 13: "delay_imports", 14: "clr"}
SIGNATURES = (b"inflate 1.1.3 Copyright 1995-1998 Mark Adler", b"inflateInit_",
              b"inflateInit2_", b"zlibVersion", b"MultiByteToWideChar",
              b"WideCharToMultiByte", b"RegisterClassExA", b"ExtTextOutA",
              b"msxml.dll", b"mshtml.dll", b"riched20.dll")


def portable_executable(path):
    data = path.read_bytes()
    basic = inventory(data)
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    count = min(struct.unpack_from("<I", data, opt + 92)[0], (size - 96) // 8)
    tables = {name: dict(zip(("rva", "size"), struct.unpack_from("<II", data, opt + 96 + i * 8)))
              for i, name in DIRECTORIES.items() if i < count}

    def offset(rva, size=1):
        for row in basic["sections"]:
            displacement = rva - row["rva"]
            if 0 <= displacement <= row["file_size"] - size:
                return row["file_offset"] + displacement
        raise ValueError(f"No stored section covers RVA {rva:#x}")

    exports = {"addressed_count": 0, "names": []}
    table = tables.get("exports", {})
    if table.get("rva"):
        _, _, _, _, _, _, functions, names, _, names_rva, _ = struct.unpack_from(
            "<IIHHIIIIIII", data, offset(table["rva"], 40))
        names_at = offset(names_rva, names * 4) if names else 0
        for i in range(names):
            start = offset(struct.unpack_from("<I", data, names_at + 4 * i)[0])
            end = data.index(b"\0", start, start + 512)
            exports["names"].append(data[start:end].decode("ascii"))
        exports["addressed_count"] = functions
    debug = tables.get("debug", {})
    debug_types = []
    if debug.get("rva"):
        start = offset(debug["rva"], debug["size"])
        debug_types = [entry[4] for entry in struct.iter_unpack("<IIHHIIII", data[start:start + debug["size"]])]
    return {**basic, "directory_entries": tables, "exports": exports, "debug_record_types": debug_types,
            "rich_marker_in_dos_stub": data.find(b"Rich", 64, pe),
            "exact_string_offsets": {token.decode(): data.find(token) for token in SIGNATURES}}


def captured_modules():
    results = ROOT / "results"
    reports = ("step14_live.txt", "step15_libro_live.txt", "step17_casa_live.txt", "step17_zampillare_live.txt")
    samples = {}
    for name in reports:
        raw = (results / name).read_bytes()
        text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
        files = [line.split(": ", 1)[1].strip() for line in text.splitlines()
                 if line.startswith("Loaded module: ")]
        if not files:
            raise ValueError(f"No loaded module records in {name}")
        local = [item for item in files if not item.lower().startswith("c:\\windows\\")]
        samples[name] = {"loaded_count": len(files), "non_windows_paths": local,
                         "names": sorted({ntpath.basename(item).lower() for item in files})}
    common = set.intersection(*(set(row["names"]) for row in samples.values()))
    return {"snapshots": samples, "common_names": sorted(common),
            "name_differences": {name: sorted(set(row["names"]) - common) for name, row in samples.items()},
            "scope": "Saved module snapshots cannot rule out a statically linked or transient component."}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_article_inputs(db, samples):
    base, end = read_interval(db, CONTENT_SLOT)
    first, stop = read_interval(db, INDEX_SLOT)
    for sample in samples.values():
        for frame in sample["lemma_field_candidate_frames"]:
            ordinal = frame["ordinal"]
            entry = first + ordinal * 4
            if entry + 8 > stop:
                raise ValueError(f"Missing next index boundary for {ordinal}")
            start, following = (base + value for value in struct.unpack_from(">II", db, entry))
            length, marker = struct.unpack_from(">Ih", db, start)
            expected = frame["file_offset"], frame["frame_size"], frame["marker"]
            if not (base <= start < following <= end and following - start == length and marker >= 0
                    and (start, length, marker) == expected):
                raise ValueError(f"Frame disagrees with saved evidence at ordinal {ordinal}")
            payload = db[start + 6:following]
            frame.update(header_hex=db[start:start + 6].hex(), payload_offset=start + 6,
                         payload_bytes=len(payload), payload_sha256=sha(payload),
                         frame_sha256=sha(db[start:following]), slot_10_entry_offset=entry)
    return samples


def main():
    results = ROOT / "results"
    exports = ROOT / "exports"
    step25 = json.loads((results / "step25_functional_classification.json").read_text(encoding="utf-8"))
    with (ROOT.parent / "ZING2008.DAT").open("rb") as source, mmap.mmap(
            source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        inputs = strict_article_inputs(db, step25["pipeline"]["samples"])
    observed = {}
    for name in ("zampillare", "libro"):
        rendered, metadata = load_rendering(exports / f"{name}_runtime_rendering.json")
        observed[name] = {"rendered_size": len(rendered), "rendered_sha256": sha(rendered)}
        for span in metadata.get("annotated_runtime_spans", []):
            raw = span["markup"].encode("cp1252", errors="surrogateescape")
            aligned = span["comparison_start"]
            assert remove_observed_annotations(raw, aligned) == rendered
            observed[name].update(annotated_size=len(raw), annotated_sha256=sha(raw),
                                  annotation_comparison_start=aligned)
    casa = json.loads((exports / "casa_runtime_rendering.json").read_text(encoding="utf-8"))
    etymology = {row["annotated"]: row["markup"].encode("cp1252", errors="surrogateescape")
                 for row in casa["fragments"] if row["field"] == "etymology"}
    assert remove_observed_annotations(etymology[True]) == etymology[False]
    observed["casa"] = {"fragments": [{"field": row["field"], "annotated": row["annotated"],
                                      "bytes": len(data), "sha256": sha(data)}
                                     for row in casa["fragments"]
                                     for data in [row["markup"].encode("cp1252", errors="surrogateescape")]]}
    files = {name: portable_executable(ROOT.parent / name) for name in ("zan.exe", "Rimuovi.exe")}
    report = {"pe_as_stored": files, "saved_runtime_module_comparison": captured_modules(),
              "article_inputs": inputs, "downstream_references": observed,
              "stored_to_annotated_transform": None,
              "paths_by_priority": [
                  {"path": "paired authorised first-stage sample", "availability": "external sample required",
                   "success_test": "Exact zampillare annotated match and independent libro holdout"},
                  {"path": "matched edition comparison", "availability": "authorised candidate required",
                   "success_test": "Match native envelopes and verify a shared payload rule on two title pairs"},
                  {"path": "normal-operation file and module stack trace", "availability": "Procmon installed",
                   "success_test": "Repeatable exact-frame read and a documented component or named API on its stack"},
                  {"path": "as-stored binary analysis", "availability": "completed on local images",
                   "success_test": "Verified decoder-facing export or ordinary component callable under its contract"},
                  {"path": "downstream UI export", "availability": "supports reference collection only",
                   "success_test": "Verify output against the saved rendering, without treating it as first-stage evidence"},
              ],
              "sha256_after": verify_hashes()}
    (results / "step26_decoder_feasibility.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
