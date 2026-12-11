"""Inspect and export verified ZING2008.DAT structures without zan.exe."""

import argparse
import json
import mmap
import struct
import sys
from contextlib import redirect_stdout
from pathlib import Path

from slot7_lexical import lexical_rows, primary_lexical_rows
from step09a_inspect_regions import ROOT
from step09b_analyse_indexes import CONTENT_SLOT, DIRECTORY, INDEX_SLOT, read_interval
from step12_trace_lexical_postings import trace
from step19_section_map import BANK_SIZE, HEADER, describe_resource
from step20_second_index import LABELS, analyse, export_array, frame_metadata
from step38_slot7_encoding import EXPECTED_DAT_SHA256, SLOT7_ORDINALS, sha256


def sections(db):
    start_data = HEADER + 2 * BANK_SIZE
    for bank in range(2):
        base = HEADER + bank * BANK_SIZE
        for slot, (start, end, tag) in enumerate(DIRECTORY.iter_unpack(db[base:base + BANK_SIZE])):
            if not (start or end or tag):
                continue
            if tag != 1 or not start_data <= start <= end <= len(db):
                raise ValueError(f"Invalid descriptor {bank}:{slot}")
            resource, details = describe_resource(db, start, end)
            yield {"bank": bank, "slot": slot, "start": start, "end": end,
                   "bytes": end - start, "tag": tag, "resource_format": resource, **details}


def frame_rows(db, first, count, payload):
    offsets, classes = frame_metadata(db)
    _, content_end = read_interval(db, CONTENT_SLOT)
    if not 0 <= first <= len(offsets) or count is not None and count < 0:
        raise ValueError("Invalid frame range")
    maximum = len(offsets) if count is None else min(len(offsets), first + count)
    for ordinal in range(first, maximum):
        address = offsets[ordinal]
        end = offsets[ordinal + 1] if ordinal + 1 < len(offsets) else content_end
        size = struct.unpack_from(">I", db, address)[0]
        if (size or 4) != end - address or size and size < 6:
            raise ValueError(f"Invalid frame boundary at ordinal {ordinal}")
        marker = struct.unpack_from(">h", db, address + 4)[0] if size else None
        supplemental = marker is not None and marker < 0
        if supplemental and size < 10:
            raise ValueError(f"Truncated supplemental frame at ordinal {ordinal}")
        header_size = 10 if supplemental else 6 if size else 4
        row = {
            "ordinal": ordinal, "offset": address, "bytes": end - address,
            "size_field_u32be": size, "marker_i16be": marker,
            "classification": LABELS[classes[ordinal]], "header_bytes": header_size,
            "unidentified_payload_bytes": end - address - header_size,
        }
        if supplemental:
            target = struct.unpack_from(">I", db, address + 6)[0]
            row.update(parent_ordinal=target, parent_offset=offsets[target])
        if payload:
            row["unidentified_payload_hex"] = db[address + header_size:end].hex()
        yield row


def write_rows(output, rows):
    if output:
        export_array(output, rows)
    else:
        for row in rows:
            print(json.dumps(row, ensure_ascii=True))


def numbered_bitmap(db, resource_id, payload=False):
    """Resolve the interface forms' verified @BMP:# numbering convention."""
    slot = resource_id - BANK_SIZE // DIRECTORY.size
    for row in sections(db):
        if row["bank"] == 1 and row["slot"] == slot and row["resource_format"] == "BMP":
            row["resource_id"] = resource_id
            if payload:
                row["payload_hex"] = db[row["start"]:row["end"]].hex()
            return row
    raise ValueError(f"No numbered bitmap with ID {resource_id}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "ZING2008.DAT")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("inspect")
    listing = commands.add_parser("sections")
    listing.add_argument("--output", type=Path)
    bitmap = commands.add_parser("bitmap")
    bitmap.add_argument("resource_id", type=int)
    bitmap.add_argument("--payload", action="store_true")
    frames = commands.add_parser("frames")
    frames.add_argument("--first", type=int, default=0)
    frames.add_argument("--count", type=int)
    frames.add_argument("--payload", action="store_true")
    frames.add_argument("--output", type=Path)
    resolve = commands.add_parser("resolve")
    resolve.add_argument("ordinals", nargs="+", type=int)
    resolve.add_argument("--payload", action="store_true")
    postings = commands.add_parser("postings")
    postings.add_argument("queries", nargs="+")
    postings.add_argument("--output", type=Path)
    second = commands.add_parser("second-index")
    second.add_argument("output_directory", type=Path)
    slot7 = commands.add_parser("slot7-lexical", help="Annotate validated supplemental lexical bytes")
    slot7.add_argument("--first", type=int, required=True)
    slot7.add_argument("--count", type=int, default=1)
    slot7.add_argument("--output", type=Path)
    primary = commands.add_parser("slot7-primary", help="Annotate related primary Slot 7 lexical bytes")
    primary.add_argument("--first", type=int, required=True)
    primary.add_argument("--count", type=int, default=1)
    primary.add_argument("--output", type=Path)
    args = parser.parse_args()
    outputs = ([args.output_directory / name for name in ("slot6_records.json", "slot7_records.json.gz")]
               if args.command == "second-index" else [getattr(args, "output", None)])
    for output in outputs:
        if output and (output.resolve() == args.source.resolve()
                       or output.exists() and output.samefile(args.source)):
            parser.error("Output cannot overwrite the source DAT")
    if args.command == "slot7-lexical":
        if not 0 <= args.first < SLOT7_ORDINALS or not 0 <= args.count <= SLOT7_ORDINALS - args.first:
            parser.error("Slot 7 record range outside the verified index")
        if sha256(args.source) != EXPECTED_DAT_SHA256:
            parser.error("Slot 7 lexical evidence applies to the verified source DAT")
        evidence = json.loads((ROOT / "results/step38_mask_validation.json").read_text(encoding="utf-8"))
        if evidence["source_sha256"] != EXPECTED_DAT_SHA256:
            parser.error("Slot 7 mask evidence belongs to a different source DAT")
        masks = {bytes.fromhex(prefix): bytes.fromhex(row["mask_hex"])
                 for prefix, row in evidence["families"].items()}
    elif args.command == "slot7-primary":
        if not 403396 <= args.first <= 543286 or not 0 <= args.count <= 543287 - args.first:
            parser.error("Primary Slot 7 record range outside 403396..543286")
        if sha256(args.source) != EXPECTED_DAT_SHA256:
            parser.error("Step 39 primary evidence applies to the verified source DAT")
        evidence = json.loads((ROOT / "results/step38_mask_validation.json").read_text(encoding="utf-8"))
        if evidence["source_sha256"] != EXPECTED_DAT_SHA256:
            parser.error("Step 38 mask evidence belongs to a different source DAT")
        masks = {bytes.fromhex(prefix): bytes.fromhex(row["mask_hex"])
                 for prefix, row in evidence["families"].items()}
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        if args.command == "inspect":
            rows = list(sections(db))
            index_start, index_end = read_interval(db, INDEX_SLOT)
            write_rows(None, [{"file_bytes": len(db), "descriptors": len(rows),
                               "typed_resource_descriptors": sum(bool(row["resource_format"]) for row in rows),
                               "content_index_entries": (index_end - index_start) // 4,
                               "article_decoding": "unidentified"}])
        elif args.command == "sections":
            write_rows(args.output, sections(db))
        elif args.command == "bitmap":
            try:
                row = numbered_bitmap(db, args.resource_id, args.payload)
            except ValueError as error:
                parser.error(str(error))
            write_rows(None, [row])
        elif args.command == "frames":
            write_rows(args.output, frame_rows(db, args.first, args.count, args.payload))
        elif args.command == "resolve":
            first, last = min(args.ordinals), max(args.ordinals)
            if first < 0 or last >= (read_interval(db, INDEX_SLOT)[1] - read_interval(db, INDEX_SLOT)[0]) // 4:
                parser.error("Ordinal outside the content index")
            selected = set(args.ordinals)
            write_rows(None, (row for row in frame_rows(db, first, last - first + 1, args.payload)
                              if row["ordinal"] in selected))
        elif args.command == "postings":
            with redirect_stdout(sys.stderr):
                rows = trace(db, args.queries)
            write_rows(args.output, rows)
        elif args.command == "slot7-lexical":
            rows = lexical_rows(db, masks, args.first, args.count)
            try:
                if args.output:
                    export_array(args.output, rows, exclusive=True)
                else:
                    write_rows(None, rows)
            except FileExistsError:
                parser.error("Slot 7 lexical output already exists")
        elif args.command == "slot7-primary":
            rows = primary_lexical_rows(db, masks, args.first, args.count)
            try:
                if args.output:
                    export_array(args.output, rows, exclusive=True)
                else:
                    write_rows(None, rows)
            except FileExistsError:
                parser.error("Primary Slot 7 lexical output already exists")
        else:
            report = analyse(db, args.output_directory, export_only=True)
            print(json.dumps({"sparse_records": report["sparse_anchors"],
                              "dense_records": report["dense_records"]}))


if __name__ == "__main__":
    main()
